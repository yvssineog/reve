//! Live `EngineSession` implementation backed by `reve-sleigh-decompiler`, with instant
//! in-memory + warm-worker edits (`Rename`, `Comment`, `Bookmark`) and atomic JSON sidecar
//! persistence.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs, io,
    path::{Path, PathBuf},
    sync::Arc,
};

use reve_model::{
    Address, Changes, Edit, EditError, EngineSession, FunctionChange, Program, ProgramStream, Site,
    Stopper,
};
use serde::{Deserialize, Serialize};

use crate::{
    pool::{SharedQueue, SleighStream, WorkerEdit, WorkerSpawnSpec, apply_edits},
    worker::WorkerProcess,
};

/// Lightweight user-edits sidecar persisted per binary SHA-256 (`<edits_dir>/<sha256>.json`).
#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
pub struct SidecarEdits {
    /// User-renamed functions: `entry -> name`.
    #[serde(default)]
    pub renames: BTreeMap<u64, String>,
    /// User EOL comments: `instruction_address -> text`.
    #[serde(default)]
    pub comments: BTreeMap<u64, String>,
    /// Bookmarked addresses, ascending.
    #[serde(default)]
    pub bookmarks: BTreeSet<u64>,
}

impl SidecarEdits {
    pub fn load(path: &Path) -> Self {
        let Ok(raw) = fs::read_to_string(path) else {
            return Self::default();
        };
        serde_json::from_str(&raw).unwrap_or_default()
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, json)?;
        fs::rename(&tmp, path)
    }

    /// Apply saved renames, comments (hiding automatic string previews while set), and bookmarks
    /// to a freshly built `Program`.
    pub fn apply_to_program(&self, program: &mut Program) {
        for func in &mut program.functions {
            if let Some(name) = self.renames.get(&func.entry.0) {
                func.name = name.clone();
            }
            for insn in &mut func.instructions {
                if let Some(comment) = self.comments.get(&insn.address.0)
                    && !comment.is_empty()
                {
                    insn.comment = Some(comment.clone());
                    insn.strings.clear();
                }
            }
        }
        program.bookmarks = self.bookmarks.iter().copied().map(Address).collect();
    }
}

/// Live metadata kept by [`SleighSession`] so edits (`Rename`, `Comment`, `Bookmark`) execute in
/// milliseconds without re-scanning the binary.
pub(crate) struct SessionIndex {
    pub original_names: HashMap<Address, String>,
    pub current_names: HashMap<Address, String>,
    pub insn_to_func: HashMap<Address, Address>,
    pub original_strings: HashMap<Address, Vec<String>>,
    pub callers_of: HashMap<Address, Vec<Address>>,
}

impl SessionIndex {
    pub fn from_program(program: &Program, edits: &SidecarEdits) -> Self {
        let mut original_names = HashMap::with_capacity(program.functions.len());
        let mut current_names = HashMap::with_capacity(program.functions.len());
        let mut insn_to_func = HashMap::new();
        let mut original_strings = HashMap::new();

        for func in &program.functions {
            original_names.insert(func.entry, func.name.clone());
            let current = edits
                .renames
                .get(&func.entry.0)
                .cloned()
                .unwrap_or_else(|| func.name.clone());
            current_names.insert(func.entry, current);
            for insn in &func.instructions {
                insn_to_func.insert(insn.address, func.entry);
                if !insn.strings.is_empty() {
                    original_strings.insert(insn.address, insn.strings.clone());
                }
            }
        }

        // Map each callee function entry to its direct caller function entries for instant
        // re-decompilation after `Edit::Rename`.
        let mut caller_sets: HashMap<Address, BTreeSet<Address>> = HashMap::new();
        for r in program.references.iter() {
            if r.kind.is_call()
                && let Site::Memory(from) = r.from
                && let Some(&caller_entry) = insn_to_func.get(&from)
                && caller_entry != r.to
            {
                caller_sets.entry(r.to).or_default().insert(caller_entry);
            }
        }
        let callers_of = caller_sets
            .into_iter()
            .map(|(callee, callers)| (callee, callers.into_iter().collect()))
            .collect();

        Self {
            original_names,
            current_names,
            insn_to_func,
            original_strings,
            callers_of,
        }
    }
}

/// Zero-JVM native engine session serving parallel Sleigh decompilations and live edits.
pub struct SleighSession {
    spec: WorkerSpawnSpec,
    queue: Arc<SharedQueue>,
    stream: Option<SleighStream>,
    stopper: Arc<dyn Stopper>,
    edit_worker: Option<WorkerProcess>,
    edit_cursor: usize,
    edits_path: Option<PathBuf>,
    edits: SidecarEdits,
    index: SessionIndex,
}

impl SleighSession {
    pub(crate) fn new(
        spec: WorkerSpawnSpec,
        queue: Arc<SharedQueue>,
        stream: SleighStream,
        edits_path: Option<PathBuf>,
        edits: SidecarEdits,
        index: SessionIndex,
    ) -> Self {
        let stopper = stream.stopper();
        Self {
            spec,
            queue,
            stream: Some(stream),
            stopper,
            edit_worker: None,
            edit_cursor: 0,
            edits_path,
            edits,
            index,
        }
    }

    fn ensure_edit_worker(&mut self) -> Result<&mut WorkerProcess, EditError> {
        let worker = match &mut self.edit_worker {
            Some(worker) => {
                let pending = self.queue.snapshot_edits(self.edit_cursor);
                if !pending.is_empty() {
                    apply_edits(worker, &pending).map_err(EditError::Lost)?;
                    self.edit_cursor += pending.len();
                }
                worker
            }
            slot @ None => {
                let mut worker = WorkerProcess::spawn(
                    &self.spec.worker_bin,
                    &self.spec.sleigh_home,
                    &self.spec.arch_id,
                    &self.spec.init,
                )
                .map_err(EditError::Lost)?;
                let all = self.queue.snapshot_edits(0);
                apply_edits(&mut worker, &all).map_err(EditError::Lost)?;
                self.edit_cursor = all.len();
                slot.insert(worker)
            }
        };
        Ok(worker)
    }

    fn persist_edits(&self) -> Result<(), EditError> {
        if let Some(path) = &self.edits_path {
            self.edits.save(path).map_err(EditError::Lost)?;
        }
        Ok(())
    }

    fn apply_rename(&mut self, entry: Address, name: &str) -> Result<Changes, EditError> {
        let Some(original) = self.index.original_names.get(&entry).cloned() else {
            return Err(EditError::Refused(format!(
                "No function at {:08x}.",
                entry.0
            )));
        };
        let trimmed = name.trim();
        let effective = if trimmed.is_empty() {
            self.edits.renames.remove(&entry.0);
            original
        } else {
            if trimmed.chars().any(char::is_whitespace) {
                return Err(EditError::Refused(
                    "Function names cannot contain whitespace.".into(),
                ));
            }
            self.edits.renames.insert(entry.0, trimmed.to_owned());
            trimmed.to_owned()
        };

        self.index.current_names.insert(entry, effective.clone());
        self.persist_edits()?;
        self.queue.push_edit(WorkerEdit::Rename {
            entry,
            name: effective.clone(),
        });

        // Re-decompile the renamed function plus its direct callers on the warm edit worker.
        let mut to_reanalyze: Vec<(Address, String)> = vec![(entry, effective)];
        if let Some(callers) = self.index.callers_of.get(&entry) {
            for &caller in callers {
                let caller_name = self
                    .index
                    .current_names
                    .get(&caller)
                    .cloned()
                    .unwrap_or_default();
                to_reanalyze.push((caller, caller_name));
            }
        }

        let mut functions = Vec::with_capacity(to_reanalyze.len());
        let worker = self.ensure_edit_worker()?;
        for (fn_entry, fn_name) in to_reanalyze {
            let decomp = worker.decompile(fn_entry).ok();
            functions.push(FunctionChange {
                entry: fn_entry,
                name: fn_name,
                decompilation: decomp,
            });
        }

        Ok(Changes {
            functions,
            ..Changes::default()
        })
    }

    fn apply_comment(&mut self, address: Address, text: &str) -> Result<Changes, EditError> {
        let Some(&func_entry) = self.index.insn_to_func.get(&address) else {
            return Err(EditError::Refused(format!(
                "No instruction at {:08x}.",
                address.0
            )));
        };

        let comment_opt = if text.is_empty() {
            self.edits.comments.remove(&address.0);
            None
        } else {
            self.edits.comments.insert(address.0, text.to_owned());
            Some(text.to_owned())
        };
        self.persist_edits()?;

        self.queue.push_edit(WorkerEdit::Comment {
            func_entry,
            addr: address,
            text: text.to_owned(),
        });

        // Keep EOL string behavior 1-1 with Ghidra's EolComments: hide automatic strings while an
        // explicit EOL comment is present and restore them when cleared.
        let strings = if comment_opt.is_some() {
            Vec::new()
        } else {
            self.index
                .original_strings
                .get(&address)
                .cloned()
                .unwrap_or_default()
        };

        Ok(Changes {
            comments: vec![(address, comment_opt)],
            strings: vec![(address, strings)],
            ..Changes::default()
        })
    }

    fn apply_bookmark(&mut self, address: Address, on: bool) -> Result<Changes, EditError> {
        if on {
            self.edits.bookmarks.insert(address.0);
        } else {
            self.edits.bookmarks.remove(&address.0);
        }
        self.persist_edits()?;
        Ok(Changes {
            bookmarks: vec![(address, on)],
            ..Changes::default()
        })
    }
}

impl Drop for SleighSession {
    fn drop(&mut self) {
        self.queue.cancel();
        if let Some(worker) = self.edit_worker.take() {
            worker.shutdown();
        }
    }
}

impl EngineSession for SleighSession {
    fn updates(&mut self) -> Option<Box<dyn ProgramStream>> {
        self.stream
            .take()
            .map(|s| Box::new(s) as Box<dyn ProgramStream>)
    }

    fn edit(&mut self, edit: &Edit) -> Result<Changes, EditError> {
        match edit {
            Edit::Rename { entry, name } => self.apply_rename(*entry, name),
            Edit::Comment { address, text } => self.apply_comment(*address, text),
            Edit::Bookmark { address, on } => self.apply_bookmark(*address, *on),
        }
    }

    fn stopper(&self) -> Arc<dyn Stopper> {
        Arc::clone(&self.stopper)
    }

    fn close(mut self: Box<Self>) -> io::Result<()> {
        self.queue.cancel();
        if let Some(worker) = self.edit_worker.take() {
            worker.shutdown();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use reve_model::{Function, Imports, Instruction, References};
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn sidecar_edits_round_trip_and_apply_to_program() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("demo.json");

        let mut edits = SidecarEdits::default();
        edits.renames.insert(0x1000, "parse_header".into());
        edits.comments.insert(0x1000, "entry point".into());
        edits.bookmarks.insert(0x1004);
        edits.save(&path).unwrap();

        let loaded = SidecarEdits::load(&path);
        assert_eq!(loaded, edits);

        let mut program = Program {
            name: "demo".into(),
            format: "ELF".into(),
            architecture: "x86:LE:64:default".into(),
            address_size_bits: 64,
            functions: vec![Function {
                name: "FUN_00001000".into(),
                namespace: Vec::new(),
                entry: Address(0x1000),
                size: 8,
                instructions: vec![
                    Instruction {
                        address: Address(0x1000),
                        size: 4,
                        mnemonic: "MOV".into(),
                        operands: "EAX, 0x1".into(),
                        bytes: vec![0xb8, 1, 0, 0],
                        comment: None,
                        strings: vec!["= \"hello\"".into()],
                    },
                    Instruction {
                        address: Address(0x1004),
                        size: 1,
                        mnemonic: "RET".into(),
                        operands: String::new(),
                        bytes: vec![0xc3],
                        comment: None,
                        strings: Vec::new(),
                    },
                ],
                plate: None,
                signature: None,
                decompilation: None,
            }],
            bookmarks: Vec::new(),
            references: References::default(),
            imports: Imports::default(),
            start: Some(Address(0x1000)),
            sha256: [0; 32],
        };

        loaded.apply_to_program(&mut program);
        assert_eq!(program.functions[0].name, "parse_header");
        assert_eq!(
            program.functions[0].instructions[0].comment.as_deref(),
            Some("entry point")
        );
        assert!(program.functions[0].instructions[0].strings.is_empty());
        assert_eq!(program.bookmarks, vec![Address(0x1004)]);
    }
}
