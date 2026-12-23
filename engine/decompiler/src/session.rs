use std::{io, slice, sync::Arc};

use reve_model::{
    Address, Changes, Decompilation, Edit, EditError, EngineSession, FunctionChange, HistoryChange,
    ProgramStream, Stopper, VariableChange,
};

use crate::{
    declaration::FunctionDeclaration,
    edit_file::EditFile,
    edits::EditStore,
    index::ProgramIndex,
    pool::{WorkQueue, WorkerEdit, WorkerPool, WorkerSpawnSpec},
    variables::{self, VariableEdit},
    worker::WorkerProcess,
};

/// Live decompiler session handling streaming decompilations and persisted edits.
pub struct DecompilerSession {
    // First, so its lock is released before a pool that was never streamed joins its workers.
    file: EditFile,
    spec: WorkerSpawnSpec,
    queue: Arc<WorkQueue>,
    stream: Option<WorkerPool>,
    stopper: Arc<dyn Stopper>,
    edit_worker: Option<WorkerProcess>,
    edit_cursor: usize,
    edits: EditStore,
    index: ProgramIndex,
}

impl DecompilerSession {
    pub(crate) fn new(
        spec: WorkerSpawnSpec,
        queue: Arc<WorkQueue>,
        stream: WorkerPool,
        file: EditFile,
        edits: EditStore,
        index: ProgramIndex,
    ) -> Self {
        let stopper = stream.stopper();
        Self {
            file,
            spec,
            queue,
            stream: Some(stream),
            stopper,
            edit_worker: None,
            edit_cursor: 0,
            edits,
            index,
        }
    }

    fn synced_edit_worker(&mut self) -> io::Result<&mut WorkerProcess> {
        let worker = match &mut self.edit_worker {
            Some(worker) => worker,
            slot @ None => {
                self.edit_cursor = 0;
                slot.insert(self.spec.spawn()?)
            }
        };
        let pending = self.queue.snapshot_edits(self.edit_cursor);
        WorkerSpawnSpec::apply_edits(worker, &pending)?;
        self.edit_cursor += pending.len();
        Ok(worker)
    }

    /// Runs `step` on a worker holding every committed edit; on error the worker is dropped.
    fn on_edit_worker<T>(
        &mut self,
        step: impl FnOnce(&mut WorkerProcess) -> io::Result<T>,
    ) -> io::Result<T> {
        let result = self.synced_edit_worker().and_then(step);
        if result.is_err() {
            self.edit_worker = None;
        }
        result
    }

    fn save(&mut self, edits: EditStore) -> Result<(), EditError> {
        self.file.save(&edits).map_err(EditError::Lost)?;
        self.edits = edits;
        Ok(())
    }

    /// The edit worker takes `edit` before it is saved, so an edit it cannot take changes nothing.
    fn commit(&mut self, edit: WorkerEdit, edits: EditStore) -> Result<(), EditError> {
        let take = |worker: &mut WorkerProcess| {
            WorkerSpawnSpec::apply_edits(worker, slice::from_ref(&edit))
        };
        // A worker that died since the last edit fails once; its replacement replays the queue.
        self.on_edit_worker(take)
            .or_else(|_| self.on_edit_worker(take))
            .map_err(EditError::Lost)?;
        if let Err(err) = self.save(edits) {
            // The worker holds an edit that was never saved.
            self.edit_worker = None;
            return Err(err);
        }
        self.queue.push_edit(edit);
        self.edit_cursor += 1;
        Ok(())
    }

    fn redecompile(&mut self, entries: &[Address]) -> Vec<FunctionChange> {
        let mut functions = Vec::with_capacity(entries.len());
        for &entry in entries {
            let decompilation = self
                .on_edit_worker(|worker| worker.decompile(entry))
                .unwrap_or_else(|err| Decompilation::Failed(err.to_string()));
            functions.push(self.changed(entry, decompilation));
        }
        functions
    }

    fn changed(&self, entry: Address, decompilation: Decompilation) -> FunctionChange {
        FunctionChange {
            entry,
            name: self.index.current_name(entry).unwrap_or("").to_owned(),
            signature: None,
            decompilation: Some(decompilation),
        }
    }

    /// Makes `edit` on top of `edits`, which hold the history with it.
    fn apply(&mut self, edits: EditStore, edit: &Edit) -> Result<Changes, EditError> {
        match edit {
            Edit::Rename { entry, name } => self.apply_rename(edits, *entry, name),
            Edit::Comment { address, text } => self.apply_comment(edits, *address, text),
            Edit::Bookmark { address, on } => self.apply_bookmark(edits, *address, *on),
            Edit::Variables { function, changes } => {
                self.apply_variables(edits, *function, changes)
            }
        }
    }

    /// The name or text that `edit` replaces, `None` when it leaves everything as it is.
    fn replaced_by(&self, edit: &Edit) -> Option<String> {
        let (before, is_same) = match edit {
            Edit::Rename { entry, name } => {
                let current = self.index.current_name(*entry).unwrap_or("");
                let name = match name.trim() {
                    "" => self.index.original_name(*entry).unwrap_or(""),
                    name => name,
                };
                (current.to_owned(), name == current)
            }
            Edit::Comment { address, text } => {
                let current = self.edits.comments.get(&address.0);
                let current = current.cloned().unwrap_or_default();
                let is_same = current == *text;
                (current, is_same)
            }
            Edit::Bookmark { address, on } => {
                let is_same = self.edits.bookmarks.contains(&address.0) == *on;
                (String::new(), is_same)
            }
            Edit::Variables { changes, .. } => (String::new(), changes.is_empty()),
        };
        (!is_same).then_some(before)
    }

    fn apply_rename(
        &mut self,
        mut edits: EditStore,
        entry: Address,
        name: &str,
    ) -> Result<Changes, EditError> {
        let Some(original) = self.index.original_name(entry).map(str::to_owned) else {
            return Err(EditError::Refused(format!(
                "No function at {:08x}.",
                entry.0
            )));
        };
        let trimmed = name.trim();
        if trimmed.chars().any(char::is_whitespace) {
            return Err(EditError::Refused(
                "Function names cannot contain whitespace.".into(),
            ));
        }
        let effective = if trimmed.is_empty() || trimmed == original {
            edits.renames.remove(&entry.0);
            original
        } else {
            edits.renames.insert(entry.0, trimmed.to_owned());
            trimmed.to_owned()
        };
        let rename = WorkerEdit::Rename {
            entry,
            name: effective.clone(),
        };
        self.commit(rename, edits)?;
        self.index.set_current_name(entry, effective);

        let mut targets = vec![entry];
        targets.extend_from_slice(self.index.callers_of(entry));
        Ok(Changes {
            functions: self.redecompile(&targets),
            ..Changes::default()
        })
    }

    fn apply_comment(
        &mut self,
        mut edits: EditStore,
        address: Address,
        text: &str,
    ) -> Result<Changes, EditError> {
        let Some(func_entry) = self.index.function_of(address) else {
            return Err(EditError::Refused(format!(
                "No instruction at {:08x}.",
                address.0
            )));
        };

        let comment_opt = if text.is_empty() {
            edits.comments.remove(&address.0);
            None
        } else {
            edits.comments.insert(address.0, text.to_owned());
            Some(text.to_owned())
        };
        let comment = WorkerEdit::Comment {
            func_entry,
            addr: address,
            text: text.to_owned(),
        };
        self.commit(comment, edits)?;

        let strings = if comment_opt.is_some() {
            Vec::new()
        } else {
            self.index.original_strings(address)
        };

        Ok(Changes {
            functions: self.redecompile(&[func_entry]),
            comments: vec![(address, comment_opt)],
            strings: vec![(address, strings)],
            ..Changes::default()
        })
    }

    fn apply_bookmark(
        &mut self,
        mut edits: EditStore,
        address: Address,
        on: bool,
    ) -> Result<Changes, EditError> {
        if on {
            edits.bookmarks.insert(address.0);
        } else {
            edits.bookmarks.remove(&address.0);
        }
        self.save(edits)?;
        Ok(Changes {
            bookmarks: vec![(address, on)],
            ..Changes::default()
        })
    }

    fn apply_variables(
        &mut self,
        edits: EditStore,
        function: Address,
        changes: &[VariableChange],
    ) -> Result<Changes, EditError> {
        let refused = |err: io::Error| EditError::Refused(err.to_string());
        let edit = VariableEdit::new(changes)?;
        let found = self
            .on_edit_worker(|worker| worker.find_variables(function, &edit.names()))
            .map_err(refused)?;
        let (declaration, shown) = edit.declare(self.edits.declaration(function), found)?;

        let attempt = self.worker_edit(function, declaration.clone());
        let decompilation = self
            .on_edit_worker(|worker| {
                WorkerSpawnSpec::apply_edits(worker, slice::from_ref(&attempt))?;
                worker.decompile(function)
            })
            .map_err(refused)?;
        if let Some(why) = variables::dropped(&decompilation, &shown) {
            let undo = self.worker_edit(function, self.edits.declaration(function));
            self.on_edit_worker(|worker| {
                WorkerSpawnSpec::apply_edits(worker, slice::from_ref(&undo))
            })
            .map_err(EditError::Lost)?;
            return Err(EditError::Refused(why));
        }
        self.apply_declaration(edits, function, declaration, Some(decompilation))
    }

    fn worker_edit(&self, function: Address, mut declaration: FunctionDeclaration) -> WorkerEdit {
        if declaration.prototype.is_none() {
            declaration.prototype = self.index.original_prototype(function);
        }
        WorkerEdit::Declare {
            entry: function,
            declaration,
        }
    }

    fn apply_declaration(
        &mut self,
        mut edits: EditStore,
        function: Address,
        declaration: FunctionDeclaration,
        decompilation: Option<Decompilation>,
    ) -> Result<Changes, EditError> {
        let prototype = declaration.prototype.clone();
        let is_new_prototype = prototype != self.edits.declaration(function).prototype;
        let edit = self.worker_edit(function, declaration.clone());
        if declaration.is_empty() {
            edits.declarations.remove(&function.0);
        } else {
            edits.declarations.insert(function.0, declaration);
        }
        self.commit(edit, edits)?;

        let mut functions = match decompilation {
            Some(decompilation) => vec![self.changed(function, decompilation)],
            None => self.redecompile(&[function]),
        };
        if is_new_prototype {
            let mut callers = self.index.callers_of(function).to_vec();
            callers.retain(|caller| *caller != function);
            functions.extend(self.redecompile(&callers));
            let mut signature = self.index.original_signature(function).cloned();
            if let (Some(signature), Some(prototype)) = (&mut signature, prototype) {
                prototype.apply_to(signature);
            }
            functions[0].signature = signature;
        }
        Ok(Changes {
            functions,
            ..Changes::default()
        })
    }
}

impl Drop for DecompilerSession {
    fn drop(&mut self) {
        self.queue.cancel();
        if let Some(worker) = self.edit_worker.take() {
            worker.shutdown();
        }
    }
}

impl EngineSession for DecompilerSession {
    fn updates(&mut self) -> Option<Box<dyn ProgramStream>> {
        self.stream
            .take()
            .map(|s| Box::new(s) as Box<dyn ProgramStream>)
    }

    fn edit(&mut self, edit: &Edit) -> Result<Changes, EditError> {
        if let Some(refusal) = self.file.refusal() {
            return Err(refusal);
        }
        let Some(before) = self.replaced_by(edit) else {
            return Ok(Changes::default());
        };
        let mut edits = self.edits.clone();
        let entry = edits.record(edit, before);
        let changes = self.apply(edits, edit)?;
        Ok(Changes {
            history: Some(HistoryChange::Made(entry)),
            ..changes
        })
    }

    fn undo(&mut self, id: u64) -> Result<Changes, EditError> {
        if let Some(refusal) = self.file.refusal() {
            return Err(refusal);
        }
        let mut edits = self.edits.clone();
        let record = edits.take(id)?;
        let entry = record.entry();
        let changes = match entry.edit {
            Edit::Rename { entry: at, .. } => self.apply_rename(edits, at, &entry.before),
            Edit::Comment { address, .. } => self.apply_comment(edits, address, &entry.before),
            Edit::Bookmark { address, on } => self.apply_bookmark(edits, address, !on),
            Edit::Variables { function, .. } => {
                self.apply_declaration(edits, function, record.declaration, None)
            }
        }?;
        Ok(Changes {
            history: Some(HistoryChange::Undone(id)),
            ..changes
        })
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
    use std::{fs, process::Command};

    use reve_model::Program;
    use tempfile::tempdir;

    use super::*;
    use crate::{
        engine::{OpenedProgram, SAMPLE_ELF, test_engine},
        markup::c_text,
    };

    fn entry(program: &Program, name: &str) -> Address {
        program
            .functions
            .iter()
            .find(|function| function.name == name)
            .expect(name)
            .entry
    }

    fn rename(entry: Address, name: &str) -> Edit {
        Edit::Rename {
            entry,
            name: name.into(),
        }
    }

    fn signal_edit_worker(session: &DecompilerSession, signal: &str) {
        let pid = session.edit_worker.as_ref().expect("edit worker").id();
        let sent = Command::new("kill")
            .args([format!("-{signal}"), pid.to_string()])
            .status();
        assert!(sent.unwrap().success());
    }

    fn c_of(changes: &Changes, entry: Address) -> String {
        let change = changes
            .functions
            .iter()
            .find(|change| change.entry == entry)
            .expect("function decompiled again");
        c_text(change.decompilation.as_ref().expect("decompilation"))
    }

    #[test]
    #[cfg_attr(windows, ignore = "the worker is not built on Windows")]
    fn a_dead_edit_worker_is_replaced_by_the_next_rename() {
        let dir = tempdir().unwrap();
        let Some(engine) = test_engine(dir.path()) else {
            return;
        };
        let OpenedProgram {
            program,
            mut session,
        } = engine.open(SAMPLE_ELF).unwrap();
        let (twice, mix, main) = (
            entry(&program, "twice"),
            entry(&program, "mix"),
            entry(&program, "main"),
        );

        session
            .edit(&rename(twice, "double"))
            .expect("first rename");
        signal_edit_worker(&session, "KILL");

        let changes = session.edit(&rename(mix, "blend")).expect("second rename");
        assert!(c_of(&changes, mix).contains("blend("));
        assert!(c_of(&changes, main).contains("blend("));
    }

    #[test]
    #[cfg_attr(windows, ignore = "the worker is not built on Windows")]
    fn a_worker_out_of_time_reports_that_and_is_replaced() {
        let dir = tempdir().unwrap();
        let Some(engine) = test_engine(dir.path()) else {
            return;
        };
        let OpenedProgram {
            program,
            mut session,
        } = engine.open(SAMPLE_ELF).unwrap();
        let (mix, main) = (entry(&program, "mix"), entry(&program, "main"));
        session.edit(&rename(mix, "blend")).expect("rename");
        signal_edit_worker(&session, "PROF");

        let [timed_out, next] = <[FunctionChange; 2]>::try_from(session.redecompile(&[mix, main]))
            .expect("both functions");
        assert_eq!(
            timed_out.decompilation,
            Some(Decompilation::Failed(
                "Decompilation timed out after 30 s.".into()
            ))
        );
        assert!(c_text(&next.decompilation.expect("main")).contains("blend("));
    }

    #[test]
    #[cfg_attr(windows, ignore = "the worker is not built on Windows")]
    fn a_comment_is_decompiled_into_its_function() {
        let dir = tempdir().unwrap();
        let Some(engine) = test_engine(dir.path()) else {
            return;
        };
        let OpenedProgram {
            program,
            mut session,
        } = engine.open(SAMPLE_ELF).unwrap();
        let main = program.functions.iter().find(|f| f.name == "main").unwrap();
        let call = main
            .instructions
            .iter()
            .find(|insn| insn.mnemonic.starts_with("CALL"))
            .expect("main calls")
            .address;
        let comment = Edit::Comment {
            address: call,
            text: "checks the constructor ran".into(),
        };
        let changes = session.edit(&comment).expect("comment");
        assert!(c_of(&changes, main.entry).contains("checks the constructor ran"));
    }

    #[test]
    #[cfg_attr(windows, ignore = "the worker is not built on Windows")]
    fn a_rename_that_cannot_be_saved_changes_nothing() {
        let dir = tempdir().unwrap();
        let Some(engine) = test_engine(dir.path()) else {
            return;
        };
        let OpenedProgram {
            program,
            mut session,
        } = engine.open(SAMPLE_ELF).unwrap();
        let (mix, main) = (entry(&program, "mix"), entry(&program, "main"));
        let EditFile::Owned { path, .. } = &session.file else {
            panic!("the session owns its edits");
        };
        let path = path.clone();
        let blocker = path.with_extension("json.tmp");
        fs::create_dir(&blocker).unwrap();

        let unsaved = session.edit(&rename(mix, "unsaved"));
        assert!(matches!(unsaved, Err(EditError::Lost(_))), "{unsaved:?}");
        fs::remove_dir(&blocker).unwrap();

        let changes = session.edit(&rename(main, "entry_main")).expect("rename");
        assert_eq!(session.index.current_name(mix), Some("mix"));
        assert!(c_of(&changes, main).contains("mix("));
        assert!(!fs::read_to_string(&path).unwrap().contains("unsaved"));
    }
}
