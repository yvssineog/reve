use std::{
    env,
    error::Error,
    fmt, fs,
    path::{Path, PathBuf},
    sync::Arc,
    thread,
};

use reve_analysis::{BinaryAnalyzer, ElfError};
use reve_model::{Address, EngineSession as _, Program, ProgramUpdate, StreamOutcome};

use crate::{
    edits::EditStore,
    index::ProgramIndex,
    pool::{WorkQueue, WorkerPool, WorkerSpawnSpec},
    protocol::WorkerPayload,
    session::DecompilerSession,
};

const DEFAULT_ARCH_ID: &str = "x86:LE:64:default:gcc";

#[derive(Debug)]
pub enum EngineError {
    Elf(ElfError),
    Unavailable(String),
    Cancelled,
    Io(std::io::Error),
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Elf(err) => write!(f, "{err}"),
            Self::Unavailable(msg) => f.write_str(msg),
            Self::Cancelled => f.write_str("analysis cancelled"),
            Self::Io(err) => write!(f, "decompiler I/O error: {err}"),
        }
    }
}

impl Error for EngineError {}

impl From<ElfError> for EngineError {
    fn from(err: ElfError) -> Self {
        Self::Elf(err)
    }
}

impl From<std::io::Error> for EngineError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

#[derive(Clone, Debug)]
pub struct EngineConfig {
    pub worker_bin: PathBuf,
    pub sleigh_home: PathBuf,
    pub edits_dir: Option<PathBuf>,
    pub workers: usize,
}

impl EngineConfig {
    pub fn discover() -> Option<Self> {
        let worker_bin = Self::find_worker_bin()?;
        let sleigh_home = Self::find_sleigh_home()?;
        let edits_dir = dirs::cache_dir().map(|c| c.join("reve").join("edits"));
        let workers = thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(1, 8);
        Some(Self {
            worker_bin,
            sleigh_home,
            edits_dir,
            workers,
        })
    }

    fn find_worker_bin() -> Option<PathBuf> {
        if let Ok(path) = env::var("REVE_SLEIGH_WORKER") {
            let p = PathBuf::from(path);
            if p.is_file() {
                return Some(p);
            }
        }
        if let Ok(exe) = env::current_exe()
            && let Some(dir) = exe.parent()
        {
            let sibling = dir.join("reve-decompile-worker");
            if sibling.is_file() {
                return Some(sibling);
            }
        }
        if let Some(compiled) = option_env!("REVE_SLEIGH_WORKER") {
            let p = PathBuf::from(compiled);
            if p.is_file() {
                return Some(p);
            }
        }
        None
    }

    fn find_sleigh_home() -> Option<PathBuf> {
        for var in ["REVE_SLEIGH_HOME", "REVE_GHIDRA_DIR", "GHIDRA_INSTALL_DIR"] {
            if let Ok(val) = env::var(var) {
                let p = PathBuf::from(val);
                if Self::has_x86_sla(&p) {
                    return Some(p);
                }
            }
        }
        if let Ok(exe) = env::current_exe()
            && let Some(dir) = exe.parent()
        {
            let bundled = dir.join("../Resources/sleigh");
            if Self::has_x86_sla(&bundled) {
                return Some(bundled);
            }
        }
        if let Some(compiled) = option_env!("REVE_SLEIGH_HOME") {
            let p = PathBuf::from(compiled);
            if Self::has_x86_sla(&p) {
                return Some(p);
            }
        }
        if let Ok(cwd) = env::current_dir()
            && let Some(found) = Self::scan_tools(&cwd)
        {
            return Some(found);
        }
        None
    }

    fn scan_tools(root: &Path) -> Option<PathBuf> {
        let sleigh = root.join(".tools/sleigh");
        if Self::has_x86_sla(&sleigh) {
            return Some(sleigh);
        }
        let entries = fs::read_dir(root.join(".tools/ghidra")).ok()?;
        let mut dirs: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| Self::has_x86_sla(p))
            .collect();
        dirs.sort();
        dirs.pop()
    }

    fn has_x86_sla(root: &Path) -> bool {
        root.join("Ghidra/Processors/x86/data/languages/x86-64.sla")
            .is_file()
    }
}

pub struct OpenedProgram {
    pub program: Program,
    pub session: DecompilerSession,
}

/// Coordinates static binary analysis and parallel C++ SLEIGH decompilation.
#[derive(Clone, Debug)]
pub struct Engine {
    config: EngineConfig,
}

impl Engine {
    pub fn new(config: EngineConfig) -> Self {
        Self { config }
    }

    pub fn discover() -> Option<Self> {
        EngineConfig::discover().map(Self::new)
    }

    pub fn config(&self) -> &EngineConfig {
        &self.config
    }

    pub fn open(&self, binary: impl AsRef<Path>) -> Result<OpenedProgram, EngineError> {
        let elf = BinaryAnalyzer::load(binary)?;
        let mut program = BinaryAnalyzer::analyze_image(&elf);

        let edits_path = self
            .config
            .edits_dir
            .as_ref()
            .map(|dir| dir.join(format!("{}.json", Self::hex_digest(&program.sha256))));
        let saved_edits = edits_path
            .as_deref()
            .map(EditStore::load)
            .unwrap_or_default();

        // Build index before applying edits so restore-on-clear keeps original names and strings.
        let index = ProgramIndex::from_program(&program, &saved_edits);
        saved_edits.apply_to_program(&mut program);

        let payload = WorkerPayload::from_program(&elf, &program, &index, &saved_edits);
        let entries: Vec<Address> = program
            .functions
            .iter()
            .filter(|f| !f.instructions.is_empty())
            .map(|f| f.entry)
            .collect();
        let total = entries.len();
        let initial_focus = program.start.and_then(|start| {
            program
                .functions
                .iter()
                .find(|f| f.entry == start || f.instructions.iter().any(|i| i.address == start))
                .map(|f| f.entry)
        });

        let queue = Arc::new(WorkQueue::new(entries, initial_focus));
        let spec = WorkerSpawnSpec {
            worker_bin: self.config.worker_bin.clone(),
            sleigh_home: self.config.sleigh_home.clone(),
            arch_id: DEFAULT_ARCH_ID.to_owned(),
            payload,
        };
        let stream =
            WorkerPool::start(spec.clone(), Arc::clone(&queue), total, self.config.workers);
        let session = DecompilerSession::new(spec, queue, stream, edits_path, saved_edits, index);

        Ok(OpenedProgram { program, session })
    }

    pub fn analyze(&self, binary: impl AsRef<Path>) -> Result<Program, EngineError> {
        let OpenedProgram {
            mut program,
            mut session,
        } = self.open(binary)?;
        if let Some(mut stream) = session.updates() {
            while let Some(update) = stream.next_update() {
                match update {
                    ProgramUpdate::Program(next) => program = *next,
                    ProgramUpdate::Decompiled(batch) => program.fill(batch),
                }
            }
            if let Some(StreamOutcome::Lost(err)) = stream.outcome() {
                return Err(EngineError::Io(std::io::Error::other(err.to_string())));
            }
        }
        let _ = Box::new(session).close();
        Ok(program)
    }

    fn hex_digest(bytes: &[u8; 32]) -> String {
        let mut out = String::with_capacity(64);
        for b in bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use reve_model::{DecompilationStatus, Edit};
    use tempfile::tempdir;

    use super::*;

    fn find_sample_elf(config: &EngineConfig) -> Option<PathBuf> {
        let direct = config
            .sleigh_home
            .join("GPL/DemanglerGnu/os/linux_x86_64/demangler_gnu_v2_41");
        if direct.is_file() {
            return Some(direct);
        }
        let tools_dir = config.sleigh_home.parent()?.join("ghidra");
        for entry in fs::read_dir(tools_dir).ok()?.flatten() {
            let candidate = entry
                .path()
                .join("GPL/DemanglerGnu/os/linux_x86_64/demangler_gnu_v2_41");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        None
    }

    #[test]
    fn engine_streams_and_persists_live_edits() {
        let Some(mut config) = EngineConfig::discover() else {
            return;
        };
        let Some(binary) = find_sample_elf(&config) else {
            return;
        };
        let edits_dir = tempdir().unwrap();
        config.edits_dir = Some(edits_dir.path().to_path_buf());
        config.workers = 2;

        let engine = Engine::new(config);
        let OpenedProgram {
            mut program,
            mut session,
        } = engine.open(&binary).expect("open native engine");

        let main_fn = program
            .functions
            .iter()
            .find(|f| f.name == "main")
            .expect("main function");
        let main_entry = main_fn.entry;
        let first_insn = main_fn.instructions[0].address;

        let mut stream = session.updates().expect("updates stream");
        let mut main_decomp = None;
        let mut seen = 0usize;
        while let Some(update) = stream.next_update() {
            match update {
                ProgramUpdate::Decompiled(batch) => {
                    assert!(!batch.is_empty());
                    seen += batch.len();
                    if let Some((_, decomp)) = batch.into_iter().find(|(e, _)| *e == main_entry) {
                        main_decomp = Some(decomp);
                        break;
                    }
                }
                other => panic!("expected Decompiled batch, got {other:?}"),
            }
        }
        let decomp = main_decomp.expect("main decompiled in stream");
        assert!(seen < program.functions.len() / 2);
        assert_eq!(decomp.status, DecompilationStatus::Succeeded);
        assert!(decomp.c_code.contains("main("));
        assert!(!decomp.lines.is_empty());
        drop(stream);

        let t_edit = Instant::now();
        let rename_changes = session
            .edit(&Edit::Rename {
                entry: main_entry,
                name: "entry_main".into(),
            })
            .expect("rename");
        assert_eq!(rename_changes.functions[0].name, "entry_main");
        let recompiled = rename_changes.functions[0]
            .decompilation
            .as_ref()
            .expect("re-decompiled main");
        assert!(recompiled.c_code.contains("entry_main("));
        program.apply(&rename_changes);

        let comment_changes = session
            .edit(&Edit::Comment {
                address: first_insn,
                text: "native comment".into(),
            })
            .expect("comment");
        program.apply(&comment_changes);

        let bm_changes = session
            .edit(&Edit::Bookmark {
                address: first_insn,
                on: true,
            })
            .expect("bookmark");
        program.apply(&bm_changes);
        assert!(t_edit.elapsed().as_secs() < 5);

        Box::new(session).close().expect("close session");

        let OpenedProgram {
            program: reopened,
            session: reopened_session,
        } = engine.open(&binary).expect("reopen native engine");
        let reopened_main = reopened
            .functions
            .iter()
            .find(|f| f.entry == main_entry)
            .unwrap();
        assert_eq!(reopened_main.name, "entry_main");
        assert_eq!(
            reopened_main.instructions[0].comment.as_deref(),
            Some("native comment")
        );
        assert!(reopened.bookmarks.contains(&first_insn));
        Box::new(reopened_session).close().expect("close reopened");
    }
}
