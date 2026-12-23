use std::{
    env,
    error::Error,
    fmt,
    path::{Path, PathBuf},
    sync::Arc,
    thread,
};

use reve_analysis::{BinaryAnalyzer, ElfError};
use reve_model::{Address, EngineSession as _, Program, StreamOutcome};

use crate::{
    edit_file::EditFile,
    edits,
    index::ProgramIndex,
    pool::{WorkQueue, WorkerPool, WorkerSpawnSpec},
    protocol::WorkerPayload,
    session::DecompilerSession,
};

const DEFAULT_ARCH_ID: &str = "x86:LE:64:default:gcc";
const DECOMPILE_BUDGET_SECS: u32 = 30;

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
        let edits_in = |base: PathBuf| base.join("reve").join("edits");
        let config = Self::with_edits_dir(dirs::data_local_dir().map(edits_in))?;
        // Edits used to live in the cache directory, where clearing caches deleted them.
        if let (Some(cache), Some(edits_dir)) = (dirs::cache_dir(), &config.edits_dir)
            && let Err(err) = edits::migrate_dir(&edits_in(cache), edits_dir)
        {
            eprintln!("moving edits out of the cache directory: {err}");
        }
        Some(config)
    }

    fn with_edits_dir(edits_dir: Option<PathBuf>) -> Option<Self> {
        let worker_bin = Self::find_worker_bin()?;
        let sleigh_home = Self::find_sleigh_home()?;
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
        let candidates = [
            env::var_os("REVE_SLEIGH_WORKER").map(PathBuf::from),
            Self::exe_dir().map(|dir| dir.join("reve-decompile-worker")),
            Self::built_here(option_env!("REVE_SLEIGH_WORKER")),
        ];
        candidates.into_iter().flatten().find(|bin| bin.is_file())
    }

    fn find_sleigh_home() -> Option<PathBuf> {
        let candidates = [
            env::var_os("REVE_SLEIGH_HOME").map(PathBuf::from),
            Self::exe_dir().map(|dir| dir.join("../Resources/sleigh")),
            Self::built_here(option_env!("REVE_SLEIGH_HOME")),
        ];
        candidates
            .into_iter()
            .flatten()
            .find(|home| Self::has_x86_sla(home))
    }

    fn exe_dir() -> Option<PathBuf> {
        Some(env::current_exe().ok()?.parent()?.to_path_buf())
    }

    /// `build.rs` paths point into the build machine's tree, so a release must never fall back to them.
    fn built_here(path: Option<&'static str>) -> Option<PathBuf> {
        path.filter(|_| cfg!(debug_assertions)).map(PathBuf::from)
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
        let (edit_file, saved_edits) = EditFile::open(edits_path);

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
            budget_secs: DECOMPILE_BUDGET_SECS,
            payload,
        };
        let stream =
            WorkerPool::start(spec.clone(), Arc::clone(&queue), total, self.config.workers);
        let session = DecompilerSession::new(spec, queue, stream, edit_file, saved_edits, index);

        Ok(OpenedProgram { program, session })
    }

    pub fn analyze(&self, binary: impl AsRef<Path>) -> Result<Program, EngineError> {
        let OpenedProgram {
            mut program,
            mut session,
        } = self.open(binary)?;
        if let Some(mut stream) = session.updates() {
            while let Some(batch) = stream.next_update() {
                program.fill(batch);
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
pub(crate) const SAMPLE_ELF: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../analysis/tests/fixtures/sample-nopie"
);

/// `None` after one stderr line when the worker is not built here; a failure under `CI`.
#[cfg(test)]
pub(crate) fn test_engine(edits_dir: &Path) -> Option<Engine> {
    // Not `discover`: that would move the developer's real edits out of their cache directory.
    let Some(mut config) = EngineConfig::with_edits_dir(Some(edits_dir.to_path_buf())) else {
        let why = "decompiler worker or SLEIGH specs not found; run scripts/bootstrap.py";
        assert!(env::var_os("CI").is_none(), "{why}");
        eprintln!("skipping worker-backed test: {why}");
        return None;
    };
    config.workers = 2;
    Some(Engine::new(config))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use reve_model::{Decompilation, Edit, EditError, TokenKind};
    use tempfile::tempdir;

    use super::*;
    use crate::markup::c_text;

    const BOOKMARK: Edit = Edit::Bookmark {
        address: Address(0x1000),
        on: true,
    };

    /// Bookmarks never reach the worker, so persistence is testable where none is built.
    fn workerless_engine(edits_dir: &Path) -> Engine {
        Engine::new(EngineConfig {
            worker_bin: "missing-worker".into(),
            sleigh_home: "missing-sleigh".into(),
            edits_dir: Some(edits_dir.to_path_buf()),
            workers: 1,
        })
    }

    fn edits_path(edits_dir: &Path, program: &Program) -> PathBuf {
        edits_dir.join(format!("{}.json", Engine::hex_digest(&program.sha256)))
    }

    #[test]
    #[cfg_attr(windows, ignore = "the worker is not built on Windows")]
    fn a_tail_call_is_shown_as_a_call_and_not_as_the_code_of_its_target() {
        let dir = tempdir().unwrap();
        let Some(engine) = test_engine(dir.path()) else {
            return;
        };
        let sample = SAMPLE_ELF.replace("sample-nopie", "sample-pie");
        let program = engine.analyze(sample).unwrap();

        let caller = program
            .functions
            .iter()
            .find(|function| function.name == "frame_dummy")
            .unwrap();
        let code = c_text(caller.decompilation.as_ref().unwrap());
        assert!(code.contains("register_tm_clones();"), "{code}");
    }

    #[test]
    #[cfg_attr(windows, ignore = "the worker is not built on Windows")]
    fn a_switch_shows_the_value_of_each_case() {
        let dir = tempdir().unwrap();
        let Some(engine) = test_engine(dir.path()) else {
            return;
        };
        let program = engine.analyze(SAMPLE_ELF).unwrap();
        let mut functions = program.functions.iter();
        let mix = functions.find(|function| function.name == "mix").unwrap();
        let code = c_text(mix.decompilation.as_ref().unwrap());
        assert!(code.contains("case 0:"), "{code}");
        assert!(code.contains("default:"), "{code}");
    }

    #[test]
    #[cfg_attr(windows, ignore = "the worker is not built on Windows")]
    fn types_and_strings_reach_the_code_that_uses_them() {
        let dir = tempdir().unwrap();
        let Some(engine) = test_engine(dir.path()) else {
            return;
        };
        let sample = SAMPLE_ELF.replace("sample-nopie", "sample-debug");
        let program = engine.analyze(sample).unwrap();

        let code = |name: &str| {
            let mut functions = program.functions.iter();
            let function = functions.find(|function| function.name == name).unwrap();
            c_text(function.decompilation.as_ref().unwrap())
        };
        let shift = code("shift");
        assert!(
            shift.contains("long shift(point *self,uint flags,uint color)"),
            "{shift}"
        );
        let main = code("main");
        assert!(main.contains("int main(int argc,char **argv)"), "{main}");
        assert!(main.contains("(point *)"), "{main}");
        assert!(main.contains(r#"log_line("%s %ld %f %ld\n","#), "{main}");
    }

    #[test]
    fn second_session_on_a_binary_refuses_edits_until_the_first_closes() {
        let dir = tempdir().unwrap();
        let engine = workerless_engine(dir.path());
        let mut first = engine.open(SAMPLE_ELF).unwrap().session;
        let mut second = engine.open(SAMPLE_ELF).unwrap().session;

        first
            .edit(&BOOKMARK)
            .expect("the first session owns the edits");
        let Err(EditError::Refused(why)) = second.edit(&BOOKMARK) else {
            panic!("the second session must refuse edits");
        };
        assert!(why.contains("another rêve session"), "{why}");

        drop((first, second));
        let mut reopened = engine.open(SAMPLE_ELF).unwrap();
        assert_eq!(reopened.program.bookmarks, [Address(0x1000)]);
        reopened
            .session
            .edit(&BOOKMARK)
            .expect("the lock was released");
    }

    #[test]
    fn unparseable_edits_are_set_aside_not_overwritten() {
        let dir = tempdir().unwrap();
        let engine = workerless_engine(dir.path());
        let path = edits_path(dir.path(), &engine.open(SAMPLE_ELF).unwrap().program);
        fs::write(&path, "{\"renames\": {\"4198\": \"parse_hea").unwrap();

        let mut opened = engine.open(SAMPLE_ELF).unwrap();
        assert!(opened.program.bookmarks.is_empty());
        opened
            .session
            .edit(&BOOKMARK)
            .expect("an empty session accepts edits");

        let kept: Vec<String> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|kept| *kept != path && kept.extension().is_some_and(|ext| ext == "json"))
            .map(|kept| fs::read_to_string(kept).unwrap())
            .collect();
        assert_eq!(kept, ["{\"renames\": {\"4198\": \"parse_hea"]);
    }

    #[test]
    fn edits_from_a_newer_version_are_never_overwritten() {
        let dir = tempdir().unwrap();
        let engine = workerless_engine(dir.path());
        let path = edits_path(dir.path(), &engine.open(SAMPLE_ELF).unwrap().program);
        let newer = "{\"version\": 99, \"renames\": [\"a shape this version cannot read\"]}";
        fs::write(&path, newer).unwrap();

        let mut session = engine.open(SAMPLE_ELF).unwrap().session;
        let Err(EditError::Refused(why)) = session.edit(&BOOKMARK) else {
            panic!("edits must be refused");
        };
        assert!(why.contains("newer version"), "{why}");
        drop(session);
        assert_eq!(fs::read_to_string(&path).unwrap(), newer);
    }

    #[test]
    #[cfg_attr(windows, ignore = "the worker is not built on Windows")]
    fn engine_streams_and_persists_live_edits() {
        let edits_dir = tempdir().unwrap();
        let Some(engine) = test_engine(edits_dir.path()) else {
            return;
        };
        let OpenedProgram {
            mut program,
            mut session,
        } = engine.open(SAMPLE_ELF).expect("open native engine");

        let main_fn = program
            .functions
            .iter()
            .find(|f| f.name == "main")
            .expect("main function");
        let main_entry = main_fn.entry;
        let first_insn = main_fn.instructions[0].address;

        let mut stream = session.updates().expect("updates stream");
        let mut main_decomp = None;
        while let Some(batch) = stream.next_update() {
            assert!(!batch.is_empty());
            if let Some((_, decomp)) = batch.into_iter().find(|(e, _)| *e == main_entry) {
                main_decomp = Some(decomp);
                break;
            }
        }
        let decomp = main_decomp.expect("main decompiled in stream");
        assert!(c_text(&decomp).contains("main("));
        let Decompilation::Succeeded { lines, .. } = &decomp else {
            unreachable!()
        };
        for kind in [TokenKind::Function, TokenKind::Keyword, TokenKind::Type] {
            let mut tokens = lines.iter().flat_map(|line| &line.tokens);
            assert!(
                tokens.any(|token| token.kind == kind),
                "no {kind:?} in main"
            );
        }
        drop(stream);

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
        assert!(c_text(recompiled).contains("entry_main("));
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

        Box::new(session).close().expect("close session");

        let OpenedProgram {
            program: reopened,
            session: reopened_session,
        } = engine.open(SAMPLE_ELF).expect("reopen native engine");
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
