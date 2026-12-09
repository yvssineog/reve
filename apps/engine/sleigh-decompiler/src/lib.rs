//! Direct Rust → Ghidra native Apache-2.0 C++ `SleighArchitecture` decompiler engine.
//!
//! Combines `reve-native`'s sub-second x86-64 ELF loader/disassembler/analysis passes with a pool
//! of warm native C++ `SleighArchitecture` workers — eliminating the JVM, `analyzeHeadless`, and
//! `.gpr`/`.rep/` projects for Linux ELF x86-64 binaries.

pub mod markup;
pub mod pool;
pub mod session;
pub mod worker;

use std::{
    env,
    error::Error,
    fmt, fs,
    path::{Path, PathBuf},
    sync::Arc,
    thread,
};

use reve_analysis::{BinaryAnalyzer, ElfError, ElfImage};
use reve_model::{Address, Program, ProgramUpdate, StreamOutcome};

use crate::{
    pool::{SharedQueue, SleighStream, WorkerSpawnSpec},
    session::{SessionIndex, SidecarEdits, SleighSession},
    worker::{CommentInit, FuncInit, FuncProtoInit, GlobalInit, SegmentInit, WorkerInit},
};

const DEFAULT_ARCH_ID: &str = "x86:LE:64:default:gcc";

/// Errors produced by [`SleighEngine`].
#[derive(Debug)]
pub enum SleighError {
    Elf(ElfError),
    Unavailable(String),
    Cancelled,
    Io(std::io::Error),
}

impl fmt::Display for SleighError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Elf(err) => write!(f, "{err}"),
            Self::Unavailable(msg) => f.write_str(msg),
            Self::Cancelled => f.write_str("analysis cancelled"),
            Self::Io(err) => write!(f, "decompiler I/O error: {err}"),
        }
    }
}

impl Error for SleighError {}

impl From<ElfError> for SleighError {
    fn from(err: ElfError) -> Self {
        Self::Elf(err)
    }
}

impl From<std::io::Error> for SleighError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

/// Configuration for [`SleighEngine`].
#[derive(Clone, Debug)]
pub struct SleighConfig {
    /// Path to the compiled native `reve-decompile-worker` binary.
    pub worker_bin: PathBuf,
    /// Path to a Ghidra distribution (or directory containing `Ghidra/Processors/.../*.ldefs`).
    pub sleigh_home: PathBuf,
    /// Optional directory where user edits (`<sha256>.json`) are persisted.
    pub edits_dir: Option<PathBuf>,
    /// Number of parallel warm decompiler worker processes to spawn.
    pub workers: usize,
}

impl SleighConfig {
    /// Discover the native `reve-decompile-worker` and SLEIGH processor specs from environment
    /// variables, compile-time build outputs, or standard workspace locations. Returns `None`
    /// when the native worker has not been built or SLEIGH specs are unavailable.
    pub fn discover() -> Option<Self> {
        let worker_bin = find_worker_bin()?;
        let sleigh_home = find_sleigh_home()?;
        let edits_dir = default_edits_dir();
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
}

/// Result of opening a binary with [`SleighEngine`]: immediately ready Listing [`Program`] plus
/// a live [`SleighSession`] streaming native C++ decompilations and handling edits.
pub struct OpenedNative {
    pub program: Program,
    pub session: SleighSession,
}

/// Zero-JVM native analysis and Sleigh decompilation engine for Linux ELF x86-64 binaries.
#[derive(Clone, Debug)]
pub struct SleighEngine {
    config: SleighConfig,
}

impl SleighEngine {
    pub fn new(config: SleighConfig) -> Self {
        Self { config }
    }

    /// Discover a ready-to-run native Sleigh engine on this machine, or `None` if unavailable.
    pub fn discover() -> Option<Self> {
        SleighConfig::discover().map(Self::new)
    }

    pub fn config(&self) -> &SleighConfig {
        &self.config
    }

    /// Open `binary` natively: returns the full analyzed Listing [`Program`] in ~10–180 ms and
    /// immediately begins parallel cursor-steered C++ Sleigh decompilation in the background.
    pub fn open(&self, binary: impl AsRef<Path>) -> Result<OpenedNative, SleighError> {
        let elf = BinaryAnalyzer::load(binary)?;
        let mut program = BinaryAnalyzer::analyze_image(&elf);

        let edits_path = self
            .config
            .edits_dir
            .as_ref()
            .map(|dir| dir.join(format!("{}.json", hex_digest(&program.sha256))));
        let saved_edits = edits_path
            .as_deref()
            .map(SidecarEdits::load)
            .unwrap_or_default();

        // Build index before applying edits so `original_names` & `original_strings` retain the
        // untouched defaults for restore-on-clear.
        let index = SessionIndex::from_program(&program, &saved_edits);
        saved_edits.apply_to_program(&mut program);

        let init = build_worker_init(&elf, &program, &index, &saved_edits);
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

        let queue = Arc::new(SharedQueue::new(entries, initial_focus));
        let spec = WorkerSpawnSpec {
            worker_bin: self.config.worker_bin.clone(),
            sleigh_home: self.config.sleigh_home.clone(),
            arch_id: DEFAULT_ARCH_ID.to_owned(),
            init,
        };
        let stream =
            SleighStream::start(spec.clone(), Arc::clone(&queue), total, self.config.workers);
        let session = SleighSession::new(spec, queue, stream, edits_path, saved_edits, index);

        Ok(OpenedNative { program, session })
    }

    /// Analyze and decompile every function in `binary` end-to-end, returning the completed
    /// [`Program`].
    pub fn analyze(&self, binary: impl AsRef<Path>) -> Result<Program, SleighError> {
        use reve_model::EngineSession as _;
        let OpenedNative {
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
                return Err(SleighError::Io(std::io::Error::other(err.to_string())));
            }
        }
        let _ = Box::new(session).close();
        Ok(program)
    }
}

fn build_worker_init(
    elf: &ElfImage,
    program: &Program,
    index: &SessionIndex,
    edits: &SidecarEdits,
) -> WorkerInit {
    let segments: Vec<SegmentInit<'_>> = elf
        .segments
        .iter()
        .map(|seg| SegmentInit {
            vaddr: seg.vaddr,
            mem_size: seg.mem_size,
            flags: u8::from(seg.read) | (u8::from(seg.write) << 1) | (u8::from(seg.exec) << 2),
            data: &seg.data,
        })
        .collect();

    // Mark read-only allocated sections (`.rodata`, `.data.rel.ro`, etc.) as `Varnode::readonly`
    // so Ghidra's C++ decompiler automatically resolves string literals and switch jump tables.
    let mut readonly_ranges: Vec<(u64, u64)> = elf
        .sections
        .iter()
        .filter(|sec| !sec.write && !sec.exec && sec.size > 0)
        .map(|sec| (sec.vaddr, sec.vaddr.saturating_add(sec.size - 1)))
        .collect();
    if readonly_ranges.is_empty() {
        for seg in &elf.segments {
            if seg.read && !seg.write && seg.mem_size > 0 {
                readonly_ranges.push((seg.vaddr, seg.vaddr.saturating_add(seg.mem_size - 1)));
            }
        }
    }

    let funcs: Vec<FuncInit> = program
        .functions
        .iter()
        .map(|f| {
            let sig_head = f.signature.as_ref().map_or("", |s| s.head.as_str());
            let is_thunk = sig_head.starts_with("thunk ");
            let is_thiscall = sig_head.contains("__thiscall ");
            let proto = if is_thunk {
                f.signature.as_ref().and_then(parse_thunk_proto)
            } else {
                None
            };
            FuncInit {
                entry: f.entry.0,
                is_noreturn: sig_head.contains("noreturn "),
                is_thunk,
                is_thiscall,
                namespace: f.namespace.clone(),
                name: f.name.clone(),
                proto,
            }
        })
        .collect();

    let globals: Vec<GlobalInit> = elf
        .symbols
        .iter()
        .filter(|sym| !sym.is_function && !sym.is_external && sym.address.0 != 0)
        .map(|sym| GlobalInit {
            addr: sym.address.0,
            size: sym.size.min(u32::MAX as u64) as u32,
            name: sym
                .demangled
                .as_ref()
                .map(|d| d.name.clone())
                .unwrap_or_else(|| sym.raw_name.clone()),
        })
        .collect();

    let comments: Vec<CommentInit> = edits
        .comments
        .iter()
        .filter_map(|(&addr, text)| {
            let &func_entry = index.insn_to_func.get(&Address(addr))?;
            Some(CommentInit {
                func_entry: func_entry.0,
                addr,
                text: text.clone(),
            })
        })
        .collect();

    WorkerInit::encode(&segments, &readonly_ranges, &funcs, &globals, &comments)
}

fn parse_thunk_proto(sig: &reve_model::Signature) -> Option<FuncProtoInit> {
    let mut ret = sig.head.trim();
    for prefix in ["thunk ", "inline ", "noreturn "] {
        if let Some(rest) = ret.strip_prefix(prefix) {
            ret = rest.trim_start();
        }
    }
    for cc in [" __thiscall", " __stdcall", " __cdecl", " __fastcall"] {
        if let Some(rest) = ret.strip_suffix(cc) {
            ret = rest.trim_end();
        }
    }
    let params_raw = sig.parameters.trim();
    if (ret.is_empty() || ret == "undefined") && params_raw.is_empty() {
        return None;
    }

    let mut params = Vec::new();
    let mut varargs = false;
    if !params_raw.is_empty() && params_raw != "void" {
        for item in params_raw.split(',') {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            if item == "..." {
                varargs = true;
                break;
            }
            let Some(split) = item.rfind(' ') else {
                continue;
            };
            let ty = item[..split].trim();
            let name = item[split + 1..].trim();
            if !ty.is_empty() && !name.is_empty() {
                params.push((ty.to_owned(), name.to_owned()));
            }
        }
    }

    Some(FuncProtoInit {
        ret_type: ret.to_owned(),
        params,
        varargs,
    })
}

fn find_worker_bin() -> Option<PathBuf> {
    if let Ok(path) = env::var("REVE_SLEIGH_WORKER") {
        let p = PathBuf::from(path);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Some(compiled) = option_env!("REVE_SLEIGH_WORKER") {
        let p = PathBuf::from(compiled);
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
    None
}

fn find_sleigh_home() -> Option<PathBuf> {
    for var in ["REVE_SLEIGH_HOME", "REVE_GHIDRA_DIR", "GHIDRA_INSTALL_DIR"] {
        if let Ok(val) = env::var(var) {
            let p = PathBuf::from(val);
            if has_x86_sla(&p) {
                return Some(p);
            }
        }
    }
    if let Some(compiled) = option_env!("REVE_SLEIGH_HOME") {
        let p = PathBuf::from(compiled);
        if has_x86_sla(&p) {
            return Some(p);
        }
    }
    if let Ok(cwd) = env::current_dir()
        && let Some(found) = scan_tools_ghidra(&cwd)
    {
        return Some(found);
    }
    None
}

fn scan_tools_ghidra(root: &Path) -> Option<PathBuf> {
    let sleigh = root.join(".tools/sleigh");
    if has_x86_sla(&sleigh) {
        return Some(sleigh);
    }
    let tools = root.join(".tools/ghidra");
    let entries = fs::read_dir(tools).ok()?;
    let mut dirs: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| has_x86_sla(p))
        .collect();
    dirs.sort();
    dirs.pop()
}

fn has_x86_sla(ghidra_root: &Path) -> bool {
    ghidra_root
        .join("Ghidra/Processors/x86/data/languages/x86-64.sla")
        .is_file()
}

fn default_edits_dir() -> Option<PathBuf> {
    dirs::cache_dir().map(|c| c.join("reve").join("native-edits"))
}

fn hex_digest(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use reve_model::{DecompilationStatus, Edit, EngineSession as _};
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn parse_thunk_proto_extracts_libc_and_varargs() {
        let sig = reve_model::Signature {
            head: "thunk int ".into(),
            parameters: "char * __format, ...".into(),
        };
        let proto = parse_thunk_proto(&sig).unwrap();
        assert_eq!(proto.ret_type, "int");
        assert_eq!(proto.params, vec![("char *".into(), "__format".into())]);
        assert!(proto.varargs);

        let unknown = reve_model::Signature {
            head: "thunk undefined ".into(),
            parameters: String::new(),
        };
        assert!(parse_thunk_proto(&unknown).is_none());
    }

    #[test]
    fn native_sleigh_decompiler_streams_and_persists_live_edits() {
        let Some(mut config) = SleighConfig::discover() else {
            // Fresh checkout without `.tools/ghidra` bootstrapped: skip native worker test.
            return;
        };
        let binary = config
            .sleigh_home
            .join("GPL/DemanglerGnu/os/linux_x86_64/demangler_gnu_v2_41");
        if !binary.is_file() {
            return;
        }
        let edits_dir = tempdir().unwrap();
        config.edits_dir = Some(edits_dir.path().to_path_buf());
        config.workers = 2;

        let engine = SleighEngine::new(config);
        let OpenedNative {
            mut program,
            mut session,
        } = engine.open(&binary).expect("open native sleigh");

        let main_fn = program
            .functions
            .iter()
            .find(|f| f.name == "main")
            .expect("main function");
        let main_entry = main_fn.entry;
        let first_insn = main_fn.instructions[0].address;

        // Stream until `main` arrives; `main` sits near the end of the binary by address, so
        // receiving it well before the stream finishes verifies initial-focus prioritization even
        // while another worker clears tiny PLT thunks concurrently.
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
        assert!(
            seen < program.functions.len() / 2,
            "expected main to be prioritized, but arrived after {seen}/{} functions",
            program.functions.len()
        );
        assert_eq!(decomp.status, DecompilationStatus::Succeeded);
        assert!(decomp.c_code.contains("main("));
        assert!(!decomp.lines.is_empty());
        drop(stream);

        // Live rename, comment, and bookmark should complete in milliseconds.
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
        assert!(
            t_edit.elapsed().as_secs() < 5,
            "live edits took {:?}",
            t_edit.elapsed()
        );

        Box::new(session).close().expect("close session");

        // Reopen with the same edits sidecar directory and verify persistence.
        let OpenedNative {
            program: reopened,
            session: reopened_session,
        } = engine.open(&binary).expect("reopen native sleigh");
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
