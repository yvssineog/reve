use std::{
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::Instant,
};

use reve_model::Program;
use sha2::{Digest as _, Sha256};

use crate::{
    CancellationToken,
    config::GhidraConfig,
    error::ParserError,
    export::into_model,
    headless::{Launch, Mode, POLL_INTERVAL},
    project::{Kept, Lease, ProjectDir, Snapshot, load_snapshot},
    proto::reve::engine::v1 as wire,
    session::{Ghidra, GhidraSession},
};

/// The scripts and schema that shape a saved export; editing any of them
/// changes every cache key, so old entries are never loaded.
const EXPORT_SCRIPT: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/extension/ghidra_scripts/Export.java"
));
const DECOMPILER_POOL: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/extension/ghidra_scripts/DecompilerPool.java"
));
const SERVE_SCRIPT: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/extension/ghidra_scripts/Serve.java"
));
const SCHEMA: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/proto/engine.proto"));
/// The installed extension, relative to the Ghidra install. Ghidra writes the
/// export with its protobuf classes, so a stale build changes the output too.
pub(crate) const EXTENSION_JAR: &str =
    "Ghidra/Extensions/reve-ghidra-extension/lib/reve-ghidra-extension.jar";

/// Opens binaries in Ghidra Headless.
#[derive(Clone, Debug)]
pub struct GhidraAdapter {
    config: GhidraConfig,
}

/// A binary open in rêve: the program to show, and the Ghidra that makes this window's edits to it.
#[derive(Debug)]
pub struct Opened {
    /// The binary's functions and instructions, with the user's edits so far. Loaded from a
    /// saved export, it has every decompilation; straight from Ghidra it has none yet, and
    /// [`GhidraSession::decompilations`] brings them.
    pub program: Program,
    /// Ghidra on the binary's kept project. Edits wait while it starts, and are refused while
    /// another window has the binary.
    pub session: GhidraSession,
}

impl GhidraAdapter {
    /// Create an adapter using the supplied Ghidra installation and settings.
    ///
    /// This only stores the configuration; it does not launch Ghidra.
    pub fn new(config: GhidraConfig) -> Self {
        Self { config }
    }

    /// Whether `input` already has a readable saved export on disk so [`Self::open`] can return
    /// immediately without waiting on Ghidra analysis.
    pub fn is_cached(&self, input: impl AsRef<Path>) -> bool {
        let Ok(input) = fs::canonicalize(input.as_ref()) else {
            return false;
        };
        let Ok(digest) = digest(&input) else {
            return false;
        };
        let Some(projects) = ProjectDir::existing(&self.config.projects_dir, &hex(&digest)) else {
            return false;
        };
        let Ok(Some((kept, _))) = projects.kept() else {
            return false;
        };
        let Some(exports) = SavedExports::new(&self.config, &digest) else {
            return false;
        };
        let stem = hex(&exports.key.clone().chain_update(kept.attempt()).finalize());
        exports.directory.join(format!("{stem}.pb")).is_file()
    }

    /// Open `input` for one window, and return once its program can be shown: before Ghidra
    /// has decompiled it, unless a saved export had it whole.
    ///
    /// Cancellation and `config.timeout` kill Ghidra's process group.
    pub fn open(
        &self,
        input: impl AsRef<Path>,
        cancellation: &CancellationToken,
    ) -> Result<Opened, ParserError> {
        self.open_with(input.as_ref(), cancellation, true)
    }

    /// The whole program alone, for a tool that shows it once: [`Self::open`], without starting
    /// Ghidra for edits on a saved export, waited on until every decompilation is in, and closed
    /// again. Fails with Ghidra's exit and the end of its log when Ghidra stops before that.
    pub fn analyze(&self, input: impl AsRef<Path>) -> Result<Program, ParserError> {
        let Opened { program, session } =
            self.open_with(input.as_ref(), &CancellationToken::new(), false)?;
        session.complete(program)
    }

    fn open_with(
        &self,
        input: &Path,
        cancellation: &CancellationToken,
        edits: bool,
    ) -> Result<Opened, ParserError> {
        if cancellation.is_cancelled() {
            return Err(ParserError::Cancelled);
        }
        self.config.validate()?;
        let metadata =
            fs::metadata(input).map_err(|_| ParserError::InputNotFound(input.to_path_buf()))?;
        if !metadata.is_file() {
            return Err(ParserError::InputNotFile(input.to_path_buf()));
        }
        let input =
            fs::canonicalize(input).map_err(|_| ParserError::InputNotFound(input.to_path_buf()))?;
        let digest = digest(&input).map_err(|_| ParserError::InputNotFound(input.clone()))?;
        let binary = Binary {
            config: self.config.clone(),
            projects: ProjectDir::create(&self.config.projects_dir, &hex(&digest))?,
            exports: SavedExports::new(&self.config, &digest),
        };

        let deadline = Instant::now() + self.config.timeout;
        let (program, session) = loop {
            if cancellation.is_cancelled() {
                return Err(ParserError::Cancelled);
            }
            let lease = binary.projects.lease()?;
            let kept = binary.projects.kept()?;
            let saved = kept.as_ref().and_then(|(kept, _)| binary.load(kept));
            match (lease, kept, saved) {
                (Some(lease), Some((kept, location)), Some(program)) => {
                    break if edits {
                        (
                            program,
                            GhidraSession::cached(binary, lease, kept, &location),
                        )
                    } else {
                        (
                            program,
                            GhidraSession::refused("Opened without Ghidra.".into()),
                        )
                    };
                }
                (Some(lease), kept, _) => {
                    return self.open_in_ghidra(&input, digest, binary, lease, kept, cancellation);
                }
                (None, Some((on_screen, _)), Some(program)) => {
                    break (program, GhidraSession::held_elsewhere(binary, on_screen));
                }
                (None, ..) if Instant::now() < deadline => thread::sleep(POLL_INTERVAL),
                (None, ..) => return Err(ParserError::TimedOut(self.config.timeout)),
            }
        };
        Ok(Opened {
            program: Program {
                sha256: digest.into(),
                ..program
            },
            session,
        })
    }

    fn open_in_ghidra(
        &self,
        input: &Path,
        digest: Digest,
        binary: Binary,
        lease: Lease,
        kept: Option<(Kept, PathBuf)>,
        cancellation: &CancellationToken,
    ) -> Result<Opened, ParserError> {
        let shared = Arc::default();
        let (ghidra, program) = match kept {
            Some((kept, location)) => {
                let mut launch = Launch::start(&self.config, &location, Mode::Export, &shared)?;
                let program = launch.program(cancellation)?;
                (Ghidra::new(launch, binary, kept, lease), program)
            }
            None => {
                let mut attempt = binary.projects.attempt(&lease)?;
                let mut launch =
                    Launch::start(&self.config, attempt.path(), Mode::Import(input), &shared)?;
                let program = launch.program(cancellation)?;
                let kept = match binary.projects.keep(&lease, &mut attempt) {
                    Ok(kept) => kept,
                    Err(source) => {
                        drop(launch);
                        return Err(ParserError::ProjectDirectory {
                            path: attempt.path().to_owned(),
                            source,
                        });
                    }
                };
                (Ghidra::new(launch, binary, kept, lease), program)
            }
        };
        let session = GhidraSession::serving(ghidra, program.clone());
        if cancellation.is_cancelled() {
            return Err(ParserError::Cancelled);
        }
        Ok(Opened {
            program: model(program, digest),
            session,
        })
    }
}

/// One binary's projects and saved exports.
#[derive(Debug)]
pub(crate) struct Binary {
    pub(crate) config: GhidraConfig,
    pub(crate) projects: ProjectDir,
    exports: Option<SavedExports>,
}

/// The directory of saved exports, and the start of their keys: the binary's bytes, the scripts,
/// the schema, the installed extension and the Ghidra version. The kept project's state ends
/// each key. `None` when saved exports are off, or when the version or extension can't be found,
/// since a Ghidra upgrade or extension rebuild would then load stale entries.
#[derive(Debug)]
struct SavedExports {
    directory: PathBuf,
    key: Sha256,
}

impl Binary {
    pub(crate) fn snapshot(&self, kept: &Kept) -> Option<Snapshot> {
        let SavedExports { directory, key } = self.exports.as_ref()?;
        let stem = hex(&key.clone().chain_update(kept.attempt()).finalize());
        Some(Snapshot {
            program: directory.join(format!("{stem}.pb")),
            edits: directory.join(format!("{stem}.edits")),
        })
    }

    fn load(&self, kept: &Kept) -> Option<Program> {
        let snapshot = self.snapshot(kept)?;
        load_snapshot(&snapshot, kept.generation()).map(into_model)
    }
}

impl SavedExports {
    fn new(config: &GhidraConfig, digest: &Digest) -> Option<Self> {
        let directory = config.cache_dir.clone()?;
        let launcher = fs::canonicalize(&config.analyze_headless).ok()?;
        let install = launcher.parent()?.parent()?;
        let version = ghidra_version(install)?;
        let extension = fs::read(install.join(EXTENSION_JAR)).ok()?;
        let key = Sha256::new()
            .chain_update(digest)
            .chain_update(Sha256::digest(EXPORT_SCRIPT))
            .chain_update(Sha256::digest(DECOMPILER_POOL))
            .chain_update(Sha256::digest(SERVE_SCRIPT))
            .chain_update(Sha256::digest(SCHEMA))
            .chain_update(Sha256::digest(extension))
            .chain_update(version);
        Some(Self { directory, key })
    }
}

fn model(program: wire::Program, digest: Digest) -> Program {
    Program {
        sha256: digest.into(),
        ..into_model(program)
    }
}

/// A SHA-256 of a binary's bytes.
type Digest = sha2::digest::Output<Sha256>;

/// The SHA-256 of the file at `path`.
fn digest(path: &Path) -> io::Result<Digest> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    loop {
        match file.read(&mut buffer) {
            Ok(0) => return Ok(hasher.finalize()),
            Ok(read) => hasher.update(&buffer[..read]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

/// Lowercase hex with two digits per byte, the form sha2 0.10 gave project and export names.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// `application.version` of the Ghidra install at `install`.
fn ghidra_version(install: &Path) -> Option<String> {
    let properties =
        fs::read_to_string(install.join("Ghidra").join("application.properties")).ok()?;
    properties
        .lines()
        .find_map(|line| line.strip_prefix("application.version="))
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::ConfigError,
        export::{ExportError, read_export},
        session::EditError,
        test_support::{
            Serve, binary, changed, kept, launches, open, open_and_close, program, saved, setup,
        },
    };
    use reve_model::{Address, Edit};
    use std::{io::Write, sync::mpsc, time::Duration};

    fn rename() -> Edit {
        Edit::Rename {
            entry: Address(0x1000),
            name: "parse".into(),
        }
    }

    fn renamed() -> wire::Changes {
        wire::Changes {
            functions: vec![changed(0x1000, "parse", "void parse(void)")],
            ..wire::Changes::default()
        }
    }

    fn launcher_directory(config: &GhidraConfig) -> PathBuf {
        config.analyze_headless.parent().unwrap().to_owned()
    }

    fn names(directory: &Path) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    fn assert_nothing_kept(config: &GhidraConfig) {
        assert_eq!(
            names(&binary(config)),
            ["reve.lock"],
            "nothing is kept and no attempt is left"
        );
    }

    #[test]
    fn the_program_arrives_from_the_project_ghidra_made_and_edits_count_in_its_generation() {
        let (_temp, config, input) = setup("serve");
        let (mut opened, mut ghidra) = open(&config, &input);

        assert_eq!(opened.program.name, "demo");
        assert_eq!(
            opened.program.sha256,
            <[u8; 32]>::from(digest(&input).unwrap())
        );
        assert_eq!(launches(&config), ["-import"]);
        let kept_now = kept(&config).unwrap();
        let (attempt, generation) = kept_now.split_once(' ').unwrap();
        assert!(attempt.starts_with("a-"), "{kept_now}");
        assert_eq!(generation, "0");
        assert!(
            binary(&config)
                .join(attempt)
                .join("ReveAnalysis.gpr")
                .is_file()
        );
        assert_eq!(names(&binary(&config)), [attempt, "kept", "reve.lock"]);
        let before = saved(&config);
        assert_eq!(before.len(), 1);
        let base_bytes = fs::read(&before[0]).unwrap();

        let answering = thread::spawn(move || ghidra.answer(&renamed()));
        let changes = opened.session.edit(&rename()).unwrap();
        answering.join().unwrap();

        assert_eq!(changes.functions[0].name, "parse");
        assert_eq!(kept(&config).unwrap(), format!("{attempt} 1"));
        let after = saved(&config);
        assert_eq!(after, before, "the base export is kept, not rewritten");
        assert_eq!(fs::read(&after[0]).unwrap(), base_bytes);
        assert!(after[0].with_extension("edits").is_file());
        drop(opened);
        let reopened = GhidraAdapter::new(config.clone()).analyze(&input).unwrap();
        assert_eq!(reopened.functions[0].name, "parse");
        assert_eq!(
            launches(&config),
            ["-import"],
            "reopen replays the edit journal without starting Ghidra"
        );
    }

    #[test]
    fn ghidra_failing_before_the_program_keeps_nothing() {
        let (_temp, config, input) = setup("fail");
        match GhidraAdapter::new(config.clone()).open(&input, &CancellationToken::new()) {
            Err(ParserError::GhidraFailed { status, stdout, .. }) => {
                assert_eq!(status.code(), Some(23));
                assert!(stdout.contains("fake stdout") && stdout.contains("fake stderr"));
            }
            other => panic!("expected GhidraFailed, got {other:?}"),
        }
        assert_nothing_kept(&config);

        let (_temp, config, input) = setup("serve");
        let directory = launcher_directory(&config);
        let ghidra = thread::spawn(move || drop(Serve::connect(&directory)));
        let error = GhidraAdapter::new(config.clone())
            .open(&input, &CancellationToken::new())
            .unwrap_err();
        ghidra.join().unwrap();
        assert!(
            matches!(error, ParserError::GhidraFailed { .. }),
            "{error:?}"
        );
        assert_nothing_kept(&config);

        let (_temp, config, input) = setup("serve");
        let directory = launcher_directory(&config);
        let ghidra = thread::spawn(move || {
            let mut serve = Serve::connect(&directory);
            serve.stream.write_all(&[3, 0x0a, 0x04, 0x64]).unwrap();
            serve
        });
        let error = GhidraAdapter::new(config.clone())
            .open(&input, &CancellationToken::new())
            .unwrap_err();
        ghidra.join().unwrap();
        assert!(
            matches!(error, ParserError::Export(ExportError::Protobuf(_))),
            "{error:?}"
        );
        assert_nothing_kept(&config);
    }

    #[test]
    fn analyze_returns_the_whole_program_or_fails_with_the_stream() {
        let (_temp, config, input) = setup("serve");
        let ghidra = thread::spawn({
            let directory = launcher_directory(&config);
            move || {
                let mut serve = Serve::connect(&directory);
                serve.export();
                serve
            }
        });
        let whole = GhidraAdapter::new(config.clone()).analyze(&input).unwrap();
        ghidra.join().unwrap();
        assert!(whole.functions[0].decompilation.is_some());
        assert_eq!(
            read_export(&saved(&config)[0]).unwrap().functions,
            whole.functions
        );

        let (_temp, config, input) = setup("serve");
        let ghidra = thread::spawn({
            let directory = launcher_directory(&config);
            move || Serve::connect(&directory).send(&program())
        });
        let lost = GhidraAdapter::new(config.clone()).analyze(&input);
        ghidra.join().unwrap();
        assert!(
            matches!(lost, Err(ParserError::GhidraFailed { .. })),
            "{lost:?}"
        );
        assert!(saved(&config).is_empty());
    }

    #[test]
    fn analyze_stops_a_stream_that_outlasts_ghidras_deadline() {
        let (_temp, config, input) = setup("serve");
        let config = config.with_timeout(Duration::from_secs(3));
        let ghidra = thread::spawn({
            let directory = launcher_directory(&config);
            move || {
                let mut serve = Serve::connect(&directory);
                serve.send(&program());
                serve
            }
        });

        let late = GhidraAdapter::new(config.clone()).analyze(&input);
        let _silent = ghidra.join().unwrap();

        assert!(
            matches!(late, Err(ParserError::TimedOut(timeout)) if timeout == Duration::from_secs(3)),
            "{late:?}"
        );
        assert!(saved(&config).is_empty());
        #[cfg(unix)]
        crate::test_support::assert_launcher_child_stopped(&config);
    }

    #[test]
    fn analyze_says_so_when_ghidra_ends_the_stream_with_a_function_missing() {
        let (_temp, config, input) = setup("serve");
        let ghidra = thread::spawn({
            let directory = launcher_directory(&config);
            move || {
                let mut serve = Serve::connect(&directory);
                serve.send(&program());
                serve.done();
                serve
            }
        });

        let lost = GhidraAdapter::new(config.clone()).analyze(&input);
        let _ghidra = ghidra.join().unwrap();

        assert!(
            matches!(&lost, Err(ParserError::Export(ExportError::Io(why))) if why.kind() == io::ErrorKind::InvalidData),
            "{lost:?}"
        );
        assert!(saved(&config).is_empty());
    }

    #[test]
    fn a_project_that_cannot_be_kept_fails_the_open_and_is_removed() {
        let (_temp, config, input) = setup("serve");
        let ghidra = thread::spawn({
            let config = config.clone();
            move || {
                let mut serve = Serve::connect(&launcher_directory(&config));
                fs::create_dir(binary(&config).join("kept")).unwrap();
                serve.send(&program());
                serve
            }
        });

        let error = GhidraAdapter::new(config.clone())
            .open(&input, &CancellationToken::new())
            .unwrap_err();
        ghidra.join().unwrap();

        assert!(
            matches!(error, ParserError::ProjectDirectory { .. }),
            "{error:?}"
        );
        assert_eq!(
            names(&binary(&config)),
            ["kept", "reve.lock"],
            "the attempt is gone"
        );
        #[cfg(unix)]
        crate::test_support::assert_launcher_child_stopped(&config);
    }

    #[test]
    fn cancelling_during_the_export_kills_ghidra_and_keeps_nothing() {
        let (_temp, config, input) = setup("serve");
        let cancellation = CancellationToken::new();
        let ghidra = thread::spawn({
            let (directory, cancellation) = (launcher_directory(&config), cancellation.clone());
            move || {
                let serve = Serve::connect(&directory);
                cancellation.cancel();
                serve
            }
        });

        let started = Instant::now();
        let error = GhidraAdapter::new(config.clone())
            .open(&input, &cancellation)
            .unwrap_err();
        ghidra.join().unwrap();

        assert!(matches!(error, ParserError::Cancelled), "{error:?}");
        assert!(
            started.elapsed() < config.timeout / 2,
            "cancellation waited for the timeout"
        );
        assert_nothing_kept(&config);
        #[cfg(unix)]
        crate::test_support::assert_launcher_child_stopped(&config);
    }

    #[test]
    fn open_returns_before_launching_when_already_cancelled() {
        let (_temp, config, input) = setup("serve");
        let cancellation = CancellationToken::new();
        cancellation.cancel();

        assert!(matches!(
            GhidraAdapter::new(config.clone()).open(input, &cancellation),
            Err(ParserError::Cancelled)
        ));
        assert!(launches(&config).is_empty(), "Ghidra was launched");
        assert!(!config.projects_dir.exists());
    }

    #[test]
    fn open_stops_ghidra_after_the_configured_timeout() {
        let (_temp, config, input) = setup("timeout");
        let config = config.with_timeout(Duration::from_secs(2));

        assert!(matches!(
            GhidraAdapter::new(config.clone()).open(input, &CancellationToken::new()),
            Err(ParserError::TimedOut(timeout)) if timeout == Duration::from_secs(2)
        ));
        assert_nothing_kept(&config);
        #[cfg(unix)]
        crate::test_support::assert_launcher_child_stopped(&config);
    }

    #[test]
    fn two_opens_at_once_run_one_ghidra_and_the_second_takes_over_once_the_first_closes() {
        let (_temp, config, input) = setup("serve");
        let (send, sending) = mpsc::channel();
        let ghidra = thread::spawn({
            let directory = launcher_directory(&config);
            move || {
                let mut first = Serve::connect(&directory);
                sending.recv().unwrap();
                first.export();
                let mut second = Serve::connect(&directory);
                second.answer(&renamed());
                (first, second)
            }
        });
        let opening = || {
            let (config, input) = (config.clone(), input.clone());
            thread::spawn(move || {
                GhidraAdapter::new(config)
                    .open(input, &CancellationToken::new())
                    .unwrap()
            })
        };
        let first = opening();
        while launches(&config).is_empty() {
            thread::sleep(Duration::from_millis(10));
        }
        let second = opening();
        thread::sleep(POLL_INTERVAL * 3);
        send.send(()).unwrap();
        let first = first.join().unwrap();
        let mut second = second.join().unwrap();

        assert_eq!(second.program.name, "demo");
        assert!(
            second.session.decompilations().is_none(),
            "a program shown from the saved export has nothing to stream"
        );
        let shown = fs::read(&saved(&config)[0]).unwrap();
        let refused = second.session.edit(&rename());
        assert!(
            matches!(&refused, Err(EditError::Refused(why)) if why == "Another rêve window is editing this binary."),
            "{refused:?}"
        );
        assert_eq!(
            fs::read(&saved(&config)[0]).unwrap(),
            shown,
            "only the window holding the binary writes its saved export"
        );

        drop(first);
        let changes = second.session.edit(&rename()).unwrap();
        let (_, second_ghidra) = ghidra.join().unwrap();

        assert_eq!(changes.functions[0].name, "parse");
        assert_eq!(second_ghidra.mode(), "edit");
        assert_eq!(launches(&config), ["-import", "-process"]);
    }

    #[test]
    fn taking_over_is_refused_once_the_other_window_changed_the_binary() {
        let (_temp, config, input) = setup("serve");
        let (mut first, mut ghidra) = open(&config, &input);
        let mut second = GhidraAdapter::new(config.clone())
            .open(&input, &CancellationToken::new())
            .unwrap();
        let answering = thread::spawn(move || ghidra.answer(&renamed()));
        first.session.edit(&rename()).unwrap();
        answering.join().unwrap();
        drop(first);

        let refused = second.session.edit(&rename());

        assert!(
            matches!(&refused, Err(EditError::Refused(why)) if why == "Another window changed this binary; reopen it to edit it."),
            "{refused:?}"
        );
        assert_eq!(launches(&config), ["-import"]);
    }

    #[test]
    fn a_kept_project_without_a_saved_export_is_exported_not_imported_again() {
        let (_temp, config, input) = setup("serve");
        open_and_close(&config, &input);
        let kept_before = kept(&config);
        fs::remove_dir_all(config.cache_dir.as_ref().unwrap()).unwrap();

        let (opened, ghidra) = open(&config, &input);

        assert_eq!(opened.program.name, "demo");
        assert_eq!(ghidra.args[2..4], ["-process", "-noanalysis"]);
        assert_eq!(launches(&config), ["-import", "-process"]);
        assert_eq!(kept(&config), kept_before);
        assert_eq!(saved(&config).len(), 1, "the export is saved again");
    }

    #[test]
    fn a_ghidra_that_found_the_project_locked_is_started_again() {
        let (_temp, config, input) = setup("serve");
        open_and_close(&config, &input);
        fs::remove_dir_all(config.cache_dir.as_ref().unwrap()).unwrap();
        fs::write(config.analyze_headless.with_file_name("locked"), "").unwrap();

        let (opened, _ghidra) = open(&config, &input);

        assert_eq!(opened.program.name, "demo");
        assert_eq!(launches(&config), ["-import", "-process", "-process"]);
    }

    #[test]
    fn a_reopen_shows_the_saved_export_before_ghidra_connects_and_the_first_edit_waits_for_it() {
        let (_temp, config, input) = setup("serve");
        open_and_close(&config, &input);
        let (connect, connecting) = mpsc::channel();
        let ghidra = thread::spawn({
            let directory = launcher_directory(&config);
            move || {
                connecting.recv().unwrap();
                let mut serve = Serve::connect(&directory);
                serve.answer(&renamed());
                serve
            }
        });

        let mut opened = GhidraAdapter::new(config.clone())
            .open(&input, &CancellationToken::new())
            .unwrap();
        assert_eq!(opened.program.name, "demo");
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(300));
            connect.send(()).unwrap();
        });
        let changes = opened.session.edit(&rename()).unwrap();
        let ghidra = ghidra.join().unwrap();

        assert_eq!(changes.functions[0].name, "parse");
        assert_eq!(ghidra.mode(), "edit");
        assert_eq!(ghidra.args[2..4], ["-process", "-noanalysis"]);
        assert_eq!(launches(&config), ["-import", "-process"]);
    }

    #[test]
    fn a_reopen_whose_ghidra_cannot_start_still_shows_the_program() {
        let (_temp, config, input) = setup("serve");
        open_and_close(&config, &input);
        let broken = config.analyze_headless.with_file_name("not a launcher");
        fs::write(&broken, "").unwrap();
        let config = GhidraConfig {
            analyze_headless: broken,
            ..config
        };

        let mut opened = GhidraAdapter::new(config)
            .open(&input, &CancellationToken::new())
            .unwrap();
        let refused = opened.session.edit(&rename());

        assert_eq!(opened.program.name, "demo");
        assert!(
            matches!(&refused, Err(EditError::Refused(why)) if why.starts_with("Ghidra couldn't open the binary for edits")),
            "{refused:?}"
        );
    }

    #[test]
    fn the_saved_export_is_reused_until_the_binary_or_extension_changes() {
        let (temp, config, input) = setup("serve");
        drop(open(&config, &input));
        let adapter = GhidraAdapter::new(config.clone());

        assert_eq!(adapter.analyze(&input).unwrap().name, "demo");
        assert_eq!(
            launches(&config),
            ["-import"],
            "analyze loads the saved export and starts no Ghidra"
        );

        fs::write(&input, b"edited fake ELF input").unwrap();
        drop(open(&config, &input));
        assert_eq!(
            launches(&config),
            ["-import", "-import"],
            "new bytes are a new binary"
        );

        let extension = temp.path().join("fake Ghidra").join(EXTENSION_JAR);
        fs::write(extension, b"rebuilt fake extension").unwrap();
        drop(open(&config, &input));
        assert_eq!(
            launches(&config),
            ["-import", "-import", "-process"],
            "a rebuilt extension exports the kept project again"
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_binary_is_let_go_only_once_ghidra_is_reaped() {
        let (_temp, config, input) = setup("serve");
        let (opened, _ghidra) = open(&config, &input);
        let pid = fs::read_to_string(config.analyze_headless.with_file_name("launcher.pid"))
            .unwrap()
            .trim()
            .to_owned();
        let projects = crate::test_support::projects(&config);
        let waiting = thread::spawn(move || {
            loop {
                if projects.lease().unwrap().is_some() {
                    return crate::test_support::process_state(&pid);
                }
                thread::sleep(Duration::from_millis(1));
            }
        });

        drop(opened);

        let state = waiting.join().unwrap();
        assert!(
            state.is_empty(),
            "Ghidra was in state {state} when the lease went"
        );
    }

    #[test]
    fn open_rejects_missing_input_before_creating_a_project() {
        let (_temp, config, _input) = setup("serve");
        let missing = config.projects_dir.join("does-not-exist.elf");

        assert!(matches!(
            GhidraAdapter::new(config.clone()).analyze(&missing),
            Err(ParserError::InputNotFound(_))
        ));
        assert!(!config.projects_dir.exists());
    }

    #[test]
    fn open_rejects_a_directory_as_input() {
        let (temp, config, _input) = setup("serve");

        assert!(matches!(
            GhidraAdapter::new(config).analyze(temp.path()),
            Err(ParserError::InputNotFile(_))
        ));
    }

    #[test]
    fn open_reports_invalid_configuration() {
        let (temp, config, input) = setup("serve");
        let bad_config =
            GhidraConfig::new(temp.path().join("missing launcher"), &config.projects_dir);

        assert!(matches!(
            GhidraAdapter::new(bad_config).analyze(input),
            Err(ParserError::Configuration(ConfigError::HeadlessNotFound(_)))
        ));
    }

    #[test]
    fn saved_names_keep_the_lowercase_hex_of_the_digest() {
        assert_eq!(
            hex(&Sha256::digest(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
