//! High-level operation that runs Ghidra and returns the shared Rust model.

use std::{
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
};

use reve_model::Program;
use sha2::{Digest as _, Sha256};

use crate::{
    CancellationToken,
    config::GhidraConfig,
    error::ParserError,
    export,
    headless::{PROJECT_NAME, Source, run_headless},
    job::JobDirectory,
    session::GhidraSession,
};

/// The exporter and schema that shape a saved analysis; editing either
/// changes every cache key, so old entries are never loaded.
const EXPORT_SCRIPT: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/ghidra-extension/ghidra_scripts/Export.java"
));
const DECOMPILER_POOL: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/ghidra-extension/ghidra_scripts/DecompilerPool.java"
));
const SCHEMA: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../proto/engine.proto"
));
/// The installed extension, relative to the Ghidra install. Ghidra writes the
/// export with its protobuf classes, so a stale build changes the output too.
const EXTENSION_JAR: &str = "Ghidra/Extensions/reve-ghidra-extension/lib/reve-ghidra-extension.jar";

/// Coordinates one complete Ghidra analysis and protobuf import.
#[derive(Clone, Debug)]
pub struct GhidraAdapter {
    config: GhidraConfig,
}

impl GhidraAdapter {
    /// Create an adapter using the supplied Ghidra installation and settings.
    ///
    /// This only stores the configuration; it does not launch Ghidra.
    pub fn new(config: GhidraConfig) -> Self {
        Self { config }
    }

    /// Analyze an input binary and return the shared `reve_model::Program`.
    ///
    /// A binary analyzed before loads from its saved export without running
    /// Ghidra. Otherwise Ghidra exports the binary's project, kept in the
    /// projects directory under the hash of its bytes, without analyzing it
    /// again. A binary with no project yet is imported and analyzed in a unique
    /// temporary directory, whose project then moves into place. Rust decodes
    /// the export and saves a copy before the temporary directory is removed.
    pub fn analyze(&self, input: impl AsRef<Path>) -> Result<Program, ParserError> {
        self.analyze_with_cancellation(input, &CancellationToken::new())
    }

    /// Analyze an input binary until completion or until `cancellation` is set.
    ///
    /// Cancellation terminates a running Ghidra process tree. The existing
    /// [`Self::analyze`] method remains available for callers that do not need
    /// to manage cancellation explicitly.
    pub fn analyze_with_cancellation(
        &self,
        input: impl AsRef<Path>,
        cancellation: &CancellationToken,
    ) -> Result<Program, ParserError> {
        if cancellation.is_cancelled() {
            return Err(ParserError::Cancelled);
        }
        self.config.validate()?;

        let input = input.as_ref();
        let metadata =
            fs::metadata(input).map_err(|_| ParserError::InputNotFound(input.to_path_buf()))?;
        if !metadata.is_file() {
            return Err(ParserError::InputNotFile(input.to_path_buf()));
        }

        let input =
            fs::canonicalize(input).map_err(|_| ParserError::InputNotFound(input.to_path_buf()))?;
        let digest = digest(&input).map_err(|_| ParserError::InputNotFound(input.clone()))?;
        let project = self.project(&digest);
        let kept = analyzed(&project);
        let saved = self.saved_export(&input, &digest);
        // A saved export without its project would leave nothing to edit.
        if kept
            && let Some(saved) = &saved
            && saved.is_file()
        {
            if let Ok(program) = export::read_export(saved) {
                if cancellation.is_cancelled() {
                    return Err(ParserError::Cancelled);
                }
                return Ok(Program {
                    sha256: digest.into(),
                    ..program
                });
            }
            let _ = fs::remove_file(saved);
        }

        let job = JobDirectory::create(&self.config.projects_dir)?;
        let export_path = job.export_path();
        let (location, source) = if kept {
            (project.as_path(), Source::Saved)
        } else {
            (job.path(), Source::Import(&input))
        };

        // `run_headless` returns only after Ghidra exits successfully. A
        // nonzero exit status and timeout are already represented as errors.
        let _output = run_headless(&self.config, location, source, &export_path, cancellation)?;

        if cancellation.is_cancelled() {
            return Err(ParserError::Cancelled);
        }

        if !export_path.is_file() {
            return Err(ParserError::ExportMissing(export_path));
        }

        let program = export::read_export(&export_path)?;
        if cancellation.is_cancelled() {
            return Err(ParserError::Cancelled);
        }
        if let Some(saved) = &saved {
            // Saving is best-effort: a cache failure must not fail an
            // analysis that succeeded. The job directory's name is unique, so
            // concurrent saves of one binary never share a temporary file.
            let temporary = saved.with_extension(job.path().file_name().unwrap_or_default());
            if save_export(&export_path, saved, &temporary).is_err() {
                let _ = fs::remove_file(&temporary);
            }
        }
        // Best-effort like the saved export: the next analysis imports again
        // when the project couldn't move. A complete project there is another
        // analysis's, maybe with the user's edits, so this one's copy goes instead.
        if !kept && keep_project(job.path(), &project).is_err() && !analyzed(&project) {
            let _ = fs::remove_dir_all(&project);
        }
        Ok(Program {
            sha256: digest.into(),
            ..program
        })
    }

    /// Start Ghidra on the project the analysis of `input` kept, to edit it.
    ///
    /// `sha256` is the [`Program::sha256`] that analysis returned, so edits go
    /// to the program it showed even if the file has changed since. Returns once
    /// Ghidra is ready for edits, which takes seconds, or fails with
    /// [`ParserError::NotAnalyzed`] when no analysis kept a project.
    pub fn session(
        &self,
        input: impl AsRef<Path>,
        sha256: &[u8; 32],
        cancellation: &CancellationToken,
    ) -> Result<GhidraSession, ParserError> {
        self.config.validate()?;
        let input = input.as_ref();
        let input =
            fs::canonicalize(input).map_err(|_| ParserError::InputNotFound(input.to_path_buf()))?;
        let digest = Digest::from(*sha256);
        let project = self.project(&digest);
        if !analyzed(&project) {
            return Err(ParserError::NotAnalyzed(input));
        }
        let saved = self.saved_export(&input, &digest);
        GhidraSession::start(&self.config, &project, saved, cancellation)
    }

    /// The directory of the Ghidra project for the binary whose bytes hash to `digest`.
    fn project(&self, digest: &Digest) -> PathBuf {
        self.config.projects_dir.join(hex(digest))
    }

    /// Where the saved export for `input` lives, keyed by the binary's name
    /// (Ghidra names the program after the file) and bytes, the exporter, the
    /// schema, the installed extension and the Ghidra version. `None` when
    /// saved analyses are disabled, the input can't be read, or the version or
    /// extension can't be found, since a Ghidra upgrade or extension rebuild
    /// would then load stale entries.
    fn saved_export(&self, input: &Path, digest: &Digest) -> Option<PathBuf> {
        let cache_dir = self.config.cache_dir.as_ref()?;
        let launcher = fs::canonicalize(&self.config.analyze_headless).ok()?;
        let install = launcher.parent()?.parent()?;
        let version = ghidra_version(install)?;
        let extension = fs::read(install.join(EXTENSION_JAR)).ok()?;
        let key = Sha256::new()
            .chain_update(Sha256::digest(input.file_name()?.as_encoded_bytes()))
            .chain_update(digest)
            .chain_update(Sha256::digest(EXPORT_SCRIPT))
            .chain_update(Sha256::digest(DECOMPILER_POOL))
            .chain_update(Sha256::digest(SCHEMA))
            .chain_update(Sha256::digest(extension))
            .chain_update(version)
            .finalize();
        Some(cache_dir.join(format!("{}.pb", hex(&key))))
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

/// Whether `project` holds a complete Ghidra project.
fn analyzed(project: &Path) -> bool {
    project.join(format!("{PROJECT_NAME}.gpr")).is_file()
}

/// Move the project Ghidra created in `job` to `project`. The `.gpr` file
/// moves last, so a project directory holding one is complete.
fn keep_project(job: &Path, project: &Path) -> io::Result<()> {
    fs::create_dir_all(project)?;
    for entry in [format!("{PROJECT_NAME}.rep"), format!("{PROJECT_NAME}.gpr")] {
        fs::rename(job.join(&entry), project.join(&entry))?;
    }
    Ok(())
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

/// Copy a fresh export to `saved` through `temporary` in the same directory,
/// so a crash or timeout never leaves a partial entry that a later run loads.
fn save_export(export: &Path, saved: &Path, temporary: &Path) -> io::Result<()> {
    if let Some(cache_dir) = saved.parent() {
        fs::create_dir_all(cache_dir)?;
    }
    let mut file = fs::File::create(temporary)?;
    io::copy(&mut fs::File::open(export)?, &mut file)?;
    file.sync_all()?;
    fs::rename(temporary, saved)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::ConfigError,
        error::ParserError,
        export::ExportError,
        test_support::{TempDirectory, fake_headless},
    };
    use std::{fs, path::PathBuf, thread, time::Duration};

    fn setup(mode: &str) -> (TempDirectory, GhidraConfig, PathBuf) {
        let temp = TempDirectory::new(&format!("orchestrator-{mode}")).unwrap();
        let install = temp.path().join("fake Ghidra");
        fs::create_dir_all(install.join("support")).unwrap();
        fs::create_dir_all(install.join(EXTENSION_JAR).parent().unwrap()).unwrap();
        fs::write(
            install.join("Ghidra").join("application.properties"),
            "application.version=test\n",
        )
        .unwrap();
        fs::write(install.join(EXTENSION_JAR), b"fake extension").unwrap();
        let launcher = fake_headless(&install.join("support"), "fake headless", mode).unwrap();
        let input = temp.path().join("input binary with spaces.elf");
        fs::write(&input, b"fake ELF input").unwrap();
        let projects = temp.path().join("projects with spaces");

        let java_home = crate::test_support::fake_jdk(temp.path()).unwrap();
        let cache = temp.path().join("cache");
        (
            temp,
            GhidraConfig::new(launcher, projects)
                .with_java_home(java_home)
                .with_cache_dir(cache),
            input,
        )
    }

    fn assert_projects_clean(config: &GhidraConfig) {
        let entries = fs::read_dir(&config.projects_dir)
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert!(
            entries.is_empty(),
            "temporary analysis files were left behind"
        );
    }

    #[test]
    fn analyze_keeps_the_ghidra_project_and_removes_the_rest() {
        let (_temp, config, input) = setup("write");
        let adapter = GhidraAdapter::new(config.clone());

        let program = adapter.analyze(&input).unwrap();

        assert_eq!(program.name, "demo");
        assert!(program.functions.is_empty());
        let project = config.projects_dir.join(hex(&digest(&input).unwrap()));
        assert!(project.join("ReveAnalysis.gpr").is_file());
        assert!(project.join("ReveAnalysis.rep").is_dir());
        let entries = fs::read_dir(&config.projects_dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect::<Vec<_>>();
        assert_eq!(entries, [project], "the job directory is removed");
    }

    #[test]
    fn analyze_leaves_a_project_another_analysis_kept_first() {
        let (_temp, config, input) = setup("hold");
        let launcher = config.analyze_headless.parent().unwrap().to_path_buf();
        let project = config.projects_dir.join(hex(&digest(&input).unwrap()));
        let analysis = thread::spawn({
            let adapter = GhidraAdapter::new(config.clone());
            let input = input.clone();
            move || adapter.analyze(input)
        });
        while !launcher.join("launches").exists() {
            thread::sleep(Duration::from_millis(20));
        }

        // Another window's analysis of the same binary finished first, and the user edited it.
        let edits = project.join("ReveAnalysis.rep").join("edits");
        fs::create_dir_all(edits.parent().unwrap()).unwrap();
        fs::write(&edits, "renamed main").unwrap();
        fs::write(project.join("ReveAnalysis.gpr"), "").unwrap();
        fs::write(launcher.join("stop"), "").unwrap();

        assert_eq!(analysis.join().unwrap().unwrap().name, "demo");
        assert!(edits.is_file(), "the other analysis's project was deleted");
        let entries = fs::read_dir(&config.projects_dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect::<Vec<_>>();
        assert_eq!(entries, [project], "this analysis's copy is removed");
    }

    #[test]
    fn analyze_exports_the_kept_project_without_importing_again() {
        let (_temp, config, input) = setup("write");
        let launches_log = config.analyze_headless.with_file_name("launches");
        let cache = config.cache_dir.clone().unwrap();
        let adapter = GhidraAdapter::new(config);

        adapter.analyze(&input).unwrap();
        fs::remove_dir_all(cache).unwrap();
        adapter.analyze(&input).unwrap();

        let launches = fs::read_to_string(launches_log).unwrap();
        assert_eq!(
            launches.lines().collect::<Vec<_>>(),
            ["-import", "-process"]
        );
    }

    #[test]
    fn analyze_reuses_the_saved_analysis_until_the_binary_or_extension_changes() {
        let (temp, config, input) = setup("write");
        let launches_log = config.analyze_headless.with_file_name("launches");
        let adapter = GhidraAdapter::new(config);
        let launches = || {
            fs::read_to_string(&launches_log)
                .unwrap_or_default()
                .lines()
                .count()
        };

        assert_eq!(adapter.analyze(&input).unwrap().name, "demo");
        assert_eq!(adapter.analyze(&input).unwrap().name, "demo");
        assert_eq!(
            launches(),
            1,
            "second analysis should load the saved export"
        );

        fs::write(&input, b"edited fake ELF input").unwrap();
        adapter.analyze(&input).unwrap();
        assert_eq!(launches(), 2, "edited input should run Ghidra again");

        let extension = temp.path().join("fake Ghidra").join(EXTENSION_JAR);
        fs::write(extension, b"rebuilt fake extension").unwrap();
        adapter.analyze(&input).unwrap();
        assert_eq!(launches(), 3, "rebuilt extension should run Ghidra again");
    }

    #[test]
    fn analyze_imports_again_when_the_saved_export_has_no_project() {
        let (_temp, config, input) = setup("write");
        let launches_log = config.analyze_headless.with_file_name("launches");
        let adapter = GhidraAdapter::new(config.clone());

        adapter.analyze(&input).unwrap();
        fs::remove_dir_all(&config.projects_dir).unwrap();
        adapter.analyze(&input).unwrap();

        let launches = fs::read_to_string(launches_log).unwrap();
        assert_eq!(
            launches.lines().collect::<Vec<_>>(),
            ["-import", "-import"],
            "a session needs the project, so the saved export alone isn't enough"
        );
    }

    #[test]
    fn session_opens_the_project_of_the_bytes_analyzed() {
        let (_temp, config, input) = setup("write");
        let program = GhidraAdapter::new(config.clone()).analyze(&input).unwrap();
        fs::write(&input, b"edited fake ELF input").unwrap();
        let support = config.analyze_headless.parent().unwrap();
        let config = GhidraConfig {
            analyze_headless: fake_headless(support, "fake session", "fail").unwrap(),
            ..config
        };

        let error = GhidraAdapter::new(config)
            .session(&input, &program.sha256, &CancellationToken::new())
            .unwrap_err();

        assert!(
            matches!(error, ParserError::GhidraFailed { .. }),
            "Ghidra should start on the project of the program on screen: {error:?}"
        );
    }

    #[test]
    fn analyze_rejects_missing_input_before_creating_a_job() {
        let (_temp, config, _input) = setup("write");
        let adapter = GhidraAdapter::new(config.clone());
        let missing = config.projects_dir.join("does-not-exist.elf");

        assert!(matches!(
            adapter.analyze(&missing),
            Err(ParserError::InputNotFound(_))
        ));
        assert!(!config.projects_dir.exists());
    }

    #[test]
    fn analyze_rejects_a_directory_as_input() {
        let (temp, config, _input) = setup("write");
        let adapter = GhidraAdapter::new(config);

        assert!(matches!(
            adapter.analyze(temp.path()),
            Err(ParserError::InputNotFile(_))
        ));
    }

    #[test]
    fn analyze_reports_missing_export_and_cleans_up() {
        let (_temp, config, input) = setup("missing");
        let adapter = GhidraAdapter::new(config.clone());

        assert!(matches!(
            adapter.analyze(input),
            Err(ParserError::ExportMissing(_))
        ));
        assert_projects_clean(&config);
    }

    #[test]
    fn analyze_reports_malformed_export_and_cleans_up() {
        let (_temp, config, input) = setup("invalid");
        let adapter = GhidraAdapter::new(config.clone());

        assert!(matches!(
            adapter.analyze(input),
            Err(ParserError::Export(ExportError::Protobuf(_)))
        ));
        assert_projects_clean(&config);
    }

    #[test]
    fn analyze_preserves_headless_exit_status_and_logs() {
        let (_temp, config, input) = setup("fail");
        let adapter = GhidraAdapter::new(config.clone());
        let error = adapter.analyze(input).unwrap_err();

        match error {
            ParserError::GhidraFailed {
                status,
                stdout,
                stderr,
            } => {
                assert_eq!(status.code(), Some(23));
                assert!(stdout.contains("fake stdout"));
                assert!(stderr.contains("fake stderr"));
            }
            other => panic!("expected GhidraFailed, got {other:?}"),
        }
        assert_projects_clean(&config);
    }

    #[test]
    fn analyze_stops_headless_after_the_configured_timeout() {
        let (_temp, config, input) = setup("timeout");
        let config = config.with_timeout(Duration::from_millis(200));
        let adapter = GhidraAdapter::new(config.clone());

        assert!(matches!(
            adapter.analyze(input),
            Err(ParserError::TimedOut(timeout)) if timeout == Duration::from_millis(200)
        ));
        assert_projects_clean(&config);
    }

    #[cfg(unix)]
    #[test]
    fn analyze_timeout_kills_processes_the_launcher_started() {
        let (_temp, config, input) = setup("timeout");
        let pid_file = config.analyze_headless.with_file_name("launcher-child.pid");
        let adapter = GhidraAdapter::new(config.with_timeout(Duration::from_secs(2)));

        assert!(matches!(
            adapter.analyze(input),
            Err(ParserError::TimedOut(_))
        ));

        assert_launcher_child_stopped(&pid_file);
    }

    #[cfg(unix)]
    fn assert_launcher_child_stopped(pid_file: &Path) {
        let pid = fs::read_to_string(pid_file).expect("fake launcher started its child");
        let ps = std::process::Command::new("ps")
            .args(["-o", "stat=", "-p", pid.trim()])
            .output()
            .unwrap();
        let state = String::from_utf8_lossy(&ps.stdout);
        assert!(
            state.trim().is_empty() || state.trim_start().starts_with('Z'),
            "launcher child {} is still running (state {})",
            pid.trim(),
            state.trim()
        );
    }

    #[test]
    fn analyze_with_cancellation_returns_before_launching_when_already_cancelled() {
        let (_temp, config, input) = setup("write");
        let launches = config.analyze_headless.with_file_name("launches");
        let cancellation = CancellationToken::new();
        cancellation.cancel();

        assert!(matches!(
            GhidraAdapter::new(config.clone()).analyze_with_cancellation(input, &cancellation),
            Err(ParserError::Cancelled)
        ));
        assert!(!launches.exists(), "Ghidra was launched");
        assert!(!config.projects_dir.exists());
    }

    #[test]
    fn analyze_with_cancellation_stops_a_running_headless_and_cleans_up() {
        let (_temp, config, input) = setup("timeout");
        // The Unix fake writes the pid once its long-running child exists; Windows only logs.
        let started = config.analyze_headless.with_file_name(if cfg!(unix) {
            "launcher-child.pid"
        } else {
            "launches"
        });
        let timeout = Duration::from_secs(20);
        let adapter = GhidraAdapter::new(config.clone().with_timeout(timeout));
        let cancellation = CancellationToken::new();
        let canceller = cancellation.clone();
        let watched = started.clone();
        std::thread::spawn(move || {
            while !watched.exists() {
                std::thread::sleep(Duration::from_millis(10));
            }
            canceller.cancel();
        });

        let began = std::time::Instant::now();
        assert!(matches!(
            adapter.analyze_with_cancellation(input, &cancellation),
            Err(ParserError::Cancelled)
        ));
        assert!(
            began.elapsed() < timeout / 2,
            "cancellation waited for the timeout"
        );
        assert_projects_clean(&config);
        #[cfg(unix)]
        assert_launcher_child_stopped(&started);
    }

    #[test]
    fn analyze_reports_invalid_configuration() {
        let (temp, config, input) = setup("write");
        let bad_config =
            GhidraConfig::new(temp.path().join("missing launcher"), &config.projects_dir);
        let adapter = GhidraAdapter::new(bad_config);

        assert!(matches!(
            adapter.analyze(input),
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
