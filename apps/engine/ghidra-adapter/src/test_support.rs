//! Helpers shared by adapter unit tests.

use std::{
    fs,
    io::{self, Write},
    net::{Ipv4Addr, TcpStream},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use prost::Message;

use reve_model::{Address, Edit};

use crate::{
    CancellationToken, GhidraAdapter, GhidraConfig, Opened, adapter::EXTENSION_JAR,
    headless::read_delimited, proto::reve::engine::v1 as wire,
};

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
pub(crate) struct TempDirectory {
    path: PathBuf,
}

impl TempDirectory {
    pub(crate) fn new(label: &str) -> io::Result<Self> {
        let root = std::env::temp_dir();
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();

        for _ in 0..100 {
            let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
            let path = root.join(format!(
                "reve adapter tests {label} {} {timestamp} {id}",
                std::process::id()
            ));

            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self { path }),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }

        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not allocate a unique test directory",
        ))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Create the placeholder Java executable needed by configuration tests.
pub(crate) fn fake_jdk(directory: &Path) -> io::Result<PathBuf> {
    let java_home = directory.join("fake JDK");
    let bin = java_home.join("bin");
    fs::create_dir_all(&bin)?;
    let executable = bin.join(if cfg!(windows) { "java.exe" } else { "java" });
    fs::write(executable, "test placeholder")?;
    Ok(java_home)
}

/// A fake Ghidra install whose `analyzeHeadless` runs in `mode`, a configuration that keeps its
/// projects and saved exports in a new temporary directory, and an input binary there.
pub(crate) fn setup(mode: &str) -> (TempDirectory, GhidraConfig, PathBuf) {
    let temp = TempDirectory::new(mode).unwrap();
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
    let config = GhidraConfig::new(launcher, temp.path().join("projects with spaces"))
        .with_java_home(fake_jdk(temp.path()).unwrap())
        .with_cache_dir(temp.path().join("cache"))
        .with_timeout(Duration::from_secs(20));
    (temp, config, input)
}

/// Create a fake `analyzeHeadless` launcher.
///
/// Every launch appends its third argument, `-import` or `-process`, as a line to `launches`
/// beside the script, and an import creates the project's files in the project location, its
/// first argument, as Ghidra does. Then, by `mode`:
/// - `serve` writes its arguments to `args` beside the script, one per line, and
///   `REVE_SESSION_TOKEN` to `token`, for [`Serve`] to connect with, and runs until killed. A
///   `-process` launch that finds a `locked` file there removes it and exits as Ghidra does on
///   a project another Ghidra holds.
/// - `fail` prints to both streams and exits 23.
/// - `timeout` runs for longer than any test waits, and never connects.
///
/// On Unix, `serve` and `timeout` start a child as Ghidra's launch.sh does, without `exec`, and
/// write its pid to `launcher-child.pid` beside the script; `serve` writes its own to
/// `launcher.pid`.
pub(crate) fn fake_headless(directory: &Path, name: &str, mode: &str) -> io::Result<PathBuf> {
    let (extension, script) = if cfg!(windows) {
        let body = match mode {
            "serve" => {
                "if \"%~3\"==\"-process\" if exist \"%~dp0locked\" (del \"%~dp0locked\" & echo Unable to lock project! %~1 & exit /b 1)\r\n(for %%a in (%*) do @echo %%~a)>\"%~dp0args\"\r\n(echo %REVE_SESSION_TOKEN%)>\"%~dp0token\"\r\nping -n 601 127.0.0.1 >nul\r\nexit /b 0\r\n"
            }
            "fail" => "echo fake stdout\r\necho fake stderr 1>&2\r\nexit /b 23\r\n",
            "timeout" => "ping -n 601 127.0.0.1 >nul\r\nexit /b 0\r\n",
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unknown fake mode",
                ));
            }
        };
        (
            "bat",
            format!(
                "@echo off\r\necho %~3>>\"%~dp0launches\"\r\nif \"%~3\"==\"-import\" (mkdir \"%~1\\ReveAnalysis.rep\" & type nul > \"%~1\\ReveAnalysis.gpr\")\r\n{body}"
            ),
        )
    } else {
        let body = match mode {
            "serve" => {
                "if [ \"$3\" = -process ] && [ -e \"$here/locked\" ]; then rm \"$here/locked\"; echo \"Unable to lock project! $1\"; exit 1; fi\nsleep 600 &\necho $! > \"$here/launcher-child.pid\"\necho $$ > \"$here/launcher.pid\"\nprintf '%s\\n' \"$@\" > \"$here/args\"\nprintf '%s\\n' \"$REVE_SESSION_TOKEN\" > \"$here/token\"\nwait\n"
            }
            "fail" => "echo fake stdout\necho fake stderr >&2\nexit 23\n",
            "timeout" => "sleep 600 &\necho $! > \"$here/launcher-child.pid\"\nwait\n",
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unknown fake mode",
                ));
            }
        };
        (
            "sh",
            format!(
                "#!/bin/sh\n[ -n \"$REVE_FAKE_WARM_UP\" ] && exit 0\nhere=$(dirname \"$0\")\necho \"$3\" >> \"$here/launches\"\n[ \"$3\" = -import ] && mkdir -p \"$1/ReveAnalysis.rep\" && : > \"$1/ReveAnalysis.gpr\"\n{body}"
            ),
        )
    };

    let path = directory.join(format!("{name}.{extension}"));
    fs::write(&path, script)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let mut permissions = fs::metadata(&path)?.permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&path, permissions)?;

        // macOS checks a new executable on its first exec, which can outlast
        // a test's timeout. Pay that cost here, before any test times it.
        std::process::Command::new(&path)
            .env("REVE_FAKE_WARM_UP", "1")
            .status()?;
    }

    Ok(path)
}

/// Rust standing in for `Serve.java` in one launch of the `serve` fake.
pub(crate) struct Serve {
    pub(crate) stream: TcpStream,
    pub(crate) args: Vec<String>,
    pub(crate) token: String,
}

impl Serve {
    /// Waits for the next launch of the fake in `directory`, then connects to rêve as its
    /// `Serve.java` would, after a stranger without the token tries first.
    pub(crate) fn connect(directory: &Path) -> Self {
        let started = Instant::now();
        // The launcher writes its arguments, then the token.
        let token = loop {
            let token = fs::read_to_string(directory.join("token")).unwrap_or_default();
            if token.trim().len() == 32 {
                break token.trim().to_owned();
            }
            assert!(started.elapsed() < Duration::from_secs(20), "no launch");
            thread::sleep(Duration::from_millis(20));
        };
        let args = fs::read_to_string(directory.join("args")).unwrap();
        let args: Vec<_> = args.lines().map(str::to_owned).collect();
        fs::remove_file(directory.join("token")).unwrap();
        let port = args[args.len() - 2].parse::<u16>().unwrap();

        let mut stranger = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
        stranger
            .write_all(format!("{}\n", "0".repeat(32)).as_bytes())
            .unwrap();
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
        stream.write_all(format!("{token}\n").as_bytes()).unwrap();
        Self {
            stream,
            args,
            token,
        }
    }

    /// What rêve launched `Serve.java` to do first: `export` or `edit`.
    pub(crate) fn mode(&self) -> &str {
        self.args.last().unwrap()
    }

    pub(crate) fn send(&mut self, program: &wire::Program) {
        self.stream
            .write_all(&program.encode_length_delimited_to_vec())
            .unwrap();
    }

    pub(crate) fn export(&mut self) {
        self.send(&program());
        self.decompiled(0x1000, "void FUN_00001000(void)");
        self.done();
    }

    pub(crate) fn decompiled(&mut self, entry: u64, signature: &str) {
        self.say(wire::from_ghidra::Kind::Decompiled(wire::Decompiled {
            entry,
            decompilation: Some(decompilation(signature)),
        }));
    }

    pub(crate) fn done(&mut self) {
        self.say(wire::from_ghidra::Kind::Done(wire::Done {}));
    }

    pub(crate) fn message(&mut self) -> Option<wire::to_ghidra::Kind> {
        read_delimited::<wire::ToGhidra>(&mut self.stream)
            .ok()?
            .kind
    }

    pub(crate) fn hears_nothing(&mut self) -> bool {
        self.stream.set_nonblocking(true).unwrap();
        let waiting = self.stream.peek(&mut [0]);
        self.stream.set_nonblocking(false).unwrap();
        matches!(waiting, Err(error) if error.kind() == io::ErrorKind::WouldBlock)
    }

    /// The next edit rêve asks for, or `None` once it hangs up.
    pub(crate) fn edit(&mut self) -> Option<wire::Edit> {
        match self.message()? {
            wire::to_ghidra::Kind::Edit(edit) => Some(edit),
            other => panic!("rêve sent {other:?}, not an edit"),
        }
    }

    pub(crate) fn focus(&mut self) -> Vec<u64> {
        match self.message() {
            Some(wire::to_ghidra::Kind::Focus(focus)) => focus.entries,
            other => panic!("rêve sent {other:?}, not a focus"),
        }
    }

    pub(crate) fn answer(&mut self, changes: &wire::Changes) -> wire::Edit {
        let edit = self.edit().expect("rêve asks for an edit");
        self.reply(changes);
        edit
    }

    pub(crate) fn reply(&mut self, changes: &wire::Changes) {
        self.say(wire::from_ghidra::Kind::Changes(changes.clone()));
    }

    fn say(&mut self, kind: wire::from_ghidra::Kind) {
        let message = wire::FromGhidra { kind: Some(kind) };
        self.stream
            .write_all(&message.encode_length_delimited_to_vec())
            .unwrap();
    }
}

pub(crate) fn program() -> wire::Program {
    skeleton(&[0x1000])
}

pub(crate) fn skeleton(entries: &[u64]) -> wire::Program {
    let function = |&entry| wire::Function {
        name: format!("FUN_{entry:08x}"),
        entry,
        instructions: vec![wire::Instruction {
            address: entry,
            ..wire::Instruction::default()
        }],
        ..wire::Function::default()
    };
    wire::Program {
        name: "demo".into(),
        functions: entries.iter().map(function).collect(),
        ..wire::Program::default()
    }
}

pub(crate) fn bookmark() -> Edit {
    Edit::Bookmark {
        address: Address(0x1000),
        on: true,
    }
}

pub(crate) fn rename() -> Edit {
    Edit::Rename {
        entry: Address(0x1000),
        name: "parse".into(),
    }
}

pub(crate) fn changed(entry: u64, name: &str, signature: &str) -> wire::Function {
    wire::Function {
        name: name.into(),
        entry,
        decompilation: Some(decompilation(signature)),
        ..wire::Function::default()
    }
}

pub(crate) fn decompilation(signature: &str) -> wire::Decompilation {
    wire::Decompilation {
        status: wire::decompilation::Status::Succeeded.into(),
        signature: signature.into(),
        ..wire::Decompilation::default()
    }
}

pub(crate) fn open_bare(
    config: &GhidraConfig,
    input: &Path,
    program: wire::Program,
) -> (Opened, Serve) {
    let ghidra = thread::spawn({
        let directory = config.analyze_headless.parent().unwrap().to_owned();
        move || {
            let mut serve = Serve::connect(&directory);
            assert_eq!(serve.mode(), "export");
            serve.send(&program);
            serve
        }
    });
    let opened = GhidraAdapter::new(config.clone())
        .open(input, &CancellationToken::new())
        .unwrap();
    (opened, ghidra.join().unwrap())
}

pub(crate) fn open(config: &GhidraConfig, input: &Path) -> (Opened, Serve) {
    let (mut opened, mut serve) = open_bare(config, input, program());
    serve.decompiled(0x1000, "void FUN_00001000(void)");
    serve.done();
    for batch in opened.session.decompilations().unwrap() {
        opened.program.fill(batch);
    }
    (opened, serve)
}

/// Opens `input` and closes it again, leaving its kept project and saved export.
pub(crate) fn open_and_close(config: &GhidraConfig, input: &Path) {
    drop(open(config, input));
}

/// The third argument of each launch so far: `-import` or `-process`.
pub(crate) fn launches(config: &GhidraConfig) -> Vec<String> {
    let launches = config.analyze_headless.with_file_name("launches");
    let launches = fs::read_to_string(launches).unwrap_or_default();
    launches
        .lines()
        .map(|line| line.trim().to_owned())
        .collect()
}

/// The directory of the one binary opened under `config`.
pub(crate) fn binary(config: &GhidraConfig) -> PathBuf {
    let binaries = fs::read_dir(config.projects_dir.join("binaries")).unwrap();
    let binaries: Vec<_> = binaries.map(|entry| entry.unwrap().path()).collect();
    assert_eq!(binaries.len(), 1, "{binaries:?}");
    binaries.into_iter().next().unwrap()
}

/// The project directory of the one binary opened under `config`.
#[cfg(unix)]
pub(crate) fn projects(config: &GhidraConfig) -> crate::project::ProjectDir {
    let directory = binary(config);
    let hex = directory.file_name().unwrap().to_str().unwrap();
    crate::project::ProjectDir::create(&config.projects_dir, hex).unwrap()
}

/// What `kept` says for the one binary opened under `config`, if anything.
pub(crate) fn kept(config: &GhidraConfig) -> Option<String> {
    let kept = fs::read_to_string(binary(config).join("kept")).ok()?;
    Some(kept.trim_end().to_owned())
}

pub(crate) fn saved(config: &GhidraConfig) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(config.cache_dir.as_ref().unwrap()) else {
        return Vec::new();
    };
    entries
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "pb"))
        .collect()
}

#[cfg(unix)]
pub(crate) fn assert_launcher_child_stopped(config: &GhidraConfig) {
    let pid_file = config.analyze_headless.with_file_name("launcher-child.pid");
    let pid = fs::read_to_string(pid_file).expect("fake launcher started its child");
    let state = process_state(pid.trim());
    // macOS marks a killed process E until launchd reaps it.
    assert!(
        state.is_empty() || state.starts_with('Z') || state.contains('E'),
        "launcher child {} is still running (state {state})",
        pid.trim(),
    );
}

/// What `ps` says of process `pid`: empty once it is gone, `Z` while it waits to be reaped.
#[cfg(unix)]
pub(crate) fn process_state(pid: &str) -> String {
    let ps = std::process::Command::new("ps")
        .args(["-o", "stat=", "-p", pid])
        .output()
        .unwrap();
    String::from_utf8_lossy(&ps.stdout).trim().to_owned()
}
