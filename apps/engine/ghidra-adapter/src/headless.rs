//! rêve listens on a loopback port and starts Ghidra with `Serve.java`, which
//! connects back and sends a token only this process knows.

use std::{
    env,
    ffi::{OsStr, OsString},
    fs::{self, File},
    io::{self, Read},
    net::{Ipv4Addr, Shutdown, TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use prost::Message;

use crate::{
    CancellationToken, config::GhidraConfig, error::ParserError, export::ExportError,
    proto::reve::engine::v1 as wire,
};

pub(crate) const PROJECT_NAME: &str = "ReveAnalysis";
/// Where `Serve.java` and the scripts it builds on live. Ghidra gets `Serve.java` by its full
/// path: by name alone it may run the installed extension's copy, which can predate this build.
pub(crate) const SCRIPTS_DIR: &str =
    concat!(env!("CARGO_MANIFEST_DIR"), "/extension/ghidra_scripts");
pub(crate) const POLL_INTERVAL: Duration = Duration::from_millis(100);
const SERVE_SCRIPT: &str = "Serve.java";
/// Where `Serve.java` finds the token. Other users can read a process's
/// arguments, but not its environment.
const TOKEN_VARIABLE: &str = "REVE_SESSION_TOKEN";
/// The longest message rêve reads, so a bad length can't abort it on
/// allocation. The largest export seen so far is 16.7 MB: this leaves 60 times that.
const MAX_MESSAGE: u64 = 1 << 30;
const LOG: &str = "session.log";
/// How long `Serve.java` gets to send its token once connected.
const GREETING: Duration = Duration::from_secs(5);
/// Lines of Ghidra's log a failure reports.
const LOG_TAIL: usize = 40;
/// What Ghidra logs when another Ghidra has the project open.
const LOCKED: &str = "Unable to lock project";
const RELOCK: Duration = Duration::from_millis(500);

/// How Ghidra opens the binary's project, and what `Serve.java` does before taking edits.
#[derive(Clone, Copy)]
pub(crate) enum Mode<'a> {
    /// Import and analyze this binary into a new project, save it there, and send the program.
    Import(&'a Path),
    /// Send the kept project's program.
    Export,
    /// Take edits only.
    Edit,
}

/// Ghidra's process and its connection to rêve, shared with whatever stops it from another thread.
#[derive(Debug, Default)]
pub(crate) struct Shared {
    stopped: AtomicBool,
    child: Mutex<Option<Child>>,
    stream: OnceLock<TcpStream>,
}

impl Shared {
    /// Kill Ghidra's process group and close the connection, so any wait on either ends at once.
    pub(crate) fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        if let Some(stream) = self.stream.get() {
            let _ = stream.shutdown(Shutdown::Both);
        }
        if let Some(child) = lock(&self.child).as_mut()
            // Once reaped, its process group may be another's.
            && matches!(child.try_wait(), Ok(None))
        {
            terminate_process_tree(child);
        }
    }

    pub(crate) fn stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    /// Wait for Ghidra to exit. `None` once it was reaped already.
    pub(crate) fn reap(&self) -> Option<io::Result<ExitStatus>> {
        let child = lock(&self.child).take();
        child.map(|mut child| child.wait())
    }

    /// Keep `stream` as the connection to `Serve.java`, closing it at once if Ghidra was stopped
    /// before it was there to close.
    fn connect(&self, stream: TcpStream) {
        let _ = self.stream.set(stream);
        if self.stopped.load(Ordering::SeqCst) {
            self.stop();
        }
    }

    /// The connection to `Serve.java`, once accepted.
    pub(crate) fn stream(&self) -> Option<&TcpStream> {
        self.stream.get()
    }
}

/// One Ghidra started with `Serve.java` on a project. Dropping it kills and reaps Ghidra.
#[derive(Debug)]
pub(crate) struct Launch {
    shared: Arc<Shared>,
    config: GhidraConfig,
    args: Vec<OsString>,
    token: String,
    listener: Option<TcpListener>,
    log: PathBuf,
    deadline: Instant,
    may_be_locked: bool,
}

impl Launch {
    /// Start Ghidra with `Serve.java` on the project at `location`, to connect back to `accept`.
    pub(crate) fn start(
        config: &GhidraConfig,
        location: &Path,
        mode: Mode,
        shared: &Arc<Shared>,
    ) -> Result<Self, ParserError> {
        let listener =
            TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(ParserError::ProcessStart)?;
        listener
            .set_nonblocking(true)
            .map_err(ParserError::ProcessStart)?;
        let port = listener
            .local_addr()
            .map_err(ParserError::ProcessStart)?
            .port()
            .to_string();
        let mut args: Vec<OsString> = vec![location.into(), PROJECT_NAME.into()];
        match mode {
            Mode::Import(input) => args.extend(["-import".into(), input.into()]),
            // One program per project, so `-process` needs no file name.
            Mode::Export | Mode::Edit => args.extend(["-process".into(), "-noanalysis".into()]),
        }
        let serve = if matches!(mode, Mode::Edit) {
            "edit"
        } else {
            "export"
        };
        let local_script = Path::new(SCRIPTS_DIR).join(SERVE_SCRIPT);
        let post_script: OsString = if local_script.is_file() {
            local_script.into()
        } else {
            SERVE_SCRIPT.into()
        };
        args.extend([
            "-scriptPath".into(),
            SCRIPTS_DIR.into(),
            "-postScript".into(),
            post_script,
            port.into(),
            serve.into(),
        ]);
        let launch = Self {
            shared: Arc::clone(shared),
            config: config.clone(),
            args,
            token: token().map_err(ParserError::ProcessStart)?,
            listener: Some(listener),
            log: location.join(LOG),
            deadline: Instant::now() + config.timeout,
            may_be_locked: !matches!(mode, Mode::Import(_)),
        };
        launch.spawn()?;
        Ok(launch)
    }

    /// What stops this Ghidra from another thread.
    pub(crate) fn shared(&self) -> Arc<Shared> {
        Arc::clone(&self.shared)
    }

    /// Wait for `Serve.java` to connect and send the token, unless it has already.
    pub(crate) fn accept(&mut self, cancellation: &CancellationToken) -> Result<(), ParserError> {
        let deadline = Instant::now() + self.config.timeout;
        while let Some(listener) = &self.listener {
            if cancellation.is_cancelled() || self.shared.stopped.load(Ordering::SeqCst) {
                return Err(ParserError::Cancelled);
            }
            match listener.accept() {
                // Anything else that connects is dropped without a word.
                Ok((stream, _)) => {
                    let budget = deadline
                        .saturating_duration_since(Instant::now())
                        .min(GREETING)
                        .max(Duration::from_millis(1));
                    if let Ok(stream) = greeted(stream, &self.token, budget) {
                        self.listener = None;
                        self.shared.connect(stream);
                        continue;
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(ParserError::ProcessStart(error)),
            }
            let exited = lock(&self.shared.child).as_mut().map(Child::try_wait);
            match exited {
                Some(Ok(Some(status))) => {
                    let log = fs::read_to_string(&self.log).unwrap_or_default();
                    if self.may_be_locked
                        && log.contains(LOCKED)
                        && Instant::now() + RELOCK < deadline
                    {
                        thread::sleep(RELOCK);
                        self.spawn()?;
                        continue;
                    }
                    return Err(ParserError::GhidraFailed {
                        status,
                        stdout: tail(&log),
                        stderr: String::new(),
                    });
                }
                Some(Ok(None)) => {}
                Some(Err(error)) => return Err(ParserError::ProcessStart(error)),
                None => return Err(ParserError::Cancelled),
            }
            if Instant::now() >= deadline {
                return Err(ParserError::TimedOut(self.config.timeout));
            }
            thread::sleep(POLL_INTERVAL);
        }
        Ok(())
    }

    /// The program `Serve.java` sends in export mode, once Ghidra has saved it into the project.
    /// Cancellation, the deadline and Ghidra's exit stop Ghidra and end the wait.
    pub(crate) fn program(
        &mut self,
        cancellation: &CancellationToken,
    ) -> Result<wire::Program, ParserError> {
        self.accept(cancellation)?;
        let stream = self.shared.stream().expect("accept connected Serve.java");
        match self.watched(cancellation, || {
            let mut reader = StopReader::new(stream, &self.shared, Some(self.deadline));
            read_frame(&mut reader)
        }) {
            (_, Some(error)) => Err(error),
            (Ok(frame), None) => {
                Ok(wire::Program::decode(frame.as_slice()).map_err(ExportError::from)?)
            }
            (Err(_), None) => Err(self.stop_and_report()),
        }
    }

    pub(crate) fn watched<T>(
        &self,
        cancellation: &CancellationToken,
        wait: impl FnOnce() -> T,
    ) -> (T, Option<ParserError>) {
        let done = AtomicBool::new(false);
        thread::scope(|scope| {
            let watcher = scope.spawn(|| self.watch(cancellation, &done));
            let waited = wait();
            done.store(true, Ordering::SeqCst);
            watcher.thread().unpark();
            (waited, watcher.join().expect("the watcher never panics"))
        })
    }

    fn watch(&self, cancellation: &CancellationToken, done: &AtomicBool) -> Option<ParserError> {
        while !done.load(Ordering::SeqCst) {
            if cancellation.is_cancelled() {
                self.shared.stop();
                return Some(ParserError::Cancelled);
            }
            if Instant::now() >= self.deadline {
                self.shared.stop();
                return Some(ParserError::TimedOut(self.config.timeout));
            }
            let exited = lock(&self.shared.child).as_mut().map(Child::try_wait);
            if matches!(exited, Some(Ok(Some(_)))) {
                return Some(self.stop_and_report());
            }
            thread::park_timeout(POLL_INTERVAL);
        }
        None
    }

    fn spawn(&self) -> Result<(), ParserError> {
        let mut child = lock(&self.shared.child);
        if self.shared.stopped.load(Ordering::SeqCst) {
            return Err(ParserError::Cancelled);
        }
        let log = File::create(&self.log).map_err(ParserError::ProcessOutput)?;
        let output = log.try_clone().map_err(ParserError::ProcessOutput)?;
        let args: Vec<_> = self.args.iter().map(OsString::as_os_str).collect();
        let mut command = make_command(&self.config.analyze_headless, &args);
        configure_java_environment(&mut command, &self.config.java_home)?;
        command
            .env(TOKEN_VARIABLE, &self.token)
            .stdin(Stdio::null())
            .stdout(output)
            .stderr(log);
        *child = Some(command.spawn().map_err(ParserError::ProcessStart)?);
        Ok(())
    }

    pub(crate) fn stop_and_report(&self) -> ParserError {
        self.shared.stop();
        match self.shared.reap() {
            Some(Ok(status)) => ParserError::GhidraFailed {
                status,
                stdout: tail(&fs::read_to_string(&self.log).unwrap_or_default()),
                stderr: String::new(),
            },
            Some(Err(error)) => ParserError::ProcessStart(error),
            None => ParserError::Cancelled,
        }
    }
}

impl Drop for Launch {
    fn drop(&mut self) {
        self.shared.stop();
        let _ = self.shared.reap();
    }
}

/// One message written with a varint length before it, as protobuf's
/// `writeDelimitedTo` does.
pub(crate) fn read_delimited<M: Message + Default>(reader: &mut impl Read) -> io::Result<M> {
    M::decode(read_frame(reader)?.as_slice())
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

fn read_frame(reader: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut length = 0;
    for shift in (0..64).step_by(7) {
        let mut byte = [0];
        reader.read_exact(&mut byte)?;
        length |= u64::from(byte[0] & 0x7f) << shift;
        if byte[0] & 0x80 == 0 {
            if length > MAX_MESSAGE {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("a {length}-byte message is longer than any Ghidra sends"),
                ));
            }
            let mut message = vec![0; length as usize];
            reader.read_exact(&mut message)?;
            return Ok(message);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "message length runs past 64 bits",
    ))
}

/// Reads from a `TcpStream` configured with `POLL_INTERVAL` read timeout, returning
/// `ConnectionAborted` when `shared` is stopped and `TimedOut` when `deadline` passes.
/// Avoids relying on `TcpStream::shutdown` to abort a blocking `recv`, which stalls on Windows.
pub(crate) struct StopReader<'a> {
    stream: &'a TcpStream,
    shared: &'a Shared,
    deadline: Option<Instant>,
}

impl<'a> StopReader<'a> {
    pub(crate) fn new(
        stream: &'a TcpStream,
        shared: &'a Shared,
        deadline: Option<Instant>,
    ) -> Self {
        Self {
            stream,
            shared,
            deadline,
        }
    }
}

impl Read for StopReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.shared.stopped() {
                return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "stopped"));
            }
            match (&*self.stream).read(buf) {
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    if self.shared.stopped() {
                        return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "stopped"));
                    }
                    if self
                        .deadline
                        .is_some_and(|deadline| Instant::now() >= deadline)
                    {
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "timed out"));
                    }
                }
                other => return other,
            }
        }
    }
}

/// `stream` once it has sent `token` and a newline, configured with `POLL_INTERVAL` read timeout
/// so [`StopReader`] observes stops promptly on every platform.
fn greeted(stream: TcpStream, token: &str, greeting_timeout: Duration) -> io::Result<TcpStream> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(greeting_timeout))?;
    let mut greeting = vec![0; token.len() + 1];
    (&stream).read_exact(&mut greeting)?;
    if greeting != format!("{token}\n").as_bytes() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "wrong token",
        ));
    }
    stream.set_read_timeout(Some(POLL_INTERVAL))?;
    stream.set_nodelay(true)?;
    Ok(stream)
}

/// 128 random bits in hex, which `Serve.java` sends back to prove it is the
/// Ghidra this process started.
fn token() -> io::Result<String> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|error| io::Error::other(error.to_string()))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// The last lines of `log`.
fn tail(log: &str) -> String {
    let lines: Vec<_> = log.lines().collect();
    lines[lines.len().saturating_sub(LOG_TAIL)..].join("\n")
}

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn configure_java_environment(command: &mut Command, java_home: &Path) -> Result<(), ParserError> {
    // `canonicalize` returns Windows verbatim paths (`\\?\C:\...`). Ghidra's
    // batch launchers do not handle those reliably, so pass normal DOS paths
    // across the process boundary.
    let java_home = std::path::PathBuf::from(child_path_arg(java_home.as_os_str()));
    let java_bin = java_home.join("bin");
    let existing_path = env::var_os("PATH").unwrap_or_default();
    let path = env::join_paths(std::iter::once(java_bin).chain(env::split_paths(&existing_path)))
        .map_err(|error| {
        ParserError::ProcessStart(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("could not prepare the project JDK PATH: {error}"),
        ))
    })?;

    command.env("JAVA_HOME", java_home).env("PATH", path);
    Ok(())
}

#[cfg(not(windows))]
fn make_command(launcher: &Path, args: &[&OsStr]) -> Command {
    use std::os::unix::process::CommandExt;

    let mut command = Command::new(launcher);
    command.args(args).process_group(0);
    command
}

#[cfg(windows)]
fn make_command(launcher: &Path, args: &[&OsStr]) -> Command {
    use std::os::windows::process::CommandExt;

    if !matches!(
        launcher.extension().and_then(OsStr::to_str),
        Some(extension) if extension.eq_ignore_ascii_case("bat") || extension.eq_ignore_ascii_case("cmd")
    ) {
        let mut command = Command::new(launcher);
        command.args(args);
        return command;
    }

    // Windows batch launchers must be run through cmd.exe. /S /C strips only
    // the outer quotes; the embedded quotes preserve spaces in each argument.
    let launcher = child_path_arg(launcher.as_os_str());
    let mut command_line = format!("\"\"{}\"", launcher.to_string_lossy());
    for argument in args {
        command_line.push(' ');
        command_line.push('"');
        command_line.push_str(&child_path_arg(argument).to_string_lossy());
        command_line.push('"');
    }
    command_line.push('"');

    // Keep the command string in a single OS argument for cmd.exe /C.
    let mut command = Command::new("cmd.exe");
    command.args(["/D", "/S", "/C"]);
    command.raw_arg(format!(" {command_line}"));
    command
}

#[cfg(windows)]
fn child_path_arg(value: &OsStr) -> std::ffi::OsString {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};

    const EXTENDED_PREFIX: &[u16] = &[92, 92, 63, 92];
    const EXTENDED_UNC_PREFIX: &[u16] = &[92, 92, 63, 92, 85, 78, 67, 92];
    let value = value.encode_wide().collect::<Vec<_>>();

    if value.starts_with(EXTENDED_UNC_PREFIX) {
        let mut normal_path = vec![92, 92];
        normal_path.extend_from_slice(&value[EXTENDED_UNC_PREFIX.len()..]);
        std::ffi::OsString::from_wide(&normal_path)
    } else if value.starts_with(EXTENDED_PREFIX) && value.get(5) == Some(&(b':' as u16)) {
        std::ffi::OsString::from_wide(&value[EXTENDED_PREFIX.len()..])
    } else {
        std::ffi::OsString::from_wide(&value)
    }
}

#[cfg(not(windows))]
fn child_path_arg(value: &OsStr) -> std::ffi::OsString {
    value.to_os_string()
}

#[cfg(windows)]
fn terminate_process_tree(child: &mut std::process::Child) {
    // analyzeHeadless.bat starts Java as a child of cmd.exe. Kill the process
    // tree so a timeout does not leave the Java analysis running in background.
    let pid = child.id().to_string();
    let _ = Command::new("taskkill.exe")
        .args(["/PID", pid.as_str(), "/T", "/F"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = child.kill();
}

#[cfg(not(windows))]
fn terminate_process_tree(child: &mut std::process::Child) {
    // analyzeHeadless runs launch.sh, which runs Java, neither with `exec`.
    // The launcher leads its own process group, so kill the whole group.
    let group = format!("-{}", child.id());
    let _ = Command::new("kill")
        .args(["-s", "KILL", "--", group.as_str()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = child.kill();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scripts_dir_holds_the_serve_script() {
        assert!(Path::new(SCRIPTS_DIR).join(SERVE_SCRIPT).is_file());
    }

    #[test]
    fn read_delimited_refuses_a_length_no_reply_has() {
        let mut prefix = Vec::new();
        prost::encoding::encode_varint(u64::MAX, &mut prefix);

        let error = read_delimited::<wire::Changes>(&mut prefix.as_slice()).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
    }

    #[test]
    fn command_uses_the_configured_jdk_and_puts_it_first_on_path() {
        let java_home = Path::new("/reve/.tools/java/temurin-25");
        let mut command = Command::new("placeholder");

        configure_java_environment(&mut command, java_home).unwrap();

        let environment = command
            .get_envs()
            .filter_map(|(key, value)| value.map(|value| (key, value)))
            .collect::<Vec<_>>();
        assert!(environment.iter().any(|(key, value)| {
            *key == OsStr::new("JAVA_HOME") && *value == java_home.as_os_str()
        }));
        let path = environment
            .iter()
            .find(|(key, _)| *key == OsStr::new("PATH"))
            .map(|(_, value)| env::split_paths(value).collect::<Vec<_>>())
            .unwrap();
        assert_eq!(path.first(), Some(&java_home.join("bin")));
    }

    #[cfg(windows)]
    #[test]
    fn windows_child_paths_drop_extended_length_prefixes() {
        assert_eq!(
            child_path_arg(OsStr::new(r"\\?\D:\reve\.tools\ghidra")),
            OsStr::new(r"D:\reve\.tools\ghidra")
        );
        assert_eq!(
            child_path_arg(OsStr::new(r"\\?\UNC\server\share\reve")),
            OsStr::new(r"\\server\share\reve")
        );
        assert_eq!(
            child_path_arg(OsStr::new(r"D:\reve\.tools\ghidra")),
            OsStr::new(r"D:\reve\.tools\ghidra")
        );
    }
}
