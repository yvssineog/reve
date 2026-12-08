//! Ghidra kept running on one binary's project, making the user's edits to it.
//!
//! rêve listens on a loopback port and starts Ghidra with `Serve.java`, which
//! connects back and sends a token only this process knows. Edits and the
//! changes Ghidra answers with are length-delimited protobuf messages.

use std::{
    ffi::OsStr,
    fmt, fs,
    fs::File,
    io::{self, Read, Write},
    net::{Ipv4Addr, Shutdown, TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{self, Child, ExitStatus, Stdio},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    thread,
    time::{Duration, Instant},
};

use prost::Message;
use reve_model::{Changes, Edit};

use crate::{
    CancellationToken,
    config::GhidraConfig,
    error::ParserError,
    export::changes_into_model,
    headless::{self, POLL_INTERVAL, PROJECT_NAME, SCRIPTS_DIR},
    proto::reve::engine::v1 as wire,
};

const SERVE_SCRIPT: &str = "Serve.java";
/// Where `Serve.java` finds the token. Other users can read a process's
/// arguments, but not its environment.
const TOKEN_VARIABLE: &str = "REVE_SESSION_TOKEN";
/// The longest reply rêve reads, so a bad length can't abort it on allocation.
/// A rename's reply holds the C of the functions showing the name, part of what
/// a whole export holds, and the largest export seen so far is 16.7 MB: this
/// leaves 60 times that.
const MAX_MESSAGE: u64 = 1 << 30;
/// Ghidra's output for the session, beside the project it opens.
const LOG: &str = "session.log";
/// How long Ghidra gets to exit once the session ends, before it is killed.
const EXIT_GRACE: Duration = Duration::from_secs(30);
/// How long `Serve.java` gets to send its token once connected.
const GREETING: Duration = Duration::from_secs(5);
/// Lines of Ghidra's log a failed start reports.
const LOG_TAIL: usize = 40;

/// Ghidra running on one binary's project, making edits until the session is
/// dropped or closed. Every edit is saved to the project before it returns.
#[derive(Debug)]
pub struct GhidraSession {
    // Shared with the session's stoppers.
    connection: Arc<Connection>,
    // The saved export each edit is written into, when saved analyses are on.
    saved: Option<PathBuf>,
}

/// The connection to Ghidra, and Ghidra itself.
#[derive(Debug)]
struct Connection {
    stream: TcpStream,
    // Taken when the session ends.
    child: Mutex<Option<Child>>,
}

impl Connection {
    fn child(&self) -> MutexGuard<'_, Option<Child>> {
        self.child.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Ends a session from any thread, even while the session waits on an edit.
#[derive(Clone, Debug)]
pub struct Stopper(Arc<Connection>);

impl Stopper {
    /// Kill Ghidra and close the connection, so an edit waiting on it fails
    /// with [`EditError::Lost`] at once.
    pub fn stop(&self) {
        // Killed first: once the connection closes, the edit returns and the
        // session's owner may close it, taking the child before it is killed.
        if let Some(child) = self.0.child().as_mut() {
            headless::terminate_process_tree(child);
        }
        let _ = self.0.stream.shutdown(Shutdown::Both);
    }
}

/// Why an edit wasn't made.
#[derive(Debug)]
pub enum EditError {
    /// Ghidra refused the edit, saying why. Nothing changed.
    Refused(String),
    /// The connection to Ghidra broke, so the session can make no more edits.
    Lost(io::Error),
}

impl fmt::Display for EditError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(why) => formatter.write_str(why),
            Self::Lost(error) => write!(formatter, "lost the connection to Ghidra: {error}"),
        }
    }
}

impl std::error::Error for EditError {}

impl GhidraSession {
    /// Start Ghidra on the analyzed project in `project` and return once
    /// `Serve.java` has connected back. Edits are written into the saved
    /// export at `saved` too, so the next analysis loads them without Ghidra.
    pub(crate) fn start(
        config: &GhidraConfig,
        project: &Path,
        saved: Option<PathBuf>,
        cancellation: &CancellationToken,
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
        let token = token().map_err(ParserError::ProcessStart)?;
        let log = File::create(project.join(LOG)).map_err(ParserError::ProcessStart)?;
        let output = log.try_clone().map_err(ParserError::ProcessStart)?;

        let args = [
            project.as_os_str(),
            OsStr::new(PROJECT_NAME),
            OsStr::new("-process"),
            OsStr::new("-noanalysis"),
            OsStr::new("-scriptPath"),
            OsStr::new(SCRIPTS_DIR),
            OsStr::new("-postScript"),
            OsStr::new(SERVE_SCRIPT),
            OsStr::new(&port),
        ];
        let mut command = headless::make_command(&config.analyze_headless, &args);
        headless::configure_java_environment(&mut command, &config.java_home)?;
        command.env(TOKEN_VARIABLE, &token);
        command.stdin(Stdio::null()).stdout(output).stderr(log);
        let mut child = command.spawn().map_err(ParserError::ProcessStart)?;

        let started_at = Instant::now();
        let failure = loop {
            match listener.accept() {
                // Anything else that connects is dropped without a word.
                Ok((stream, _)) => {
                    if let Ok(stream) = greeted(stream, &token, config.timeout) {
                        let child = Mutex::new(Some(child));
                        return Ok(Self {
                            connection: Arc::new(Connection { stream, child }),
                            saved,
                        });
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => break ParserError::ProcessStart(error),
            }
            match child.try_wait() {
                Ok(Some(status)) => {
                    return Err(ParserError::GhidraFailed {
                        status,
                        stdout: tail(&project.join(LOG)),
                        stderr: String::new(),
                    });
                }
                Ok(None) => {}
                Err(error) => break ParserError::ProcessStart(error),
            }
            if cancellation.is_cancelled() {
                break ParserError::Cancelled;
            }
            if started_at.elapsed() >= config.timeout {
                break ParserError::TimedOut(config.timeout);
            }
            thread::sleep(POLL_INTERVAL);
        };
        headless::terminate_process_tree(&mut child);
        let _ = child.wait();
        Err(failure)
    }

    /// Ask Ghidra to make `edit`, and return what changed once Ghidra has saved it.
    ///
    /// Ghidra saves the project before it answers, so the saved export is
    /// removed until it holds the edit too: if rêve stops in between, the next
    /// analysis exports the project again instead of loading a program without it.
    pub fn edit(&mut self, edit: &Edit) -> Result<Changes, EditError> {
        let program = self.saved.as_deref().and_then(take_saved);
        let mut stream = &self.connection.stream;
        stream
            .write_all(&edit_into_wire(edit).encode_length_delimited_to_vec())
            .map_err(EditError::Lost)?;
        let changes: wire::Changes = read_delimited(&mut stream).map_err(EditError::Lost)?;
        if let (Some(saved), Some(program)) = (&self.saved, program) {
            let _ = save_changes(saved, program, &changes);
        }
        changes_into_model(changes).map_err(EditError::Refused)
    }

    /// What stops this session from another thread, such as one that closed
    /// the binary while this session waits on Ghidra.
    pub fn stopper(&self) -> Stopper {
        Stopper(Arc::clone(&self.connection))
    }

    /// End the session and wait for Ghidra to exit, killing it if it takes
    /// longer than half a minute.
    pub fn close(self) -> io::Result<ExitStatus> {
        let _ = self.connection.stream.shutdown(Shutdown::Both);
        let child = self
            .connection
            .child()
            .take()
            .expect("only close and drop take the child");
        wait(child)
    }
}

impl Drop for GhidraSession {
    /// Closing the connection ends `Serve.java`, and Ghidra exits. The wait for
    /// that happens on its own thread, so dropping a session never blocks.
    fn drop(&mut self) {
        let _ = self.connection.stream.shutdown(Shutdown::Both);
        if let Some(child) = self.connection.child().take() {
            thread::spawn(move || wait(child));
        }
    }
}

/// The saved export at `path`, removed so no analysis loads it.
fn take_saved(path: &Path) -> Option<wire::Program> {
    let program = fs::read(path)
        .ok()
        .and_then(|bytes| wire::Program::decode(bytes.as_slice()).ok());
    let _ = fs::remove_file(path);
    program
}

/// Save `program`, the saved export before an edit, at `path` with what the edit changed.
// ponytail: rewrites the whole export per edit; keep a log of edits beside it if that gets slow.
fn save_changes(
    path: &Path,
    mut program: wire::Program,
    changes: &wire::Changes,
) -> io::Result<()> {
    for change in &changes.functions {
        if let Ok(ix) = program
            .functions
            .binary_search_by_key(&change.entry, |function| function.entry)
        {
            let function = &mut program.functions[ix];
            function.name.clone_from(&change.name);
            function.decompilation.clone_from(&change.decompilation);
        }
    }
    for comment in &changes.comments {
        let instruction = program
            .functions
            .iter_mut()
            .flat_map(|function| &mut function.instructions)
            .find(|instruction| instruction.address == comment.address);
        if let Some(instruction) = instruction {
            instruction.comment = (!comment.text.is_empty()).then(|| comment.text.clone());
        }
    }
    for strings in &changes.strings {
        let instruction = program
            .functions
            .iter_mut()
            .flat_map(|function| &mut function.instructions)
            .find(|instruction| instruction.address == strings.address);
        if let Some(instruction) = instruction {
            instruction.strings.clone_from(&strings.lines);
        }
    }
    if changes.start.is_some() {
        program.start = changes.start;
    }
    for bookmark in &changes.bookmarks {
        match (
            program.bookmarks.binary_search(&bookmark.address),
            bookmark.on,
        ) {
            (Err(ix), true) => program.bookmarks.insert(ix, bookmark.address),
            (Ok(ix), false) => {
                program.bookmarks.remove(ix);
            }
            _ => {}
        }
    }
    if let Some(imports) = &changes.imports {
        program.libraries.clone_from(&imports.libraries);
    }
    // Synced before the rename, like a fresh export, since an empty file decodes as an empty program.
    let temporary = path.with_extension(format!("{}.edit", process::id()));
    let saved = File::create(&temporary)
        .and_then(|mut file| {
            file.write_all(&program.encode_to_vec())?;
            file.sync_all()
        })
        .and_then(|()| fs::rename(&temporary, path));
    if saved.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    saved
}

/// `stream` once it has sent `token` and a newline, ready for edits that each
/// get `timeout`.
fn greeted(stream: TcpStream, token: &str, timeout: Duration) -> io::Result<TcpStream> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(GREETING))?;
    let mut greeting = vec![0; token.len() + 1];
    (&stream).read_exact(&mut greeting)?;
    if greeting != format!("{token}\n").as_bytes() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "wrong token",
        ));
    }
    // An edit gets as long as a whole analysis: a rename decompiles at most
    // every function again, which an analysis does after analyzing the binary.
    stream.set_read_timeout(Some(timeout))?;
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

/// The last lines of the log at `path`.
fn tail(path: &Path) -> String {
    let log = fs::read_to_string(path).unwrap_or_default();
    let lines: Vec<_> = log.lines().collect();
    lines[lines.len().saturating_sub(LOG_TAIL)..].join("\n")
}

/// Wait for `child` to exit, killing its process tree after [`EXIT_GRACE`].
fn wait(mut child: Child) -> io::Result<ExitStatus> {
    let started_at = Instant::now();
    while started_at.elapsed() < EXIT_GRACE {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        thread::sleep(POLL_INTERVAL);
    }
    headless::terminate_process_tree(&mut child);
    child.wait()
}

/// Read one message written with a varint length before it, as protobuf's
/// `writeDelimitedTo` does.
fn read_delimited<M: Message + Default>(reader: &mut impl Read) -> io::Result<M> {
    let mut length = 0;
    for shift in (0..64).step_by(7) {
        let mut byte = [0];
        reader.read_exact(&mut byte)?;
        length |= u64::from(byte[0] & 0x7f) << shift;
        if byte[0] & 0x80 == 0 {
            if length > MAX_MESSAGE {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("a {length}-byte message is longer than any reply"),
                ));
            }
            let mut message = vec![0; length as usize];
            reader.read_exact(&mut message)?;
            return M::decode(message.as_slice())
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "message length runs past 64 bits",
    ))
}

fn edit_into_wire(edit: &Edit) -> wire::Edit {
    use wire::edit::Kind;
    let kind = match edit {
        Edit::Rename { entry, name } => Kind::Rename(wire::Rename {
            entry: entry.0,
            name: name.clone(),
        }),
        Edit::Comment { address, text } => Kind::Comment(wire::Comment {
            address: address.0,
            text: text.clone(),
        }),
        Edit::Bookmark { address, on } => Kind::Bookmark(wire::Bookmark {
            address: address.0,
            on: *on,
        }),
    };
    wire::Edit { kind: Some(kind) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        GhidraAdapter,
        test_support::{TempDirectory, fake_headless, fake_jdk},
    };
    use reve_model::{Address, TokenKind};
    use std::path::PathBuf;

    fn setup(mode: &str) -> (TempDirectory, GhidraConfig, PathBuf) {
        let temp = TempDirectory::new(&format!("session-{mode}")).unwrap();
        let launcher = fake_headless(temp.path(), "fake headless", mode).unwrap();
        let project = temp.path().join("project");
        fs::create_dir_all(&project).unwrap();
        let config = GhidraConfig::new(launcher, temp.path())
            .with_java_home(fake_jdk(temp.path()).unwrap())
            .with_timeout(Duration::from_secs(20));
        (temp, config, project)
    }

    /// Connects as `Serve.java` for the fake launcher in `directory`, after a
    /// stranger without the token tries first, with the launch's port and
    /// token. Returns the connection and the token.
    fn connect(directory: &Path) -> (TcpStream, String) {
        // The launcher writes its arguments, then the token.
        let token = loop {
            let token = fs::read_to_string(directory.join("token")).unwrap_or_default();
            if token.trim().len() == 32 {
                break token.trim().to_owned();
            }
            thread::sleep(Duration::from_millis(20));
        };
        let args = fs::read_to_string(directory.join("args")).unwrap();
        let port = args.lines().last().unwrap().parse::<u16>().unwrap();

        let mut stranger = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
        stranger
            .write_all(format!("{}\n", "0".repeat(32)).as_bytes())
            .unwrap();
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
        stream.write_all(format!("{token}\n").as_bytes()).unwrap();
        (stream, token)
    }

    /// Plays `Serve.java` for the fake launcher in `directory`: answers each
    /// edit with the next of `answers`, then stops the launcher once rêve
    /// hangs up. Returns the edits it read and the token it sent.
    fn serve(
        directory: PathBuf,
        answers: Vec<wire::Changes>,
    ) -> thread::JoinHandle<(Vec<wire::Edit>, String)> {
        thread::spawn(move || {
            let (mut stream, token) = connect(&directory);
            let mut edits = Vec::new();
            for answer in answers {
                edits.push(read_delimited(&mut stream).unwrap());
                stream
                    .write_all(&answer.encode_length_delimited_to_vec())
                    .unwrap();
            }
            assert!(
                read_delimited::<wire::Edit>(&mut stream).is_err(),
                "rêve hangs up when the session closes"
            );
            fs::write(directory.join("stop"), "").unwrap();
            (edits, token)
        })
    }

    #[test]
    fn edits_go_to_ghidra_and_its_changes_come_back() {
        let (temp, config, project) = setup("serve");
        let rename = Edit::Rename {
            entry: Address(0x1000),
            name: "parse".into(),
        };
        let ghidra = serve(
            temp.path().to_path_buf(),
            vec![
                wire::Changes {
                    functions: vec![wire::Function {
                        name: "parse".into(),
                        entry: 0x1000,
                        ..wire::Function::default()
                    }],
                    ..wire::Changes::default()
                },
                wire::Changes {
                    error: Some("No instruction at 00001002.".into()),
                    ..wire::Changes::default()
                },
            ],
        );

        let saved = temp.path().join("saved.pb");
        let program = wire::Program {
            functions: vec![wire::Function {
                name: "FUN_00001000".into(),
                entry: 0x1000,
                ..wire::Function::default()
            }],
            ..wire::Program::default()
        };
        fs::write(&saved, program.encode_to_vec()).unwrap();

        let mut session = GhidraSession::start(
            &config,
            &project,
            Some(saved.clone()),
            &CancellationToken::new(),
        )
        .unwrap();
        let renamed = session.edit(&rename).unwrap();
        let refused = session.edit(&Edit::Comment {
            address: Address(0x1002),
            text: "checks the magic".into(),
        });
        let status = session.close().unwrap();

        assert_eq!(renamed.functions[0].entry, Address(0x1000));
        assert_eq!(renamed.functions[0].name, "parse");
        assert!(
            matches!(&refused, Err(EditError::Refused(why)) if why == "No instruction at 00001002."),
            "{refused:?}"
        );
        assert!(status.success(), "Ghidra exits once the session closes");
        let (edits, token) = ghidra.join().unwrap();
        assert_eq!(edits[0], edit_into_wire(&rename));
        assert_eq!(
            crate::export::read_export(&saved).unwrap().functions[0].name,
            "parse",
            "the saved export holds the edit"
        );
        let args = fs::read_to_string(temp.path().join("args")).unwrap();
        let args: Vec<_> = args.lines().collect();
        assert_eq!(
            args[2..8],
            [
                "-process",
                "-noanalysis",
                "-scriptPath",
                SCRIPTS_DIR,
                "-postScript",
                "Serve.java"
            ]
        );
        assert!(
            !args.contains(&token.as_str()),
            "any local user can read Ghidra's arguments, and connect first with the token"
        );
    }

    #[test]
    fn no_saved_export_outlives_an_edit_ghidra_never_answered() {
        let (temp, config, project) = setup("serve");
        let saved = temp.path().join("saved.pb");
        fs::write(&saved, wire::Program::default().encode_to_vec()).unwrap();
        let ghidra = thread::spawn({
            let (directory, saved) = (temp.path().to_path_buf(), saved.clone());
            move || {
                let (mut stream, _) = connect(&directory);
                read_delimited::<wire::Edit>(&mut stream).unwrap();
                let loadable = saved.exists();
                fs::write(directory.join("stop"), "").unwrap();
                loadable
            }
        });

        let mut session = GhidraSession::start(
            &config,
            &project,
            Some(saved.clone()),
            &CancellationToken::new(),
        )
        .unwrap();
        let lost = session.edit(&Edit::Bookmark {
            address: Address(0x1000),
            on: true,
        });

        assert!(matches!(lost, Err(EditError::Lost(_))), "{lost:?}");
        assert!(
            !ghidra.join().unwrap(),
            "a quit while Ghidra makes an edit leaves the saved export to load without it"
        );
        assert!(
            !saved.exists(),
            "the next analysis exports the project again"
        );
        session.close().unwrap();
    }

    #[test]
    fn stopping_a_session_kills_a_ghidra_stuck_on_an_edit() {
        let (temp, config, project) = setup("serve");
        let received = temp.path().join("received");
        let ghidra = thread::spawn({
            let (directory, received) = (temp.path().to_path_buf(), received.clone());
            move || {
                let (mut stream, _) = connect(&directory);
                read_delimited::<wire::Edit>(&mut stream).unwrap();
                fs::write(received, "").unwrap();
                read_delimited::<wire::Edit>(&mut stream).is_err()
            }
        });

        let mut session =
            GhidraSession::start(&config, &project, None, &CancellationToken::new()).unwrap();
        let stopper = session.stopper();
        thread::spawn(move || {
            while !received.exists() {
                thread::sleep(Duration::from_millis(20));
            }
            stopper.stop();
        });
        let lost = session.edit(&Edit::Bookmark {
            address: Address(0x1000),
            on: true,
        });
        let started_at = Instant::now();
        let status = session.close().unwrap();

        assert!(matches!(lost, Err(EditError::Lost(_))), "{lost:?}");
        assert!(ghidra.join().unwrap(), "rêve hangs up");
        assert!(
            !status.success() && started_at.elapsed() < EXIT_GRACE,
            "Ghidra is killed rather than left to exit ({status})"
        );
    }

    #[test]
    fn an_edit_ghidra_never_answers_times_out() {
        let (temp, config, project) = setup("serve");
        let config = config.with_timeout(Duration::from_secs(3));
        let ghidra = thread::spawn({
            let directory = temp.path().to_path_buf();
            move || {
                let (mut stream, _) = connect(&directory);
                read_delimited::<wire::Edit>(&mut stream).unwrap();
                let hung_up = read_delimited::<wire::Edit>(&mut stream).is_err();
                fs::write(directory.join("stop"), "").unwrap();
                hung_up
            }
        });

        let mut session =
            GhidraSession::start(&config, &project, None, &CancellationToken::new()).unwrap();
        let lost = session.edit(&Edit::Bookmark {
            address: Address(0x1000),
            on: true,
        });
        session.close().unwrap();

        assert!(
            matches!(&lost, Err(EditError::Lost(error))
                if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)),
            "{lost:?}"
        );
        assert!(ghidra.join().unwrap(), "rêve hangs up");
    }

    #[test]
    fn read_delimited_refuses_a_length_no_reply_has() {
        let mut prefix = Vec::new();
        prost::encoding::encode_varint(u64::MAX, &mut prefix);

        let error = read_delimited::<wire::Changes>(&mut prefix.as_slice()).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
    }

    #[test]
    fn save_changes_writes_names_decompilations_comments_and_bookmarks() {
        let temp = TempDirectory::new("session-save-changes").unwrap();
        let saved = temp.path().join("saved.pb");
        let instruction = |address| wire::Instruction {
            address,
            ..wire::Instruction::default()
        };
        let library = |name: &str| wire::Library {
            name: name.into(),
            ..wire::Library::default()
        };
        let program = wire::Program {
            functions: vec![
                wire::Function {
                    name: "FUN_00001000".into(),
                    entry: 0x1000,
                    instructions: vec![instruction(0x1000), instruction(0x1004)],
                    ..wire::Function::default()
                },
                wire::Function {
                    name: "FUN_00002000".into(),
                    entry: 0x2000,
                    instructions: vec![instruction(0x2000)],
                    ..wire::Function::default()
                },
            ],
            bookmarks: vec![0x1000],
            libraries: vec![library("<EXTERNAL>")],
            ..wire::Program::default()
        };
        let decompilation = wire::Decompilation {
            signature: "void parse(void)".into(),
            ..wire::Decompilation::default()
        };

        save_changes(
            &saved,
            program,
            &wire::Changes {
                functions: vec![wire::Function {
                    name: "parse".into(),
                    entry: 0x2000,
                    decompilation: Some(decompilation),
                    ..wire::Function::default()
                }],
                comments: vec![wire::Comment {
                    address: 0x1004,
                    text: "checks the magic".into(),
                }],
                bookmarks: vec![
                    wire::Bookmark {
                        address: 0x1000,
                        on: false,
                    },
                    wire::Bookmark {
                        address: 0x2000,
                        on: true,
                    },
                ],
                imports: Some(wire::Imports {
                    libraries: vec![library("<EXTERNAL>"), library("libc.so.6")],
                }),
                ..wire::Changes::default()
            },
        )
        .unwrap();

        let program = crate::export::read_export(&saved).unwrap();
        assert_eq!(program.functions[0].name, "FUN_00001000");
        assert_eq!(program.functions[1].name, "parse");
        assert_eq!(
            program.functions[1]
                .decompilation
                .as_ref()
                .unwrap()
                .signature,
            "void parse(void)"
        );
        assert_eq!(
            program.functions[1].instructions.len(),
            1,
            "instructions stay"
        );
        assert_eq!(
            program.functions[0].instructions[1].comment.as_deref(),
            Some("checks the magic")
        );
        assert_eq!(program.bookmarks, [Address(0x2000)]);
        let libraries: Vec<_> = program
            .imports
            .libraries()
            .iter()
            .map(|l| &l.name)
            .collect();
        assert_eq!(
            libraries,
            ["<EXTERNAL>", "libc.so.6"],
            "a rename's Imports replace them"
        );
        assert_eq!(
            fs::read_dir(temp.path()).unwrap().count(),
            1,
            "no temporary file is left"
        );
    }

    #[test]
    fn save_changes_saves_what_apply_applies() {
        let temp = TempDirectory::new("session-save-strings").unwrap();
        let saved = temp.path().join("saved.pb");
        let instruction = |address, strings: &[&str]| wire::Instruction {
            address,
            strings: strings.iter().map(|&line| line.into()).collect(),
            ..wire::Instruction::default()
        };
        let program = wire::Program {
            functions: vec![wire::Function {
                name: "FUN_00001000".into(),
                entry: 0x1000,
                instructions: vec![
                    instruction(0x1000, &[]),
                    instruction(0x1004, &["= \"Error: \""]),
                ],
                ..wire::Function::default()
            }],
            bookmarks: vec![0x1000],
            start: Some(0x1004),
            ..wire::Program::default()
        };
        let strings = |address, lines: &[&str]| wire::Strings {
            address,
            lines: lines.iter().map(|&line| line.into()).collect(),
        };
        let changes = wire::Changes {
            functions: vec![wire::Function {
                name: "parse".into(),
                entry: 0x1000,
                decompilation: Some(wire::Decompilation::default()),
                ..wire::Function::default()
            }],
            comments: vec![
                wire::Comment {
                    address: 0x1000,
                    text: String::new(),
                },
                wire::Comment {
                    address: 0x1004,
                    text: "checks the magic".into(),
                },
            ],
            bookmarks: vec![wire::Bookmark {
                address: 0x1004,
                on: true,
            }],
            imports: Some(wire::Imports {
                libraries: vec![wire::Library {
                    name: "<EXTERNAL>".into(),
                    ..wire::Library::default()
                }],
            }),
            strings: vec![
                strings(0x1000, &["= \"off\"", "= \"on\""]),
                strings(0x1004, &[]),
            ],
            start: Some(0x1000),
            ..wire::Changes::default()
        };

        save_changes(&saved, program.clone(), &changes).unwrap();

        let saved = crate::export::read_export(&saved).unwrap();
        let instructions = &saved.functions[0].instructions;
        assert_eq!(instructions[0].strings, ["= \"off\"", "= \"on\""]);
        assert!(
            instructions[1].strings.is_empty(),
            "the comment hides the string, as in a fresh export"
        );
        assert_eq!(saved.start, Some(Address(0x1000)));
        let mut applied = crate::export::into_model(program);
        applied.apply(&crate::export::changes_into_model(changes).unwrap());
        assert!(
            saved == applied,
            "the saved export holds every change, as the open program does"
        );
    }

    #[test]
    fn start_reports_a_ghidra_that_exits_before_connecting() {
        let (_temp, config, project) = setup("fail");

        let error =
            GhidraSession::start(&config, &project, None, &CancellationToken::new()).unwrap_err();

        match error {
            ParserError::GhidraFailed { status, stdout, .. } => {
                assert_eq!(status.code(), Some(23));
                assert!(stdout.contains("fake stdout"), "the log's tail: {stdout}");
            }
            other => panic!("expected GhidraFailed, got {other:?}"),
        }
    }

    #[test]
    fn a_binary_never_analyzed_has_no_session() {
        let (temp, config, _project) = setup("serve");
        let input = temp.path().join("never analyzed.elf");
        fs::write(&input, b"fake ELF input").unwrap();

        let error = GhidraAdapter::new(config)
            .session(&input, &[0; 32], &CancellationToken::new())
            .unwrap_err();

        assert!(matches!(error, ParserError::NotAnalyzed(_)), "{error:?}");
    }

    /// Edits a real binary with real Ghidra, then checks both the saved export
    /// and a fresh export from the project hold the edits.
    #[test]
    #[ignore = "runs the Ghidra from scripts/bootstrap.py for about a minute"]
    fn real_ghidra_makes_and_saves_edits() {
        let temp = TempDirectory::new("session-real").unwrap();
        let mut config = GhidraConfig::from_environment();
        config.projects_dir = temp.path().join("projects");
        let cache = temp.path().join("cache");
        config.cache_dir = Some(cache.clone());
        let input = Path::new(env!("CARGO_MANIFEST_DIR")).join(
            "../../../.tools/ghidra/ghidra_12.2_PUBLIC/GPL/DemanglerGnu/os/linux_x86_64/demangler_gnu_v2_41",
        );
        let adapter = GhidraAdapter::new(config);
        let program = adapter.analyze(&input).unwrap();

        // A function another function's C calls by name, with more code than a thunk's jump.
        let calls = |caller: &reve_model::Function, name: &str| {
            caller
                .decompilation
                .iter()
                .flat_map(|d| &d.lines)
                .flat_map(|l| &l.tokens)
                .any(|token| token.kind == TokenKind::Function && token.text == name)
        };
        let (callee, caller) = program
            .functions
            .iter()
            .filter(|function| function.instructions.len() > 3)
            .find_map(|callee| {
                let caller = program
                    .functions
                    .iter()
                    .find(|caller| caller.entry != callee.entry && calls(caller, &callee.name))?;
                Some((callee, caller))
            })
            .expect("some function has a caller");
        let at = callee.instructions[0].address;

        let mut session = adapter
            .session(&input, &program.sha256, &CancellationToken::new())
            .unwrap();
        let renamed = session
            .edit(&Edit::Rename {
                entry: callee.entry,
                name: "reve_renamed".into(),
            })
            .unwrap();
        let shown = renamed
            .functions
            .iter()
            .find(|change| change.entry == caller.entry)
            .expect("the caller is decompiled again");
        let caller_now = reve_model::Function {
            decompilation: shown.decompilation.clone(),
            ..caller.clone()
        };
        assert!(
            calls(&caller_now, "reve_renamed"),
            "the caller's C shows the new name"
        );

        let refused = session.edit(&Edit::Rename {
            entry: callee.entry,
            name: "has space".into(),
        });
        assert!(matches!(refused, Err(EditError::Refused(_))), "{refused:?}");

        let restored = session
            .edit(&Edit::Rename {
                entry: callee.entry,
                name: String::new(),
            })
            .unwrap();
        assert_eq!(
            restored.functions[0].name,
            format!("FUN_{:08x}", callee.entry.0),
            "an empty name is Ghidra's default"
        );
        let commented = session
            .edit(&Edit::Comment {
                address: at,
                text: "checks the magic".into(),
            })
            .unwrap();
        assert_eq!(commented.comments, [(at, Some("checks the magic".into()))]);
        let marked = session
            .edit(&Edit::Bookmark {
                address: at,
                on: true,
            })
            .unwrap();
        assert_eq!(marked.bookmarks, [(at, true)]);
        let (library, thunk) = program
            .imports
            .libraries()
            .iter()
            .find_map(|library| {
                library.entries.iter().find_map(|entry| match entry {
                    reve_model::LibraryEntry::Import(import) => {
                        Some((&library.name, program.import_target(import)?))
                    }
                    _ => None,
                })
            })
            .expect("some import is called through a thunk");
        let imports = session
            .edit(&Edit::Rename {
                entry: thunk,
                name: "reve_thunk".into(),
            })
            .unwrap()
            .imports
            .expect("a rename answers with Ghidra's Imports");
        let symbol = reve_model::LibraryEntry::Symbol {
            name: "reve_thunk".into(),
            address: thunk,
        };
        assert!(
            imports
                .libraries()
                .iter()
                .any(|l| &l.name == library && l.entries.contains(&symbol)),
            "{imports:?}"
        );
        session
            .edit(&Edit::Rename {
                entry: thunk,
                name: String::new(),
            })
            .unwrap();
        let (loads, strings) = program
            .functions
            .iter()
            .flat_map(|function| &function.instructions)
            .find(|instruction| !instruction.strings.is_empty() && instruction.address != at)
            .map(|instruction| (instruction.address, instruction.strings.clone()))
            .expect("some instruction loads a string");
        let hidden = session
            .edit(&Edit::Comment {
                address: loads,
                text: "hides the strings".into(),
            })
            .unwrap();
        assert_eq!(
            hidden.strings,
            [(loads, Vec::new())],
            "a comment hides them"
        );
        let shown = session
            .edit(&Edit::Comment {
                address: loads,
                text: String::new(),
            })
            .unwrap();
        assert_eq!(
            shown.strings,
            [(loads, strings.clone())],
            "removing it brings them back"
        );
        let starts = program.start.expect("the binary has a start");
        assert_ne!(callee.entry, starts, "the callee isn't the start");
        assert_eq!(
            renamed.start,
            Some(starts),
            "renaming another function leaves the start alone"
        );
        let opener = program
            .functions
            .iter()
            .find(|function| function.entry == starts)
            .expect("a function starts there");
        let moved = session
            .edit(&Edit::Rename {
                entry: starts,
                name: "reve_moved".into(),
            })
            .unwrap();
        assert!(
            moved.start.is_some_and(|start| start != starts),
            "the next starting symbol: {:?}",
            moved.start
        );
        let back = session
            .edit(&Edit::Rename {
                entry: starts,
                name: opener.name.clone(),
            })
            .unwrap();
        assert_eq!(back.start, Some(starts), "naming it back moves it back");
        session
            .edit(&Edit::Rename {
                entry: callee.entry,
                name: "reve_saved".into(),
            })
            .unwrap();
        assert!(session.close().unwrap().success());

        let check = |program: reve_model::Program| {
            let function = program
                .functions
                .iter()
                .find(|function| function.entry == callee.entry)
                .unwrap();
            assert_eq!(function.name, "reve_saved");
            assert_eq!(
                function.instructions[0].comment.as_deref(),
                Some("checks the magic")
            );
            assert!(program.bookmarks.contains(&at));
            let loading = program
                .functions
                .iter()
                .flat_map(|function| &function.instructions)
                .find(|instruction| instruction.address == loads)
                .unwrap();
            assert_eq!(loading.strings, strings);
            assert_eq!(program.start, Some(starts));
        };
        check(adapter.analyze(&input).unwrap());
        let saved = adapter.analyze(&input).unwrap();
        fs::remove_dir_all(cache).unwrap();
        check(adapter.analyze(&input).unwrap());
        assert!(
            saved == adapter.analyze(&input).unwrap(),
            "the saved export is a fresh export"
        );
    }
}
