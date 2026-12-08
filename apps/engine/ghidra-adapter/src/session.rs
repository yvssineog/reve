//! Ghidra kept running on one binary's project, making the user's edits to it.
//!
//! Edits and the changes Ghidra answers with are length-delimited protobuf
//! messages on the connection `Serve.java` made back to rêve.

use std::{
    fmt,
    io::{self, Write},
    mem,
    net::TcpStream,
    path::Path,
    sync::Arc,
    time::Instant,
};

use prost::Message;
use reve_model::{Changes, Edit};

use crate::{
    CancellationToken,
    adapter::Binary,
    export::changes_into_model,
    headless::{Launch, Mode, Shared, StopReader, read_delimited},
    project::{Kept, Lease},
    proto::reve::engine::v1 as wire,
};

const ELSEWHERE: &str = "Another rêve window is editing this binary.";
const CHANGED: &str = "Another window changed this binary; reopen it to edit it.";
const LOST: &str = "Lost Ghidra; reopen the binary to edit it.";

/// Ghidra on one binary's kept project, making this window's edits until the
/// session is dropped or closed. Every edit is saved to the project and to the
/// saved export before it returns.
#[derive(Debug)]
pub struct GhidraSession {
    // Shared with the session's stoppers.
    shared: Arc<Shared>,
    state: State,
}

#[derive(Debug)]
enum State {
    Serving(Box<Ghidra>),
    HeldElsewhere {
        binary: Box<Binary>,
        on_screen: Kept,
    },
    Refused(String),
}

/// Ghidra on the binary's kept project, under its lease.
#[derive(Debug)]
pub(crate) struct Ghidra {
    pub(crate) launch: Launch,
    pub(crate) binary: Binary,
    pub(crate) kept: Kept,
    pub(crate) lease: Lease,
}

/// Ends a session from any thread, even while the session waits on an edit.
#[derive(Clone, Debug)]
pub struct Stopper(Arc<Shared>);

impl Stopper {
    /// Kill Ghidra and close the connection, so an edit waiting on it fails
    /// with [`EditError::Lost`] at once.
    pub fn stop(&self) {
        self.0.stop();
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
    /// The Ghidra that just sent `program`, kept open on its project to make edits. Writes the
    /// saved export.
    pub(crate) fn serving(ghidra: Ghidra, program: &wire::Program) -> Self {
        if let Some(saved) = ghidra.binary.saved(&ghidra.kept) {
            ghidra.lease.save(&saved, program);
        }
        Self {
            shared: ghidra.launch.shared(),
            state: State::Serving(Box::new(ghidra)),
        }
    }

    /// Ghidra started now on the kept project at `location`, whose saved export of state `kept`
    /// is on screen. It connects by the first edit, which waits for it.
    pub(crate) fn cached(binary: Binary, lease: Lease, kept: Kept, location: &Path) -> Self {
        let shared = Arc::default();
        let state = serve(&shared, binary, lease, kept, location);
        Self { shared, state }
    }

    /// No Ghidra while another window has the binary; see [`Self::edit`].
    pub(crate) fn held_elsewhere(binary: Binary, on_screen: Kept) -> Self {
        Self {
            shared: Arc::default(),
            state: State::HeldElsewhere {
                binary: Box::new(binary),
                on_screen,
            },
        }
    }

    pub(crate) fn refused(why: String) -> Self {
        Self {
            shared: Arc::default(),
            state: State::Refused(why),
        }
    }

    /// Ask Ghidra to make `edit`, and return what changed once Ghidra has saved it.
    ///
    /// Waits while Ghidra starts. While another window has the binary, the edit is refused; once
    /// that window lets go, the session takes the binary over, as long as the project is still in
    /// the state the program on screen shows. The saved export is removed until it holds the edit
    /// too: if rêve stops in between, the next open exports the project again instead of loading a
    /// program without it.
    pub fn edit(&mut self, edit: &Edit) -> Result<Changes, EditError> {
        self.state = match mem::replace(&mut self.state, State::Refused(String::new())) {
            State::HeldElsewhere { binary, on_screen } => {
                take_over(&self.shared, *binary, on_screen)
            }
            state => state,
        };
        let ghidra = match &mut self.state {
            State::Serving(ghidra) => ghidra,
            State::HeldElsewhere { .. } => return Err(EditError::Refused(ELSEWHERE.into())),
            State::Refused(why) => return Err(EditError::Refused(why.clone())),
        };
        if let Err(error) = ghidra.launch.accept(&CancellationToken::new()) {
            let why = format!("Ghidra couldn't open the binary for edits: {error}");
            self.state = State::Refused(why.clone());
            return Err(EditError::Lost(io::Error::other(why)));
        }
        if self.shared.stopped() {
            self.state = State::Refused(LOST.into());
            return Err(EditError::Lost(io::ErrorKind::Interrupted.into()));
        }
        let mut stream: &TcpStream = self.shared.stream().expect("accept connected Serve.java");
        let program = ghidra
            .binary
            .saved(&ghidra.kept)
            .and_then(|saved| ghidra.lease.take(&saved));
        match ghidra.binary.projects.bump(&ghidra.lease, &ghidra.kept) {
            Ok(kept) => ghidra.kept = kept,
            Err(error) => {
                if let (Some(saved), Some(program)) = (ghidra.binary.saved(&ghidra.kept), &program)
                {
                    ghidra.lease.save(&saved, program);
                }
                return Err(EditError::Refused(format!(
                    "rêve couldn't count the edit: {error}"
                )));
            }
        }
        let deadline = Instant::now() + ghidra.binary.config.timeout;
        let reply = stream
            .write_all(&edit_into_wire(edit).encode_length_delimited_to_vec())
            .and_then(|()| {
                let mut reader = StopReader::new(stream, &self.shared, Some(deadline));
                read_delimited::<wire::Changes>(&mut reader)
            });
        let changes = match reply {
            Ok(changes) => changes,
            Err(error) => {
                self.shared.stop();
                self.state = State::Refused(LOST.into());
                return Err(EditError::Lost(error));
            }
        };
        if let (Some(saved), Some(program)) = (ghidra.binary.saved(&ghidra.kept), program) {
            let program = match changes.error {
                Some(_) => program,
                None => patched(program, &changes),
            };
            ghidra.lease.save(&saved, &program);
        }
        changes_into_model(changes).map_err(EditError::Refused)
    }

    /// What stops this session from another thread, such as one that closed
    /// the binary while this session waits on Ghidra.
    pub fn stopper(&self) -> Stopper {
        Stopper(Arc::clone(&self.shared))
    }

    /// End the session: kill Ghidra, wait for it, then let the binary go. Every edit was saved
    /// before it returned, so nothing is lost. Dropping the session does the same.
    pub fn close(self) -> io::Result<()> {
        self.shared.stop();
        self.shared.reap().transpose().map(|_| ())
    }
}

fn take_over(shared: &Arc<Shared>, binary: Binary, on_screen: Kept) -> State {
    let lease = match binary.projects.lease() {
        Ok(Some(lease)) => lease,
        Ok(None) => {
            return State::HeldElsewhere {
                binary: Box::new(binary),
                on_screen,
            };
        }
        Err(error) => return State::Refused(error.to_string()),
    };
    match binary.projects.kept() {
        Ok(Some((kept, location))) if kept == on_screen => {
            serve(shared, binary, lease, kept, &location)
        }
        Ok(_) => State::Refused(CHANGED.into()),
        Err(error) => State::Refused(error.to_string()),
    }
}

fn serve(shared: &Arc<Shared>, binary: Binary, lease: Lease, kept: Kept, location: &Path) -> State {
    match Launch::start(&binary.config, location, Mode::Edit, shared) {
        Ok(launch) => State::Serving(Box::new(Ghidra {
            launch,
            binary,
            kept,
            lease,
        })),
        Err(error) => State::Refused(format!(
            "Ghidra couldn't open the binary for edits: {error}"
        )),
    }
}

// ponytail: rewrites the whole export per edit; keep a log of edits beside it if that gets slow.
fn patched(mut program: wire::Program, changes: &wire::Changes) -> wire::Program {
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
    program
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
        GhidraAdapter, GhidraConfig, Opened,
        export::read_export,
        headless::SCRIPTS_DIR,
        test_support::{
            TempDirectory, binary, fake_headless, kept, open, open_and_close, saved, setup,
        },
    };
    use reve_model::{Address, TokenKind};
    use std::{fs, thread, time::Duration};

    fn bookmark() -> Edit {
        Edit::Bookmark {
            address: Address(0x1000),
            on: true,
        }
    }

    #[test]
    fn edits_go_to_ghidra_and_its_changes_come_back() {
        let (_temp, config, input) = setup("serve");
        let (mut opened, mut ghidra) = open(&config, &input);
        let rename = Edit::Rename {
            entry: Address(0x1000),
            name: "parse".into(),
        };
        let answering = thread::spawn(move || {
            let renamed = ghidra.answer(&wire::Changes {
                functions: vec![wire::Function {
                    name: "parse".into(),
                    entry: 0x1000,
                    ..wire::Function::default()
                }],
                ..wire::Changes::default()
            });
            ghidra.answer(&wire::Changes {
                error: Some("No instruction at 00001002.".into()),
                ..wire::Changes::default()
            });
            assert!(
                ghidra.edit().is_none(),
                "rêve hangs up when the session closes"
            );
            (ghidra, renamed)
        });

        let renamed = opened.session.edit(&rename).unwrap();
        let refused = opened.session.edit(&Edit::Comment {
            address: Address(0x1002),
            text: "checks the magic".into(),
        });
        opened.session.close().unwrap();
        let (ghidra, edit) = answering.join().unwrap();

        assert_eq!(renamed.functions[0].entry, Address(0x1000));
        assert_eq!(renamed.functions[0].name, "parse");
        assert!(
            matches!(&refused, Err(EditError::Refused(why)) if why == "No instruction at 00001002."),
            "{refused:?}"
        );
        assert_eq!(edit, edit_into_wire(&rename));
        let saved = saved(&config);
        assert_eq!(saved.len(), 1);
        assert_eq!(
            read_export(&saved[0]).unwrap().functions[0].name,
            "parse",
            "the saved export holds the edit"
        );
        assert!(
            kept(&config).unwrap().ends_with(" 2"),
            "every edit sent counts, refused or not"
        );
        let args = &ghidra.args;
        assert_eq!(args[2], "-import");
        let serve = Path::new(SCRIPTS_DIR).join("Serve.java");
        assert_eq!(
            args[args.len() - 6..args.len() - 2],
            [
                "-scriptPath",
                SCRIPTS_DIR,
                "-postScript",
                serve.to_str().unwrap()
            ]
        );
        assert_eq!(ghidra.mode(), "export");
        assert!(
            !args.contains(&ghidra.token),
            "any local user can read Ghidra's arguments, and connect first with the token"
        );
    }

    #[test]
    fn no_saved_export_outlives_an_edit_ghidra_never_answered() {
        let (_temp, config, input) = setup("serve");
        let (mut opened, mut ghidra) = open(&config, &input);
        let quitting = thread::spawn({
            let config = config.clone();
            move || {
                ghidra.edit().unwrap();
                saved(&config).is_empty()
            }
        });

        let lost = opened.session.edit(&bookmark());

        assert!(matches!(lost, Err(EditError::Lost(_))), "{lost:?}");
        assert!(
            quitting.join().unwrap(),
            "a quit while Ghidra makes an edit leaves no saved export to load without it"
        );
        assert!(
            saved(&config).is_empty(),
            "the next open exports the project again"
        );
        assert!(
            kept(&config).unwrap().ends_with(" 1"),
            "the lost edit counts, since Ghidra may have saved it"
        );
        let after = opened.session.edit(&bookmark());
        assert!(matches!(after, Err(EditError::Refused(_))), "{after:?}");
    }

    #[test]
    fn stopping_a_session_kills_a_ghidra_stuck_on_an_edit() {
        let (_temp, config, input) = setup("serve");
        let (mut opened, mut ghidra) = open(&config, &input);
        let stopper = opened.session.stopper();
        let stuck = thread::spawn(move || {
            ghidra.edit().unwrap();
            stopper.stop();
            ghidra.edit().is_none()
        });

        let lost = opened.session.edit(&bookmark());

        assert!(matches!(lost, Err(EditError::Lost(_))), "{lost:?}");
        assert!(stuck.join().unwrap(), "rêve hangs up");
        #[cfg(unix)]
        crate::test_support::assert_launcher_child_stopped(&config);
    }

    #[test]
    fn an_edit_ghidra_never_answers_times_out() {
        let (_temp, config, input) = setup("serve");
        let config = config.with_timeout(Duration::from_secs(3));
        let (mut opened, mut ghidra) = open(&config, &input);
        let stuck = thread::spawn(move || {
            ghidra.edit().unwrap();
            ghidra.edit().is_none()
        });

        let lost = opened.session.edit(&bookmark());
        opened.session.close().unwrap();

        assert!(
            matches!(&lost, Err(EditError::Lost(error))
                if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)),
            "{lost:?}"
        );
        assert!(stuck.join().unwrap(), "rêve hangs up");
    }

    #[test]
    fn a_ghidra_that_exits_before_connecting_loses_the_first_edit() {
        let (_temp, config, input) = setup("serve");
        open_and_close(&config, &input);
        let support = config.analyze_headless.parent().unwrap();
        let config = GhidraConfig {
            analyze_headless: fake_headless(support, "fake failing", "fail").unwrap(),
            ..config
        };
        let mut opened = GhidraAdapter::new(config)
            .open(&input, &CancellationToken::new())
            .unwrap();

        let lost = opened.session.edit(&bookmark());
        let refused = opened.session.edit(&bookmark());

        assert!(
            matches!(&lost, Err(EditError::Lost(error)) if error.to_string().contains("fake stdout")),
            "the log's tail says why: {lost:?}"
        );
        assert!(matches!(refused, Err(EditError::Refused(_))), "{refused:?}");
    }

    #[test]
    fn patched_writes_names_decompilations_comments_and_bookmarks() {
        let instruction = |address| wire::Instruction {
            address,
            ..wire::Instruction::default()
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
            ..wire::Program::default()
        };
        let decompilation = wire::Decompilation {
            signature: "void parse(void)".into(),
            ..wire::Decompilation::default()
        };

        let program = crate::export::into_model(patched(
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
                ..wire::Changes::default()
            },
        ));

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
    }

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
        let adapter = GhidraAdapter::new(config.clone());
        let Opened {
            program,
            mut session,
        } = adapter.open(&input, &CancellationToken::new()).unwrap();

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
        let (entry, at) = (callee.entry, callee.instructions[0].address);

        let renamed = session
            .edit(&Edit::Rename {
                entry,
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
            entry,
            name: "has space".into(),
        });
        assert!(matches!(refused, Err(EditError::Refused(_))), "{refused:?}");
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
        session.close().unwrap();

        let kept_now = kept(&config).unwrap();
        let (attempt, generation) = kept_now.split_once(' ').unwrap();
        let log = fs::read_to_string(binary(&config).join(attempt).join("session.log")).unwrap();
        let serve = Path::new(SCRIPTS_DIR).join("Serve.java");
        assert!(
            log.contains(&format!("SCRIPT: {}", serve.display())),
            "Ghidra ran this build's Serve.java, not the installed extension's"
        );
        assert!(attempt.starts_with("a-"), "{kept_now}");
        assert_eq!(generation, "4", "four edits sent, one refused");

        let check = |program: &reve_model::Program, name: &str| {
            let function = program
                .functions
                .iter()
                .find(|function| function.entry == entry)
                .unwrap();
            assert_eq!(function.name, name);
            assert_eq!(
                function.instructions[0].comment.as_deref(),
                Some("checks the magic")
            );
            assert!(program.bookmarks.contains(&at));
        };
        let Opened {
            program,
            mut session,
        } = adapter.open(&input, &CancellationToken::new()).unwrap();
        check(&program, "reve_renamed");
        let restored = session
            .edit(&Edit::Rename {
                entry,
                name: String::new(),
            })
            .unwrap();
        let default = format!("FUN_{:08x}", entry.0);
        assert_eq!(
            restored.functions[0].name, default,
            "an empty name is Ghidra's default"
        );
        session.close().unwrap();
        assert_eq!(kept(&config).unwrap(), format!("{attempt} 5"));

        fs::remove_dir_all(&cache).unwrap();
        check(&adapter.analyze(&input).unwrap(), &default);
        assert_eq!(
            kept(&config).unwrap(),
            format!("{attempt} 5"),
            "the project is exported, not imported again"
        );
    }
}
