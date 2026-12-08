use std::{
    io, mem,
    path::Path,
    sync::{Arc, Mutex},
};

pub use reve_model::EditError;
use reve_model::{Changes, Edit, EngineSession, Program, ProgramStream};

use crate::{
    CancellationToken, ParserError,
    adapter::Binary,
    export::{ExportError, changes_into_model},
    headless::{Launch, Mode, Shared, lock},
    project::{Kept, Lease},
    proto::reve::engine::v1 as wire,
    stream::{Decompilations, Link, Outcome, Reader, done_editing},
};

const ELSEWHERE: &str = "Another rêve window is editing this binary.";
const CHANGED: &str = "Another window changed this binary; reopen it to edit it.";
const LOST: &str = "Lost Ghidra; reopen the binary to edit it.";

/// Ghidra on one binary's kept project, sending the decompilations its program came without
/// and making this window's edits, until the session is dropped or closed. Every edit is saved
/// to the project before it returns, and to the saved export once that holds every
/// decompilation.
#[derive(Debug)]
pub struct GhidraSession {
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

#[derive(Debug)]
pub(crate) struct Ghidra {
    launch: Launch,
    link: Arc<Mutex<Link>>,
    reader: Option<Reader>,
    decompilations: Option<Decompilations>,
    binary: Binary,
    kept: Kept,
    lease: Arc<Mutex<Lease>>,
}

impl Ghidra {
    pub(crate) fn new(launch: Launch, binary: Binary, kept: Kept, lease: Lease) -> Self {
        Self {
            launch,
            link: Arc::default(),
            reader: None,
            decompilations: None,
            binary,
            kept,
            lease: Arc::new(Mutex::new(lease)),
        }
    }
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

impl reve_model::Stopper for Stopper {
    fn stop(&self) {
        Stopper::stop(self);
    }
}

impl GhidraSession {
    pub(crate) fn serving(mut ghidra: Ghidra, program: wire::Program) -> Self {
        let shared = ghidra.launch.shared();
        let snapshot = ghidra.binary.snapshot(&ghidra.kept);
        let generation = ghidra.kept.generation();
        let decompilations =
            Decompilations::start(&ghidra.link, &ghidra.lease, program, snapshot, generation);
        ghidra.decompilations = Some(decompilations);
        ghidra.reader = Some(Reader::start(&shared, &ghidra.link, &ghidra.lease));
        Self {
            shared,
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
        let state = State::HeldElsewhere {
            binary: Box::new(binary),
            on_screen,
        };
        Self {
            shared: Arc::default(),
            state,
        }
    }

    pub(crate) fn refused(why: String) -> Self {
        Self {
            shared: Arc::default(),
            state: State::Refused(why),
        }
    }

    /// The decompilations still to come for a program that arrived without them, handed out
    /// once. `None` for a program that arrived whole, and once handed out.
    pub fn decompilations(&mut self) -> Option<Decompilations> {
        match &mut self.state {
            State::Serving(ghidra) => ghidra.decompilations.take(),
            _ => None,
        }
    }

    /// Ask Ghidra to make `edit`, and return what changed once Ghidra has saved it. Works
    /// while decompilations still stream: apply the changes with
    /// [`reve_model::Program::apply`], which replaces what the stream filled in.
    ///
    /// Waits while Ghidra starts. While another window has the binary, the edit is refused; once
    /// that window lets go, the session takes the binary over, as long as the project is still in
    /// the state the program on screen shows. The generation in `kept` advances before sending the
    /// edit and the sidecar `.edits` journal is only appended after Ghidra answers: if rêve stops
    /// in between, the next open sees the mismatch and exports the project again instead of
    /// loading a program without the edit.
    pub fn edit(&mut self, edit: &Edit) -> Result<Changes, EditError> {
        self.state = match mem::replace(&mut self.state, State::Refused(String::new())) {
            State::HeldElsewhere { binary, on_screen } => {
                take_over(&self.shared, *binary, on_screen)
            }
            state => state,
        };
        let ghidra = match &mut self.state {
            State::Serving(ghidra) => &mut **ghidra,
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
        let shared = &self.shared;
        let reader = ghidra
            .reader
            .get_or_insert_with(|| Reader::start(shared, &ghidra.link, &ghidra.lease));

        let streaming = lock(&ghidra.link).begin_edit();
        let counted = ghidra
            .binary
            .projects
            .bump(&lock(&ghidra.lease), &ghidra.kept);
        let kept = match counted {
            Ok(kept) => kept,
            Err(error) => {
                done_editing(&ghidra.link, &ghidra.lease);
                return Err(EditError::Refused(format!(
                    "rêve couldn't count the edit: {error}"
                )));
            }
        };
        ghidra.kept = kept;
        let sent = lock(&ghidra.link).send_edit(edit_into_wire(edit), ghidra.kept.generation());
        // An edit gets as long as a whole analysis: a rename decompiles at most every function
        // again, which an analysis does after analyzing the binary.
        let timeout = ghidra.binary.config.timeout;
        let reply = sent.and_then(|()| reader.reply(timeout));
        let changes = match reply {
            Ok(changes) => changes,
            Err(error) => {
                shared.stop();
                self.state = State::Refused(LOST.into());
                return Err(EditError::Lost(error));
            }
        };
        if !streaming && let Some(snapshot) = ghidra.binary.snapshot(&ghidra.kept) {
            let lease = lock(&ghidra.lease);
            if changes.error.is_some() {
                lease.append_edit(
                    &snapshot,
                    ghidra.kept.generation(),
                    &wire::Changes::default(),
                );
            } else if !changes
                .functions
                .iter()
                .any(|function| function.decompilation.is_none())
            {
                lease.append_edit(&snapshot, ghidra.kept.generation(), &changes);
            }
        }
        done_editing(&ghidra.link, &ghidra.lease);
        changes_into_model(changes).map_err(EditError::Refused)
    }

    /// What stops this session from another thread, such as one that closed
    /// the binary while this session waits on Ghidra.
    pub fn stopper(&self) -> Stopper {
        Stopper(Arc::clone(&self.shared))
    }

    /// End the session: kill Ghidra, wait for it, then let the binary go. Every edit was saved
    /// to the project before it returned, so nothing is lost; a stream still running ends
    /// [`Outcome::Lost`] and saves no export. Dropping the session does the same.
    pub fn close(self) -> io::Result<()> {
        self.shared.stop();
        self.shared.reap().transpose().map(|_| ())
    }

    pub(crate) fn complete(mut self, mut program: Program) -> Result<Program, ParserError> {
        let State::Serving(ghidra) = &mut self.state else {
            return Ok(program);
        };
        let Some(mut decompilations) = ghidra.decompilations.take() else {
            return Ok(program);
        };
        let ((), stopped) = ghidra.launch.watched(&CancellationToken::new(), || {
            for batch in &mut decompilations {
                program.fill(batch);
            }
        });
        match (decompilations.outcome(), stopped) {
            (Some(Outcome::Whole), _) => Ok(program),
            (Some(Outcome::Lost(why)), _) if why.kind() == io::ErrorKind::InvalidData => Err(
                ParserError::Export(ExportError::Io(io::Error::new(why.kind(), why.to_string()))),
            ),
            (_, Some(stopped)) => Err(stopped),
            _ => Err(ghidra.launch.stop_and_report()),
        }
    }
}

impl EngineSession for GhidraSession {
    fn updates(&mut self) -> Option<Box<dyn ProgramStream>> {
        self.decompilations()
            .map(|stream| Box::new(stream) as Box<dyn ProgramStream>)
    }

    fn edit(&mut self, edit: &Edit) -> Result<Changes, EditError> {
        GhidraSession::edit(self, edit)
    }

    fn stopper(&self) -> Arc<dyn reve_model::Stopper> {
        Arc::new(GhidraSession::stopper(self))
    }

    fn close(self: Box<Self>) -> io::Result<()> {
        GhidraSession::close(*self)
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
        Ok(launch) => State::Serving(Box::new(Ghidra::new(launch, binary, kept, lease))),
        Err(error) => State::Refused(format!(
            "Ghidra couldn't open the binary for edits: {error}"
        )),
    }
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
            TempDirectory, binary, bookmark, changed, fake_headless, kept, launches, open,
            open_and_close, rename, saved, setup,
        },
    };
    use reve_model::{Address, Function, TokenKind};
    use std::{fs, thread, time::Duration};

    #[test]
    fn a_program_opened_from_its_saved_export_has_nothing_to_stream() {
        let (_temp, config, input) = setup("serve");
        open_and_close(&config, &input);

        let mut opened = GhidraAdapter::new(config)
            .open(&input, &CancellationToken::new())
            .unwrap();

        assert!(opened.session.decompilations().is_none());
        assert!(
            opened.program.functions[0].decompilation.is_some(),
            "{:?}",
            opened.program.functions
        );
    }

    #[test]
    fn edits_go_to_ghidra_and_its_changes_come_back() {
        let (_temp, config, input) = setup("serve");
        let (mut opened, mut ghidra) = open(&config, &input);
        let answering = thread::spawn(move || {
            let renamed = ghidra.answer(&wire::Changes {
                functions: vec![changed(0x1000, "parse", "void parse(void)")],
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

        let renamed = opened.session.edit(&rename()).unwrap();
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
        assert_eq!(edit, edit_into_wire(&rename()));
        let saved = saved(&config);
        assert_eq!(saved.len(), 1);
        assert!(
            kept(&config).unwrap().ends_with(" 2"),
            "every edit sent counts, refused or not"
        );
        let reopened = GhidraAdapter::new(config.clone()).analyze(&input).unwrap();
        assert_eq!(
            reopened.functions[0].name, "parse",
            "reopening replays the edit journal over the saved export"
        );
        assert_eq!(
            launches(&config),
            ["-import"],
            "a refused edit still advances the journal so reopen stays cached"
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
        let quitting = thread::spawn(move || {
            ghidra.edit().unwrap();
        });

        let lost = opened.session.edit(&bookmark());
        quitting.join().unwrap();

        assert!(matches!(lost, Err(EditError::Lost(_))), "{lost:?}");
        assert!(
            kept(&config).unwrap().ends_with(" 1"),
            "the lost edit counts, since Ghidra may have saved it"
        );
        let after = opened.session.edit(&bookmark());
        assert!(matches!(after, Err(EditError::Refused(_))), "{after:?}");
        drop(opened);

        // Because the journal never recorded generation 1, the next open must re-export from the
        // kept project instead of loading the pre-edit snapshot.
        let (reopened, _ghidra) = open(&config, &input);
        assert_eq!(reopened.program.name, "demo");
        assert_eq!(launches(&config), ["-import", "-process"]);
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
            matches!(&lost, Err(EditError::Lost(error)) if error.kind() == io::ErrorKind::TimedOut),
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

    fn is_thunk(function: &Function) -> bool {
        function.instructions.len() <= 3
    }

    fn calls(caller: &Function, callee: Address) -> bool {
        caller.instructions.iter().any(|instruction| {
            let target = instruction.operands.strip_prefix("0x");
            instruction.mnemonic == "CALL"
                && target.and_then(|hex| u64::from_str_radix(hex, 16).ok()) == Some(callee.0)
        })
    }

    fn names(function: &Function, name: &str) -> bool {
        function
            .decompilation
            .iter()
            .flat_map(|decompilation| &decompilation.lines)
            .flat_map(|line| &line.tokens)
            .any(|token| token.kind == TokenKind::Function && token.text == name)
    }

    fn at(program: &reve_model::Program, entry: Address) -> &Function {
        let ix = program
            .functions
            .binary_search_by_key(&entry, |function| function.entry);
        &program.functions[ix.unwrap()]
    }

    #[test]
    #[ignore = "runs the Ghidra from scripts/bootstrap.py for a few minutes"]
    fn real_ghidra_streams_decompilations_and_makes_and_saves_edits() {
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
            mut program,
            mut session,
        } = adapter.open(&input, &CancellationToken::new()).unwrap();
        let count = program.functions.len();
        assert!(
            program
                .functions
                .iter()
                .all(|function| function.decompilation.is_none()),
            "the program comes before any decompilation"
        );

        let (callee, caller) = program
            .functions
            .iter()
            .rev()
            .find_map(|caller| {
                let callee = program.functions.iter().find(|callee| {
                    callee.entry != caller.entry && !is_thunk(callee) && calls(caller, callee.entry)
                })?;
                Some((callee, caller))
            })
            .expect("some function has a caller");
        let (entry, calling, at_first) =
            (callee.entry, caller.entry, callee.instructions[0].address);
        let late = program
            .functions
            .iter()
            .rev()
            .map(|function| function.entry)
            .find(|late| ![entry, calling].contains(late))
            .unwrap();

        let mut stream = session.decompilations().unwrap();
        stream.steer().focus(&[late]);
        let (mut arrived, mut before_late) = (0, None);
        while before_late.is_none() {
            let batch = stream.next().expect("the stream reaches the focus");
            let at = batch.iter().position(|(entry, _)| *entry == late);
            before_late = at.map(|at| arrived + at);
            arrived += batch.len();
            program.fill(batch);
        }
        assert!(
            before_late.unwrap() < count / 2,
            "the last function in address order came {before_late:?} into {count}, ahead of its turn"
        );
        assert!(stream.outcome().is_none(), "the rename lands mid-stream");
        assert!(saved(&config).is_empty(), "nothing is saved mid-stream");

        let renamed = session
            .edit(&Edit::Rename {
                entry,
                name: "reve_renamed".into(),
            })
            .unwrap();
        let shown = renamed
            .functions
            .iter()
            .find(|change| change.entry == calling)
            .expect("the caller is decompiled again");
        assert!(shown.decompilation.is_some());
        program.apply(&renamed);
        for batch in &mut stream {
            program.fill(batch);
        }

        assert!(matches!(stream.outcome(), Some(Outcome::Whole)));
        assert!(
            program
                .functions
                .iter()
                .all(|function| function.decompilation.is_some()),
            "every function has its decompilation"
        );
        assert!(
            names(at(&program, calling), "reve_renamed"),
            "the caller's C shows the new name, whenever the stream decompiled it"
        );
        let export = saved(&config);
        assert_eq!(export.len(), 1, "saved once the stream ended");
        assert_eq!(
            read_export(&export[0]).unwrap().functions,
            program.functions,
            "the saved export holds the stream and the rename"
        );

        let refused = session.edit(&Edit::Rename {
            entry,
            name: "has space".into(),
        });
        assert!(matches!(refused, Err(EditError::Refused(_))), "{refused:?}");
        let commented = session
            .edit(&Edit::Comment {
                address: at_first,
                text: "checks the magic".into(),
            })
            .unwrap();
        assert_eq!(
            commented.comments,
            [(at_first, Some("checks the magic".into()))]
        );
        let marked = session
            .edit(&Edit::Bookmark {
                address: at_first,
                on: true,
            })
            .unwrap();
        assert_eq!(marked.bookmarks, [(at_first, true)]);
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
            .find(|instruction| !instruction.strings.is_empty() && instruction.address != at_first)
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
        assert_ne!(entry, starts, "the callee isn't the start");
        assert_eq!(
            renamed.start,
            Some(starts),
            "renaming another function leaves the start alone"
        );
        let opener = at(&program, starts).name.clone();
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
                name: opener,
            })
            .unwrap();
        assert_eq!(back.start, Some(starts), "naming it back moves it back");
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
        assert_eq!(generation, "10", "ten edits sent, one refused");

        let check = |program: &reve_model::Program, name: &str| {
            let function = at(program, entry);
            assert_eq!(function.name, name);
            assert_eq!(
                function.instructions[0].comment.as_deref(),
                Some("checks the magic")
            );
            assert!(program.bookmarks.contains(&at_first));
            let loading = program
                .functions
                .iter()
                .flat_map(|function| &function.instructions)
                .find(|instruction| instruction.address == loads)
                .unwrap();
            assert_eq!(loading.strings, strings);
            assert_eq!(program.start, Some(starts));
        };
        let Opened {
            program: mut reopened,
            mut session,
        } = adapter.open(&input, &CancellationToken::new()).unwrap();
        check(&reopened, "reve_renamed");
        assert!(
            names(at(&reopened, calling), "reve_renamed"),
            "the saved export holds the caller's new C"
        );
        assert!(
            session.decompilations().is_none(),
            "a saved export has nothing to stream"
        );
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
        reopened.apply(&restored);
        session.close().unwrap();
        assert_eq!(kept(&config).unwrap(), format!("{attempt} 11"));

        fs::remove_dir_all(&cache).unwrap();
        let exported = adapter.analyze(&input).unwrap();
        check(&exported, &default);
        assert_eq!(
            kept(&config).unwrap(),
            format!("{attempt} 11"),
            "the project is exported, not imported again"
        );
        let differing: Vec<_> = exported
            .functions
            .iter()
            .zip(&reopened.functions)
            .filter(|(exported, reopened)| exported != reopened)
            .map(|(exported, _)| format!("{:x}", exported.entry.0))
            .collect();
        assert!(
            differing.is_empty() && exported.functions.len() == reopened.functions.len(),
            "the project exported again differs from what the stream and the edits left, at {differing:?}"
        );
        assert!(
            exported.imports == reopened.imports && exported.start == reopened.start,
            "the project exported again has the Imports and start the edits left"
        );
    }
}
