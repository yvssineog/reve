use std::{
    fmt,
    io::{self, Write},
    iter,
    net::TcpStream,
    sync::{
        Arc, Mutex, MutexGuard,
        mpsc::{self, RecvTimeoutError},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use prost::Message;
pub use reve_model::StreamOutcome as Outcome;
use reve_model::{Address, Decompilation, ProgramStream, ProgramUpdate};

use crate::{
    export::decompilation_into_model,
    headless::{Shared, StopReader, lock, read_delimited},
    project::{Lease, Snapshot},
    proto::reve::engine::v1 as wire,
};

/// What the reader, the edit and the UI share about one connection to `Serve.java`. Only a
/// holder of its lock writes to Ghidra.
#[derive(Debug, Default)]
pub(crate) struct Link {
    writer: Option<TcpStream>,
    editing: bool,
    stream_done: bool,
    deferred: Option<Vec<u64>>,
    assembly: Option<Assembly>,
    batches: Option<mpsc::Sender<Event>>,
}

impl Link {
    fn write(&self, kind: wire::to_ghidra::Kind) -> io::Result<()> {
        let mut writer = self.writer.as_ref().ok_or(io::ErrorKind::NotConnected)?;
        let message = wire::ToGhidra { kind: Some(kind) };
        writer.write_all(&message.encode_length_delimited_to_vec())
    }

    /// Holds every save until [`done_editing`]. Whether the program is still streaming.
    pub(crate) fn begin_edit(&mut self) -> bool {
        self.editing = true;
        self.assembly.is_some()
    }

    /// Sends `edit` to Ghidra, advancing any in-flight streaming assembly's generation so it saves
    /// at the post-edit generation once every decompilation has arrived.
    pub(crate) fn send_edit(&mut self, edit: wire::Edit, generation: u64) -> io::Result<()> {
        if let Some(assembly) = &mut self.assembly {
            assembly.generation = generation;
        }
        self.write(wire::to_ghidra::Kind::Edit(edit))
    }
}

#[derive(Debug)]
enum Event {
    Decompiled(Address, Decompilation),
    End(Outcome),
}

struct Assembly {
    program: wire::Program,
    missing: usize,
    snapshot: Option<Snapshot>,
    generation: u64,
}

impl fmt::Debug for Assembly {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Assembly")
            .field("missing", &self.missing)
            .field("snapshot", &self.snapshot)
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

impl Assembly {
    fn new(program: wire::Program, snapshot: Option<Snapshot>, generation: u64) -> Self {
        let missing = program
            .functions
            .iter()
            .filter(|function| function.decompilation.is_none())
            .count();
        Self {
            program,
            missing,
            snapshot,
            generation,
        }
    }

    fn fill(&mut self, entry: u64, decompilation: wire::Decompilation) -> bool {
        let Ok(ix) = self
            .program
            .functions
            .binary_search_by_key(&entry, |function| function.entry)
        else {
            return false;
        };
        let slot = &mut self.program.functions[ix].decompilation;
        if slot.is_some() {
            return false;
        }
        *slot = Some(decompilation);
        self.missing -= 1;
        true
    }

    fn patch(&mut self, changes: &wire::Changes) {
        let delta = patch_program(&mut self.program, changes);
        self.missing = self.missing.saturating_add_signed(delta);
    }
}

/// Apply `changes` to `program`, returning the net change in functions missing a decompilation.
pub(crate) fn patch_program(program: &mut wire::Program, changes: &wire::Changes) -> isize {
    let mut missing_delta: isize = 0;
    for change in &changes.functions {
        let index = program
            .functions
            .binary_search_by_key(&change.entry, |function| function.entry)
            .ok()
            .or_else(|| {
                program
                    .functions
                    .iter()
                    .position(|function| function.entry == change.entry)
            });
        if let Some(ix) = index {
            let function = &mut program.functions[ix];
            function.name.clone_from(&change.name);
            match (&function.decompilation, &change.decompilation) {
                (None, Some(_)) => missing_delta -= 1,
                (Some(_), None) => missing_delta += 1,
                _ => {}
            }
            function.decompilation.clone_from(&change.decompilation);
        }
    }
    for comment in &changes.comments {
        if let Some(instruction) = wire_instruction_mut(program, comment.address) {
            instruction.comment = (!comment.text.is_empty()).then(|| comment.text.clone());
        }
    }
    for strings in &changes.strings {
        if let Some(instruction) = wire_instruction_mut(program, strings.address) {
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
    missing_delta
}

fn wire_instruction_mut(
    program: &mut wire::Program,
    address: u64,
) -> Option<&mut wire::Instruction> {
    // Fast path: check the function whose entry is <= address first, falling back to a full scan
    // for split function bodies.
    let hint = program
        .functions
        .partition_point(|function| function.entry <= address)
        .checked_sub(1);
    if let Some(ix) = hint
        && let Ok(ins) = program.functions[ix]
            .instructions
            .binary_search_by_key(&address, |instruction| instruction.address)
    {
        return Some(&mut program.functions[ix].instructions[ins]);
    }
    program
        .functions
        .iter_mut()
        .flat_map(|function| &mut function.instructions)
        .find(|instruction| instruction.address == address)
}

fn save_if_whole(mut link: MutexGuard<'_, Link>, lease: &Mutex<Lease>) {
    if link.editing {
        return;
    }
    let Some(assembly) = link.assembly.take_if(|assembly| assembly.missing == 0) else {
        return;
    };
    let batches = link.batches.take();
    let lease = lock(lease);
    drop(link);
    if let Some(snapshot) = &assembly.snapshot {
        lease.save_snapshot(snapshot, assembly.generation, &assembly.program);
    }
    if let Some(batches) = batches {
        let _ = batches.send(Event::End(Outcome::Whole));
    }
}

/// Lets the saves [`Link::begin_edit`] held go ahead, and sends the focus asked for meanwhile.
pub(crate) fn done_editing(link: &Mutex<Link>, lease: &Mutex<Lease>) {
    let mut link = lock(link);
    link.editing = false;
    if let Some(entries) = link.deferred.take()
        && link.batches.is_some()
    {
        let _ = link.write(wire::to_ghidra::Kind::Focus(wire::Focus { entries }));
    }
    if link.stream_done
        && let Some(missing) = link.assembly.as_ref().map(|assembly| assembly.missing)
        && missing > 0
    {
        link.assembly = None;
        let batches = link.batches.take();
        drop(link);
        if let Some(batches) = batches {
            let why = io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Ghidra finished with {missing} functions not decompiled"),
            );
            let _ = batches.send(Event::End(Outcome::Lost(why)));
        }
        return;
    }
    save_if_whole(link, lease);
}

/// The thread that reads everything Ghidra sends. Dropping it stops Ghidra and waits for it.
#[derive(Debug)]
pub(crate) struct Reader {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
    replies: mpsc::Receiver<io::Result<wire::Changes>>,
}

impl Reader {
    pub(crate) fn start(
        shared: &Arc<Shared>,
        link: &Arc<Mutex<Link>>,
        lease: &Arc<Mutex<Lease>>,
    ) -> Self {
        let stream = shared.stream().expect("accept connected Serve.java");
        lock(link).writer = stream.try_clone().inspect_err(|_| shared.stop()).ok();
        let (answers, replies) = mpsc::channel();
        let thread = thread::spawn({
            let (shared, link, lease) = (Arc::clone(shared), Arc::clone(link), Arc::clone(lease));
            move || {
                let lost = read(&shared, &link, &lease, &answers);
                shared.stop();
                let mut locked = lock(&link);
                locked.writer = None;
                drop(locked.assembly.take_if(|assembly| assembly.missing > 0));
                let batches = locked.batches.take();
                drop(locked);
                if let Some(batches) = batches {
                    let why = io::Error::new(lost.kind(), lost.to_string());
                    let _ = batches.send(Event::End(Outcome::Lost(why)));
                }
                let _ = answers.send(Err(lost));
            }
        });
        Self {
            shared: Arc::clone(shared),
            thread: Some(thread),
            replies,
        }
    }

    /// Ghidra's answer to the edit sent last.
    pub(crate) fn reply(&self, timeout: Duration) -> io::Result<wire::Changes> {
        match self.replies.recv_timeout(timeout) {
            Ok(reply) => reply,
            Err(RecvTimeoutError::Timeout) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("Ghidra took over {} seconds", timeout.as_secs_f64()),
            )),
            Err(RecvTimeoutError::Disconnected) => Err(io::ErrorKind::NotConnected.into()),
        }
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        self.shared.stop();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn read(
    shared: &Shared,
    link: &Mutex<Link>,
    lease: &Mutex<Lease>,
    answers: &mpsc::Sender<io::Result<wire::Changes>>,
) -> io::Error {
    use wire::from_ghidra::Kind;
    let stream = shared.stream().expect("accept connected Serve.java");
    let mut reader = StopReader::new(stream, shared, None);
    loop {
        let message: wire::FromGhidra = match read_delimited(&mut reader) {
            Ok(message) => message,
            Err(error) => return error,
        };
        match message.kind {
            Some(Kind::Decompiled(wire::Decompiled {
                entry,
                decompilation: Some(decompilation),
            })) => {
                let shown = decompilation_into_model(decompilation.clone());
                let mut link = lock(link);
                let filled = link
                    .assembly
                    .as_mut()
                    .is_some_and(|assembly| assembly.fill(entry, decompilation));
                if filled {
                    if let Some(batches) = &link.batches {
                        let _ = batches.send(Event::Decompiled(Address(entry), shown));
                    }
                    save_if_whole(link, lease);
                }
            }
            Some(Kind::Changes(changes)) => {
                if changes.error.is_none()
                    && let Some(assembly) = &mut lock(link).assembly
                {
                    assembly.patch(&changes);
                }
                let _ = answers.send(Ok(changes));
            }
            Some(Kind::Done(wire::Done {})) => {
                let mut locked = lock(link);
                locked.stream_done = true;
                let missing = locked
                    .assembly
                    .as_ref()
                    .map_or(0, |assembly| assembly.missing);
                if missing > 0 {
                    return io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("Ghidra finished with {missing} functions not decompiled"),
                    );
                }
            }
            Some(Kind::Decompiled(_)) | None => {
                return io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Serve.java sent a message this rêve can't read",
                );
            }
        }
    }
}

/// The decompilations of a program that came without them, in batches as Ghidra finishes
/// them. Each is final unless an edit changes it: apply a batch with
/// [`reve_model::Program::fill`], which never replaces what an edit put there. Separate from
/// the session, so one thread can wait here while another has the session make an edit.
#[derive(Debug)]
pub struct Decompilations {
    events: mpsc::Receiver<Event>,
    link: Arc<Mutex<Link>>,
    outcome: Option<Outcome>,
}

impl Iterator for Decompilations {
    /// Every decompilation that arrived since the last call, by function entry.
    type Item = Vec<(Address, Decompilation)>;

    /// Waits for the next decompilation. `None` once the stream has ended.
    fn next(&mut self) -> Option<Self::Item> {
        let first = self.events.recv().ok()?;
        let mut batch = Vec::new();
        for event in iter::once(first).chain(self.events.try_iter()) {
            match event {
                Event::Decompiled(entry, decompilation) => batch.push((entry, decompilation)),
                Event::End(outcome) => self.outcome = Some(outcome),
            }
        }
        (!batch.is_empty()).then_some(batch)
    }
}

impl Decompilations {
    /// Streams the decompilations `program` lacks, saving it to `snapshot` at `generation` once it
    /// has them all.
    pub(crate) fn start(
        link: &Arc<Mutex<Link>>,
        lease: &Mutex<Lease>,
        program: wire::Program,
        snapshot: Option<Snapshot>,
        generation: u64,
    ) -> Self {
        let (batches, events) = mpsc::channel();
        let mut locked = lock(link);
        locked.batches = Some(batches);
        locked.assembly = Some(Assembly::new(program, snapshot, generation));
        save_if_whole(locked, lease);
        Self {
            events,
            link: Arc::clone(link),
            outcome: None,
        }
    }

    pub fn steer(&self) -> Steer {
        Steer(Arc::clone(&self.link))
    }

    /// How the stream ended, once [`Iterator::next`] has returned `None`.
    pub fn outcome(&self) -> Option<&Outcome> {
        self.outcome.as_ref()
    }
}

impl ProgramStream for Decompilations {
    fn next_update(&mut self) -> Option<ProgramUpdate> {
        Iterator::next(self).map(ProgramUpdate::Decompiled)
    }

    fn steer(&self) -> Arc<dyn reve_model::Steer> {
        Arc::new(Decompilations::steer(self))
    }

    fn outcome(&self) -> Option<&Outcome> {
        Decompilations::outcome(self)
    }
}

/// Tells Ghidra which functions to decompile first, from any thread.
#[derive(Clone, Debug)]
pub struct Steer(Arc<Mutex<Link>>);

impl reve_model::Steer for Steer {
    fn focus(&self, entries: &[Address]) {
        Steer::focus(self, entries);
    }
}

impl Steer {
    /// Have Ghidra decompile the functions at `entries` next, in this order, ahead of the
    /// rest in address order. The latest call wins. Never waits on Ghidra: while an edit is
    /// out, the focus is kept and sent once Ghidra has answered. Does nothing once the stream
    /// has ended.
    pub fn focus(&self, entries: &[Address]) {
        let mut link = lock(&self.0);
        if link.batches.is_none() {
            return;
        }
        let entries = entries.iter().map(|entry| entry.0).collect();
        if link.editing {
            link.deferred = Some(entries);
        } else {
            let _ = link.write(wire::to_ghidra::Kind::Focus(wire::Focus { entries }));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        EditError,
        export::{changes_into_model, into_model, read_export},
        test_support::{
            bookmark, changed, decompilation, kept, open_bare, program, rename, saved, setup,
            skeleton,
        },
    };
    use reve_model::Function;

    fn bookmarked() -> wire::Changes {
        wire::Changes {
            bookmarks: vec![wire::Bookmark {
                address: 0x1000,
                on: true,
            }],
            ..wire::Changes::default()
        }
    }

    fn signatures(functions: &[Function]) -> Vec<&str> {
        functions
            .iter()
            .map(|function| function.decompilation.as_ref().map_or("", |d| &d.signature))
            .collect()
    }

    #[test]
    fn the_program_comes_bare_and_the_stream_fills_it_in_the_order_ghidra_sends() {
        let (_temp, config, input) = setup("serve");
        let (mut opened, mut ghidra) =
            open_bare(&config, &input, skeleton(&[0x1000, 0x2000, 0x3000]));
        assert_eq!(signatures(&opened.program.functions), ["", "", ""]);
        let mut stream = opened.session.decompilations().unwrap();
        assert!(stream.outcome().is_none());

        ghidra.decompiled(0x3000, "third");
        ghidra.decompiled(0x1000, "first");
        ghidra.decompiled(0x3000, "third again");
        let mut arrived = Vec::new();
        while arrived.len() < 2 {
            arrived.extend(stream.next().unwrap());
        }
        assert!(
            saved(&config).is_empty(),
            "no export is saved while a function has no decompilation"
        );
        ghidra.decompiled(0x2000, "second");
        ghidra.done();
        arrived.extend(stream.by_ref().flatten());

        assert!(matches!(stream.outcome(), Some(Outcome::Whole)));
        let order: Vec<_> = arrived
            .iter()
            .map(|(entry, decompilation)| (entry.0, decompilation.signature.as_str()))
            .collect();
        assert_eq!(
            order,
            [(0x3000, "third"), (0x1000, "first"), (0x2000, "second")],
            "a function's second decompilation never replaces its first"
        );
        opened.program.fill(arrived);
        let saved = saved(&config);
        assert_eq!(saved.len(), 1);
        assert_eq!(
            read_export(&saved[0]).unwrap().functions,
            opened.program.functions,
            "the saved export holds what was streamed"
        );
    }

    #[test]
    fn a_rename_mid_stream_stands_for_the_functions_the_stream_had_not_reached() {
        let (_temp, config, input) = setup("serve");
        let (mut opened, mut ghidra) =
            open_bare(&config, &input, skeleton(&[0x1000, 0x2000, 0x3000]));
        let mut stream = opened.session.decompilations().unwrap();
        ghidra.decompiled(0x1000, "void FUN_00001000(void)");
        let answering = thread::spawn(move || {
            ghidra.answer(&wire::Changes {
                functions: vec![
                    changed(0x1000, "parse", "void parse(void)"),
                    changed(0x2000, "FUN_00002000", "void calls_parse(void)"),
                ],
                ..wire::Changes::default()
            });
            ghidra.decompiled(0x2000, "void calls_FUN_00001000(void)");
            ghidra.decompiled(0x3000, "void FUN_00003000(void)");
            ghidra.done();
            ghidra
        });

        let changes = opened.session.edit(&rename()).unwrap();
        opened.program.apply(&changes);
        let arrived: Vec<_> = stream.by_ref().flatten().collect();
        let entries: Vec<_> = arrived.iter().map(|(entry, _)| entry.0).collect();
        opened.program.fill(arrived);
        answering.join().unwrap();

        assert!(matches!(stream.outcome(), Some(Outcome::Whole)));
        assert_eq!(
            entries,
            [0x1000, 0x3000],
            "the stream's late decompilation of a function the edit decompiled is dropped"
        );
        assert_eq!(
            signatures(&opened.program.functions),
            [
                "void parse(void)",
                "void calls_parse(void)",
                "void FUN_00003000(void)"
            ]
        );
        let saved = saved(&config);
        assert_eq!(saved.len(), 1);
        assert_eq!(
            read_export(&saved[0]).unwrap().functions,
            opened.program.functions,
            "the saved export holds the edit's decompilations, not the stream's older ones"
        );
        assert!(kept(&config).unwrap().ends_with(" 1"));
    }

    #[test]
    fn an_edit_out_when_the_last_decompilation_arrives_holds_the_save_until_it_is_counted() {
        let (_temp, config, input) = setup("serve");
        let (mut opened, mut ghidra) = open_bare(&config, &input, program());
        let mut stream = opened.session.decompilations().unwrap();
        let (arrive, arrived) = mpsc::channel();
        let answering = thread::spawn({
            let config = config.clone();
            move || {
                ghidra.edit().unwrap();
                ghidra.decompiled(0x1000, "void FUN_00001000(void)");
                ghidra.done();
                arrived.recv().unwrap();
                let saved_early = !saved(&config).is_empty();
                ghidra.reply(&bookmarked());
                (ghidra, saved_early)
            }
        });
        let draining = thread::spawn(move || {
            let last = stream.next();
            arrive.send(()).unwrap();
            let more = stream.by_ref().count();
            (last, more, stream)
        });

        opened.session.edit(&bookmark()).unwrap();
        let (_ghidra, saved_early) = answering.join().unwrap();
        let (last, more, stream) = draining.join().unwrap();

        assert!(
            !saved_early,
            "no export is saved while Ghidra may hold an edit rêve hasn't counted"
        );
        assert_eq!((last.unwrap().len(), more), (1, 0));
        assert!(matches!(stream.outcome(), Some(Outcome::Whole)));
        let saved = saved(&config);
        assert_eq!(saved.len(), 1);
        let export = read_export(&saved[0]).unwrap();
        assert_eq!(export.bookmarks, [Address(0x1000)]);
        assert_eq!(signatures(&export.functions), ["void FUN_00001000(void)"]);
        assert!(kept(&config).unwrap().ends_with(" 1"));
    }

    #[test]
    fn a_focus_is_sent_at_once_or_after_the_answer_to_an_edit_that_is_out() {
        let (_temp, config, input) = setup("serve");
        let (mut opened, mut ghidra) = open_bare(&config, &input, skeleton(&[0x1000, 0x2000]));
        let mut stream = opened.session.decompilations().unwrap();
        let steer = stream.steer();

        steer.focus(&[Address(0x2000), Address(0x1000)]);
        assert_eq!(ghidra.focus(), [0x2000, 0x1000]);

        let editing = thread::spawn(move || {
            let changes = opened.session.edit(&bookmark());
            (opened, changes)
        });
        ghidra.edit().unwrap();
        steer.focus(&[Address(0x1000)]);
        steer.focus(&[Address(0x1000), Address(0x2000)]);
        assert!(
            ghidra.hears_nothing(),
            "Ghidra isn't reading while it makes an edit"
        );
        ghidra.reply(&bookmarked());
        let (opened, changes) = editing.join().unwrap();
        changes.unwrap();
        assert_eq!(ghidra.focus(), [0x1000, 0x2000], "the latest focus");

        drop(opened);
        assert!(
            ghidra.message().is_none(),
            "the focus before the latest was never sent"
        );
        steer.focus(&[Address(0x2000)]);
        assert!(stream.next().is_none());
        assert!(matches!(stream.outcome(), Some(Outcome::Lost(_))));
    }

    #[test]
    fn a_stream_that_ends_with_a_function_missing_is_lost_and_saves_nothing() {
        for hangs_up in [false, true] {
            let (_temp, config, input) = setup("serve");
            let (mut opened, mut ghidra) = open_bare(&config, &input, skeleton(&[0x1000, 0x2000]));
            let mut stream = opened.session.decompilations().unwrap();
            let ending = thread::spawn(move || {
                ghidra.edit().unwrap();
                ghidra.decompiled(0x1000, "void FUN_00001000(void)");
                (!hangs_up).then(|| {
                    ghidra.done();
                    ghidra
                })
            });

            let lost = opened.session.edit(&bookmark());
            let arrived = stream.by_ref().flatten().count();
            let _ghidra = ending.join().unwrap();

            assert!(matches!(lost, Err(EditError::Lost(_))), "{lost:?}");
            assert_eq!(arrived, 1);
            let why = match stream.outcome() {
                Some(Outcome::Lost(why)) => why.kind(),
                outcome => panic!("{outcome:?}"),
            };
            assert_eq!(
                why == io::ErrorKind::InvalidData,
                !hangs_up,
                "a Done with a function missing says so"
            );
            assert!(saved(&config).is_empty());
            #[cfg(unix)]
            crate::test_support::assert_launcher_child_stopped(&config);
        }
    }

    #[test]
    fn stopping_or_dropping_a_session_mid_stream_kills_ghidra_and_saves_nothing() {
        for stops in [true, false] {
            let (_temp, config, input) = setup("serve");
            let (opened, mut ghidra) = open_bare(&config, &input, skeleton(&[0x1000, 0x2000]));
            let mut session = opened.session;
            let mut stream = session.decompilations().unwrap();
            ghidra.decompiled(0x1000, "void FUN_00001000(void)");
            assert_eq!(stream.next().unwrap().len(), 1);
            let kept_before = kept(&config);

            if stops {
                session.stopper().stop();
            } else {
                drop(session);
            }

            assert!(stream.next().is_none());
            assert!(matches!(stream.outcome(), Some(Outcome::Lost(_))));
            assert!(saved(&config).is_empty());
            assert_eq!(
                kept(&config),
                kept_before,
                "the project stays, for the next open to export again"
            );
            assert!(ghidra.message().is_none(), "rêve hangs up");
            #[cfg(unix)]
            crate::test_support::assert_launcher_child_stopped(&config);
        }
    }

    #[test]
    fn the_assembly_fills_a_function_once_and_an_edit_replaces_and_counts() {
        let mut program = skeleton(&[0x1000, 0x2000]);
        program.functions[0].instructions.push(wire::Instruction {
            address: 0x1004,
            ..wire::Instruction::default()
        });
        program.bookmarks = vec![0x1000];
        let mut assembly = Assembly::new(program, None, 0);
        assert_eq!(assembly.missing, 2);

        assert!(assembly.fill(0x1000, decompilation("void FUN_00001000(void)")));
        assert!(
            !assembly.fill(0x1000, decompilation("void again(void)")),
            "the first stays"
        );
        assert!(
            !assembly.fill(0x3000, decompilation("void elsewhere(void)")),
            "no such function"
        );
        assert_eq!(assembly.missing, 1);

        assembly.patch(&wire::Changes {
            functions: vec![
                changed(0x1000, "FUN_00001000", "void calls_parse(void)"),
                changed(0x2000, "parse", "void parse(void)"),
            ],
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
        });
        assert_eq!(
            assembly.missing, 0,
            "the edit's decompilation stands for the one the stream hadn't sent"
        );
        assert!(
            !assembly.fill(0x2000, decompilation("void FUN_00002000(void)")),
            "the stream's comes too late"
        );

        let program = into_model(assembly.program);
        assert_eq!(program.functions[0].name, "FUN_00001000");
        assert_eq!(program.functions[1].name, "parse");
        assert_eq!(
            signatures(&program.functions),
            ["void calls_parse(void)", "void parse(void)"]
        );
        assert_eq!(
            program.functions[0].instructions.len(),
            2,
            "instructions stay"
        );
        assert_eq!(
            program.functions[0].instructions[1].comment.as_deref(),
            Some("checks the magic")
        );
        assert_eq!(program.bookmarks, [Address(0x2000)]);
    }

    #[test]
    fn an_edit_changes_the_saved_program_as_it_changes_the_one_on_screen() {
        let mut program = skeleton(&[0x1000, 0x2000]);
        for (function, comment) in program.functions.iter_mut().zip([Some("old"), None]) {
            function.decompilation = Some(decompilation("void old(void)"));
            function.instructions.push(wire::Instruction {
                address: function.entry + 4,
                comment: comment.map(Into::into),
                ..wire::Instruction::default()
            });
        }
        program.bookmarks = vec![0x1000];
        program.functions[1].instructions[1].strings = vec!["= \"Error: \"".into()];
        program.start = Some(0x2000);
        let strings = |address, lines: &[&str]| wire::Strings {
            address,
            lines: lines.iter().map(|&line| line.into()).collect(),
        };
        let changes = wire::Changes {
            functions: vec![
                changed(0x1000, "parse", "void parse(void)"),
                wire::Function {
                    name: "bare".into(),
                    entry: 0x2000,
                    ..wire::Function::default()
                },
            ],
            comments: vec![
                wire::Comment {
                    address: 0x1004,
                    text: String::new(),
                },
                wire::Comment {
                    address: 0x2004,
                    text: "new".into(),
                },
            ],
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
                libraries: vec![wire::Library {
                    name: "<EXTERNAL>".into(),
                    ..wire::Library::default()
                }],
            }),
            strings: vec![
                strings(0x1004, &["= \"off\"", "= \"on\""]),
                strings(0x2004, &[]),
            ],
            start: Some(0x1000),
            ..wire::Changes::default()
        };

        let mut assembly = Assembly::new(program.clone(), None, 0);
        assembly.patch(&changes);
        let mut shown = into_model(program);
        shown.apply(&changes_into_model(changes).unwrap());
        let saved = into_model(assembly.program);

        assert_eq!(
            saved.functions[0].instructions[1].strings,
            ["= \"off\"", "= \"on\""]
        );
        assert!(
            saved.functions[1].instructions[1].strings.is_empty(),
            "the comment hides the string, as in a fresh export"
        );
        assert_eq!(saved.start, Some(Address(0x1000)));
        assert_eq!(saved.imports.libraries().len(), 1);
        assert!(
            saved == shown,
            "the saved export holds every change, as the program on screen does"
        );
        assert_eq!(
            assembly.missing, 1,
            "a function an edit leaves without C keeps the export from being saved"
        );
    }
}
