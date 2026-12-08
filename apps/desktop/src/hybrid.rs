//! Instant-open hybrid session: renders `reve-native`'s sub-second x86-64 ELF disassembly
//! immediately on cold opens while running Ghidra in the background, then upgrades the Listing in
//! place via [`ProgramUpdate::Program`] and streams decompilations once Ghidra attaches.

use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use reve_ghidra_adapter::{CancellationToken, GhidraAdapter, GhidraConfig, Opened, ParserError};
use reve_model::{
    Address, Changes, Edit, EditError, EngineSession, Program, ProgramStream, ProgramUpdate, Steer,
    Stopper, StreamOutcome,
};
use reve_sleigh_decompiler::{OpenedNative, SleighEngine};

const ANALYZING_IN_BACKGROUND: &str =
    "Ghidra is still analyzing in the background; try again once decompilation starts.";

type BackgroundOpen =
    Box<dyn FnOnce(CancellationToken) -> Result<(Program, Box<dyn EngineSession>), String> + Send>;

/// Open `binary` using the fastest available engine:
/// 1. On Linux ELF x86-64 (unless `REVE_ENGINE=ghidra`), uses `reve-native` + native C++
///    `SleighEngine` directly — zero JVM, zero `analyzeHeadless`, ~10–200 ms to Listing, ~0.1–0.4s
///    to first decompilation, and millisecond live edits.
/// 2. Otherwise falls back to PR 5 Hybrid Instant-Open (`reve-native` Listing + background
///    `GhidraAdapter`) for cold x86-64 ELFs, or straight `GhidraAdapter` for cached / non-ELF
///    binaries.
pub fn open_binary(
    binary: PathBuf,
    cancellation: &CancellationToken,
) -> Result<(Program, Box<dyn EngineSession>), ParserError> {
    if cancellation.is_cancelled() {
        return Err(ParserError::Cancelled);
    }

    let force_ghidra = std::env::var("REVE_ENGINE")
        .map(|v| v.eq_ignore_ascii_case("ghidra"))
        .unwrap_or(false);
    if !force_ghidra
        && let Some(engine) = SleighEngine::discover()
        && let Ok(OpenedNative { program, session }) = engine.open(&binary)
        && program.functions.iter().any(|f| !f.instructions.is_empty())
    {
        if cancellation.is_cancelled() {
            let _ = Box::new(session).close();
            return Err(ParserError::Cancelled);
        }
        return Ok((program, Box::new(session)));
    }

    let adapter = GhidraAdapter::new(GhidraConfig::from_environment());
    if adapter.is_cached(&binary) {
        let Opened { program, session } = adapter.open(binary, cancellation)?;
        return Ok((program, Box::new(session)));
    }
    if let Ok(fast) = reve_native::analyze_elf(&binary)
        && fast.functions.iter().any(|f| !f.instructions.is_empty())
    {
        if cancellation.is_cancelled() {
            return Err(ParserError::Cancelled);
        }
        let session = HybridSession::new(move |bg_cancel| {
            let Opened { program, session } = adapter
                .open(binary, &bg_cancel)
                .map_err(|err| err.to_string())?;
            Ok((program, Box::new(session) as Box<dyn EngineSession>))
        });
        return Ok((fast, Box::new(session)));
    }
    let Opened { program, session } = adapter.open(binary, cancellation)?;
    Ok((program, Box::new(session)))
}

enum HybridState {
    Pending {
        cancel: CancellationToken,
        pending_focus: Option<Vec<Address>>,
    },
    Attached {
        session: Option<Box<dyn EngineSession>>,
        stopper: Arc<dyn Stopper>,
        steer: Option<Arc<dyn Steer>>,
    },
    Closed,
}

/// Engine session backed initially by `reve-native`'s instant snapshot and upgraded to the
/// background engine session once it finishes opening.
pub struct HybridSession {
    state: Arc<Mutex<HybridState>>,
    opener: Option<BackgroundOpen>,
}

impl HybridSession {
    pub fn new(
        opener: impl FnOnce(CancellationToken) -> Result<(Program, Box<dyn EngineSession>), String>
        + Send
        + 'static,
    ) -> Self {
        Self {
            state: Arc::new(Mutex::new(HybridState::Pending {
                cancel: CancellationToken::new(),
                pending_focus: None,
            })),
            opener: Some(Box::new(opener)),
        }
    }

    fn shutdown(state: &Arc<Mutex<HybridState>>) -> Option<Box<dyn EngineSession>> {
        let mut guard = state.lock().expect("hybrid state lock poisoned");
        match std::mem::replace(&mut *guard, HybridState::Closed) {
            HybridState::Pending { cancel, .. } => {
                cancel.cancel();
                None
            }
            HybridState::Attached {
                session, stopper, ..
            } => {
                stopper.stop();
                session
            }
            HybridState::Closed => None,
        }
    }
}

impl Drop for HybridSession {
    fn drop(&mut self) {
        if let Some(session) = Self::shutdown(&self.state) {
            let _ = session.close();
        }
    }
}

impl EngineSession for HybridSession {
    fn updates(&mut self) -> Option<Box<dyn ProgramStream>> {
        let opener = self.opener.take()?;
        Some(Box::new(HybridStream {
            state: Arc::clone(&self.state),
            stage: StreamStage::Opening(Some(opener)),
            outcome: None,
        }))
    }

    fn edit(&mut self, edit: &Edit) -> Result<Changes, EditError> {
        // Take the attached session out before running the edit so `close()` / `stopper.stop()`
        // never blocks on the state mutex while an edit is in flight.
        let mut session = {
            let mut guard = self.state.lock().expect("hybrid state lock poisoned");
            match &mut *guard {
                HybridState::Pending { .. } => {
                    return Err(EditError::Refused(ANALYZING_IN_BACKGROUND.into()));
                }
                HybridState::Attached { session, .. } => match session.take() {
                    Some(session) => session,
                    None => {
                        return Err(EditError::Refused(
                            "Engine is already making an edit.".into(),
                        ));
                    }
                },
                HybridState::Closed => {
                    return Err(EditError::Lost(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "Engine session is closed.",
                    )));
                }
            }
        };

        let result = session.edit(edit);

        let put_back = {
            let mut guard = self.state.lock().expect("hybrid state lock poisoned");
            match &mut *guard {
                HybridState::Attached { session: slot, .. } => {
                    *slot = Some(session);
                    None
                }
                _ => Some(session),
            }
        };
        if let Some(closed_session) = put_back {
            let _ = closed_session.close();
        }
        result
    }

    fn stopper(&self) -> Arc<dyn Stopper> {
        Arc::new(HybridStopper {
            state: Arc::clone(&self.state),
        })
    }

    fn close(self: Box<Self>) -> io::Result<()> {
        if let Some(session) = Self::shutdown(&self.state) {
            return session.close();
        }
        Ok(())
    }
}

struct HybridStopper {
    state: Arc<Mutex<HybridState>>,
}

impl Stopper for HybridStopper {
    fn stop(&self) {
        let guard = self.state.lock().expect("hybrid state lock poisoned");
        match &*guard {
            HybridState::Pending { cancel, .. } => cancel.cancel(),
            HybridState::Attached { stopper, .. } => stopper.stop(),
            HybridState::Closed => {}
        }
    }
}

struct HybridSteer {
    state: Arc<Mutex<HybridState>>,
}

impl Steer for HybridSteer {
    fn focus(&self, entries: &[Address]) {
        let steer = {
            let mut guard = self.state.lock().expect("hybrid state lock poisoned");
            match &mut *guard {
                HybridState::Pending { pending_focus, .. } => {
                    *pending_focus = Some(entries.to_vec());
                    None
                }
                HybridState::Attached { steer, .. } => steer.clone(),
                HybridState::Closed => None,
            }
        };
        if let Some(steer) = steer {
            steer.focus(entries);
        }
    }
}

enum StreamStage {
    Opening(Option<BackgroundOpen>),
    Streaming(Box<dyn ProgramStream>),
    Finished(Box<dyn ProgramStream>),
    Done,
}

struct HybridStream {
    state: Arc<Mutex<HybridState>>,
    stage: StreamStage,
    outcome: Option<StreamOutcome>,
}

impl ProgramStream for HybridStream {
    fn steer(&self) -> Arc<dyn Steer> {
        Arc::new(HybridSteer {
            state: Arc::clone(&self.state),
        })
    }

    fn next_update(&mut self) -> Option<ProgramUpdate> {
        match &mut self.stage {
            StreamStage::Opening(opener) => {
                let Some(opener) = opener.take() else {
                    self.stage = StreamStage::Done;
                    return None;
                };
                let cancel = {
                    let guard = self.state.lock().expect("hybrid state lock poisoned");
                    match &*guard {
                        HybridState::Pending { cancel, .. } => cancel.clone(),
                        _ => {
                            self.stage = StreamStage::Done;
                            return None;
                        }
                    }
                };
                match opener(cancel.clone()) {
                    Ok((program, mut inner_session)) => {
                        let inner_stream = inner_session.updates();
                        let inner_steer = inner_stream.as_ref().map(|s| s.steer());
                        let inner_stopper = inner_session.stopper();
                        let attached = {
                            let mut guard = self.state.lock().expect("hybrid state lock poisoned");
                            match &mut *guard {
                                HybridState::Pending { pending_focus, .. } => {
                                    let focus = pending_focus.take();
                                    *guard = HybridState::Attached {
                                        session: Some(inner_session),
                                        stopper: inner_stopper,
                                        steer: inner_steer.clone(),
                                    };
                                    Ok(focus)
                                }
                                _ => Err(inner_session),
                            }
                        };
                        let pending_focus = match attached {
                            Ok(focus) => focus,
                            Err(session) => {
                                let _ = session.close();
                                self.stage = StreamStage::Done;
                                return None;
                            }
                        };
                        if let (Some(steer), Some(entries)) = (inner_steer, pending_focus) {
                            steer.focus(&entries);
                        }
                        self.stage = match inner_stream {
                            Some(stream) => StreamStage::Streaming(stream),
                            None => {
                                self.outcome = Some(StreamOutcome::Whole);
                                StreamStage::Done
                            }
                        };
                        Some(ProgramUpdate::Program(Box::new(program)))
                    }
                    Err(why) => {
                        if !cancel.is_cancelled() {
                            self.outcome = Some(StreamOutcome::Lost(io::Error::other(why)));
                        }
                        self.stage = StreamStage::Done;
                        None
                    }
                }
            }
            StreamStage::Streaming(inner) => match inner.next_update() {
                Some(update) => Some(update),
                None => {
                    let StreamStage::Streaming(inner) =
                        std::mem::replace(&mut self.stage, StreamStage::Done)
                    else {
                        unreachable!()
                    };
                    self.stage = StreamStage::Finished(inner);
                    None
                }
            },
            StreamStage::Finished(_) | StreamStage::Done => None,
        }
    }

    fn outcome(&self) -> Option<&StreamOutcome> {
        match &self.stage {
            StreamStage::Finished(inner) | StreamStage::Streaming(inner) => inner.outcome(),
            StreamStage::Opening(_) | StreamStage::Done => self.outcome.as_ref(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicBool, Ordering};

    use reve_model::{Decompilation, Function, FunctionChange, Imports, References};

    use super::*;

    struct FakeSteer {
        focused: Mutex<Vec<Vec<Address>>>,
    }

    impl Steer for FakeSteer {
        fn focus(&self, entries: &[Address]) {
            self.focused.lock().unwrap().push(entries.to_vec());
        }
    }

    struct FakeStopper(Arc<AtomicBool>);

    impl Stopper for FakeStopper {
        fn stop(&self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    struct FakeStream {
        steer: Arc<FakeSteer>,
        items: VecDeque<ProgramUpdate>,
        outcome: Option<StreamOutcome>,
    }

    impl ProgramStream for FakeStream {
        fn steer(&self) -> Arc<dyn Steer> {
            self.steer.clone()
        }

        fn next_update(&mut self) -> Option<ProgramUpdate> {
            self.items.pop_front()
        }

        fn outcome(&self) -> Option<&StreamOutcome> {
            self.outcome.as_ref()
        }
    }

    struct FakeSession {
        stream: Option<FakeStream>,
        stopped: Arc<AtomicBool>,
        closed: Arc<AtomicBool>,
        edits: Arc<Mutex<Vec<Edit>>>,
    }

    impl EngineSession for FakeSession {
        fn updates(&mut self) -> Option<Box<dyn ProgramStream>> {
            self.stream
                .take()
                .map(|s| Box::new(s) as Box<dyn ProgramStream>)
        }

        fn edit(&mut self, edit: &Edit) -> Result<Changes, EditError> {
            self.edits.lock().unwrap().push(edit.clone());
            Ok(Changes {
                functions: vec![FunctionChange {
                    entry: Address(0x1000),
                    name: "renamed".into(),
                    decompilation: None,
                }],
                ..Changes::default()
            })
        }

        fn stopper(&self) -> Arc<dyn Stopper> {
            Arc::new(FakeStopper(self.stopped.clone()))
        }

        fn close(self: Box<Self>) -> io::Result<()> {
            self.closed.store(true, Ordering::SeqCst);
            Ok(())
        }
    }

    fn demo_program(name: &str) -> Program {
        Program {
            name: name.into(),
            format: "ELF".into(),
            architecture: "x86:LE:64:default".into(),
            address_size_bits: 64,
            functions: vec![Function {
                name: "main".into(),
                namespace: Vec::new(),
                entry: Address(0x1000),
                size: 4,
                instructions: Vec::new(),
                plate: None,
                signature: None,
                decompilation: None,
            }],
            bookmarks: Vec::new(),
            references: References::default(),
            imports: Imports::default(),
            start: Some(Address(0x1000)),
            sha256: [0; 32],
        }
    }

    #[test]
    fn hybrid_refuses_edits_until_attached_forwards_focus_and_upgrades_program() {
        let steer_log = Arc::new(FakeSteer {
            focused: Mutex::new(Vec::new()),
        });
        let stopped = Arc::new(AtomicBool::new(false));
        let closed = Arc::new(AtomicBool::new(false));
        let edits = Arc::new(Mutex::new(Vec::new()));

        let steer_clone = steer_log.clone();
        let stopped_clone = stopped.clone();
        let closed_clone = closed.clone();
        let edits_clone = edits.clone();

        let mut session = Box::new(HybridSession::new(move |_| {
            let fake = FakeSession {
                stream: Some(FakeStream {
                    steer: steer_clone,
                    items: VecDeque::from([ProgramUpdate::Decompiled(vec![(
                        Address(0x1000),
                        Decompilation::default(),
                    )])]),
                    outcome: Some(StreamOutcome::Whole),
                }),
                stopped: stopped_clone,
                closed: closed_clone,
                edits: edits_clone,
            };
            Ok((demo_program("ghidra"), Box::new(fake)))
        }));

        let mut stream = session.updates().expect("first stream");
        let steer = stream.steer();

        // While background Ghidra is still pending, edits are cleanly refused and focus is queued.
        let pending_edit = Edit::Rename {
            entry: Address(0x1000),
            name: "early".into(),
        };
        assert!(matches!(
            session.edit(&pending_edit),
            Err(EditError::Refused(_))
        ));
        steer.focus(&[Address(0x2000)]);

        // First stream item upgrades the Program and forwards queued focus to the attached engine.
        match stream.next_update() {
            Some(ProgramUpdate::Program(prog)) => assert_eq!(prog.name, "ghidra"),
            other => panic!("expected Program update, got {other:?}"),
        }
        assert_eq!(
            *steer_log.focused.lock().unwrap(),
            vec![vec![Address(0x2000)]]
        );

        // Live focus and edits now delegate directly to the attached session.
        steer.focus(&[Address(0x3000)]);
        assert_eq!(
            *steer_log.focused.lock().unwrap(),
            vec![vec![Address(0x2000)], vec![Address(0x3000)]]
        );
        let changes = session
            .edit(&Edit::Rename {
                entry: Address(0x1000),
                name: "renamed".into(),
            })
            .expect("edit after attach");
        assert_eq!(changes.functions[0].name, "renamed");
        assert_eq!(edits.lock().unwrap().len(), 1);

        // Subsequent stream items deliver decompilation batches, then Whole.
        assert!(matches!(
            stream.next_update(),
            Some(ProgramUpdate::Decompiled(batch)) if batch.len() == 1
        ));
        assert!(stream.next_update().is_none());
        assert!(matches!(stream.outcome(), Some(StreamOutcome::Whole)));

        session.close().expect("close");
        assert!(closed.load(Ordering::SeqCst));
    }

    #[test]
    fn hybrid_close_cancels_pending_background_open() {
        let saw_cancel = Arc::new(AtomicBool::new(false));
        let saw_cancel_clone = saw_cancel.clone();
        let mut session = Box::new(HybridSession::new(move |cancel| {
            saw_cancel_clone.store(cancel.is_cancelled(), Ordering::SeqCst);
            Err("cancelled".into())
        }));
        let mut stream = session.updates().expect("stream");
        session.close().expect("close before open completes");
        assert!(stream.next_update().is_none());
        assert!(stream.outcome().is_none());
        assert!(!saw_cancel.load(Ordering::SeqCst));
    }
}
