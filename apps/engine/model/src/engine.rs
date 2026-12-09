//! Backend-agnostic session, streaming update, and steering traits shared between analysis
//! engines and the desktop application.

use std::{
    fmt, io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use crate::{Address, Changes, Decompilation, Edit, Program};

/// Why an edit wasn't made.
#[derive(Debug)]
pub enum EditError {
    /// The engine refused the edit, saying why. Nothing changed.
    Refused(String),
    /// The engine session broke, so no more edits can be made.
    Lost(io::Error),
}

impl fmt::Display for EditError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(why) => formatter.write_str(why),
            Self::Lost(error) => write!(formatter, "engine session lost: {error}"),
        }
    }
}

impl std::error::Error for EditError {}

/// How a stream of background program updates ended.
#[derive(Debug)]
pub enum StreamOutcome {
    /// Every function has its decompilation and all background stages completed.
    Whole,
    /// The engine stopped before finishing, for this reason.
    Lost(io::Error),
}

/// One incremental update delivered after the initial [`Program`] opens.
#[derive(Debug)]
pub enum ProgramUpdate {
    /// A richer or finalized program replacing an earlier fast stage.
    Program(Box<Program>),
    /// A batch of finished decompilations, by function entry.
    Decompiled(Vec<(Address, Decompilation)>),
}

/// Tells an analysis engine which functions to prioritize next, from any thread.
pub trait Steer: Send + Sync {
    fn focus(&self, entries: &[Address]);
}

/// Ends a session from any thread, even while waiting on an edit.
pub trait Stopper: Send + Sync {
    fn stop(&self);
}

#[derive(Clone, Debug, Default)]
pub struct CancellationToken {
    cancelled: Arc<AtomicBool>,
}

impl CancellationToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }
}

/// Background stream of [`ProgramUpdate`]s for an open program.
pub trait ProgramStream: Send {
    fn next_update(&mut self) -> Option<ProgramUpdate>;
    fn steer(&self) -> Arc<dyn Steer>;
    fn outcome(&self) -> Option<&StreamOutcome>;
}

/// A live engine session serving edits and optional background updates for one open binary.
pub trait EngineSession: Send {
    fn updates(&mut self) -> Option<Box<dyn ProgramStream>>;
    fn edit(&mut self, edit: &Edit) -> Result<Changes, EditError>;
    fn stopper(&self) -> Arc<dyn Stopper>;
    fn close(self: Box<Self>) -> io::Result<()>;
}
