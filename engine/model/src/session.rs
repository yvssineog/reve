use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use crate::{Address, Changes, Decompilation, Edit, EditError};

#[derive(Debug)]
pub enum StreamOutcome {
    Whole,
    Lost(io::Error),
}

#[derive(Clone, Debug, Default)]
pub struct CancellationToken {
    cancelled: Arc<AtomicBool>,
}

impl CancellationToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }
}

pub trait Steer: Send + Sync {
    fn focus(&self, entries: &[Address]);
}

pub trait Stopper: Send + Sync {
    fn stop(&self);
}

pub trait ProgramStream: Send {
    fn next_update(&mut self) -> Option<Vec<(Address, Decompilation)>>;
    fn steer(&self) -> Arc<dyn Steer>;
    fn outcome(&self) -> Option<&StreamOutcome>;
}

pub trait EngineSession: Send {
    fn updates(&mut self) -> Option<Box<dyn ProgramStream>>;
    fn edit(&mut self, edit: &Edit) -> Result<Changes, EditError>;
    /// Takes back the edit with this id in the program's history.
    fn undo(&mut self, id: u64) -> Result<Changes, EditError>;
    fn stopper(&self) -> Arc<dyn Stopper>;
    fn close(self: Box<Self>) -> io::Result<()>;
}
