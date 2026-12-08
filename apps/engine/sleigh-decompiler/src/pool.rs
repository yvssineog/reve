//! Cursor-steered parallel native Sleigh decompiler worker pool (`ProgramStream`).

use std::{
    collections::{HashSet, VecDeque},
    io,
    path::PathBuf,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread::{self, JoinHandle},
};

use reve_model::{
    Address, Decompilation, DecompilationStatus, ProgramStream, ProgramUpdate, Steer, Stopper,
    StreamOutcome,
};

use crate::worker::{WorkerInit, WorkerProcess};

const MAX_BATCH_SIZE: usize = 32;

/// Live mutation broadcast to all streaming and edit workers.
#[derive(Clone, Debug)]
pub enum WorkerEdit {
    Rename {
        entry: Address,
        name: String,
    },
    Comment {
        func_entry: Address,
        addr: Address,
        text: String,
    },
}

struct QueueInner {
    focused: VecDeque<Address>,
    remaining: VecDeque<Address>,
    claimed: HashSet<Address>,
    edits: Vec<WorkerEdit>,
    cancelled: bool,
}

/// Thread-safe work queue shared between `SleighStream`, `SleighSteer`, `SleighStopper`, and
/// `SleighSession`.
pub struct SharedQueue {
    inner: Mutex<QueueInner>,
    wake: Condvar,
    stopped: AtomicBool,
}

impl SharedQueue {
    pub fn new(entries: Vec<Address>, initial_focus: Option<Address>) -> Self {
        let mut focused = VecDeque::new();
        if let Some(start) = initial_focus {
            focused.push_back(start);
        }
        Self {
            inner: Mutex::new(QueueInner {
                focused,
                remaining: entries.into(),
                claimed: HashSet::new(),
                edits: Vec::new(),
                cancelled: false,
            }),
            wake: Condvar::new(),
            stopped: AtomicBool::new(false),
        }
    }

    pub fn focus(&self, entries: &[Address]) {
        let mut guard = self.inner.lock().expect("queue lock poisoned");
        // Push in reverse so `entries[0]` (cursor function) is popped first.
        for &entry in entries.iter().rev() {
            if !guard.claimed.contains(&entry) {
                guard.focused.push_front(entry);
            }
        }
        self.wake.notify_all();
    }

    pub fn push_edit(&self, edit: WorkerEdit) {
        let mut guard = self.inner.lock().expect("queue lock poisoned");
        guard.edits.push(edit);
    }

    pub fn snapshot_edits(&self, from: usize) -> Vec<WorkerEdit> {
        let guard = self.inner.lock().expect("queue lock poisoned");
        guard.edits.get(from..).unwrap_or(&[]).to_vec()
    }

    pub fn cancel(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        let mut guard = self.inner.lock().expect("queue lock poisoned");
        guard.cancelled = true;
        self.wake.notify_all();
    }

    pub fn is_cancelled(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    fn pop_next(&self, edit_cursor: usize) -> Option<(Address, Vec<WorkerEdit>)> {
        let mut guard = self.inner.lock().expect("queue lock poisoned");
        if guard.cancelled {
            return None;
        }
        while let Some(entry) = guard.focused.pop_front() {
            if guard.claimed.insert(entry) {
                let edits = guard.edits.get(edit_cursor..).unwrap_or(&[]).to_vec();
                return Some((entry, edits));
            }
        }
        while let Some(entry) = guard.remaining.pop_front() {
            if guard.claimed.insert(entry) {
                let edits = guard.edits.get(edit_cursor..).unwrap_or(&[]).to_vec();
                return Some((entry, edits));
            }
        }
        None
    }
}

pub struct SleighSteer {
    queue: Arc<SharedQueue>,
}

impl Steer for SleighSteer {
    fn focus(&self, entries: &[Address]) {
        self.queue.focus(entries);
    }
}

pub struct SleighStopper {
    queue: Arc<SharedQueue>,
}

impl Stopper for SleighStopper {
    fn stop(&self) {
        self.queue.cancel();
    }
}

/// Configuration needed to spawn each worker in the pool.
#[derive(Clone, Debug)]
pub struct WorkerSpawnSpec {
    pub worker_bin: PathBuf,
    pub sleigh_home: PathBuf,
    pub arch_id: String,
    pub init: WorkerInit,
}

enum WorkerMsg {
    Done(Address, Decompilation),
    InitError(String),
}

/// Background parallel decompilation stream backed by `N` warm `reve-decompile-worker` processes.
pub struct SleighStream {
    queue: Arc<SharedQueue>,
    rx: mpsc::Receiver<WorkerMsg>,
    handles: Vec<JoinHandle<()>>,
    outcome: Option<StreamOutcome>,
    delivered_first: bool,
    total_expected: usize,
    delivered_count: usize,
}

impl SleighStream {
    pub fn start(
        spec: WorkerSpawnSpec,
        queue: Arc<SharedQueue>,
        total_expected: usize,
        worker_count: usize,
    ) -> Self {
        let (tx, rx) = mpsc::channel();
        let threads = worker_count.clamp(1, total_expected.max(1));
        let mut handles = Vec::with_capacity(threads);

        for _ in 0..threads {
            let spec = spec.clone();
            let queue = Arc::clone(&queue);
            let tx = tx.clone();
            handles.push(thread::spawn(move || {
                worker_loop(spec, queue, tx);
            }));
        }
        drop(tx);

        Self {
            queue,
            rx,
            handles,
            outcome: None,
            delivered_first: false,
            total_expected,
            delivered_count: 0,
        }
    }

    pub fn stopper(&self) -> Arc<dyn Stopper> {
        Arc::new(SleighStopper {
            queue: Arc::clone(&self.queue),
        })
    }

    fn join_all(&mut self) {
        for handle in self.handles.drain(..) {
            let _ = handle.join();
        }
    }
}

impl Drop for SleighStream {
    fn drop(&mut self) {
        self.queue.cancel();
        self.join_all();
    }
}

impl ProgramStream for SleighStream {
    fn steer(&self) -> Arc<dyn Steer> {
        Arc::new(SleighSteer {
            queue: Arc::clone(&self.queue),
        })
    }

    fn next_update(&mut self) -> Option<ProgramUpdate> {
        let mut batch = Vec::new();
        match self.rx.recv() {
            Ok(WorkerMsg::Done(entry, decomp)) => {
                batch.push((entry, decomp));
                self.delivered_count += 1;
            }
            Ok(WorkerMsg::InitError(why)) => {
                self.queue.cancel();
                self.join_all();
                self.outcome = Some(StreamOutcome::Lost(io::Error::other(why)));
                return None;
            }
            Err(_) => {
                self.join_all();
                if self.outcome.is_none() {
                    if self.queue.is_cancelled() || self.delivered_count < self.total_expected {
                        self.outcome = Some(StreamOutcome::Lost(io::Error::new(
                            io::ErrorKind::Interrupted,
                            "native Sleigh decompiler stopped before completing every function",
                        )));
                    } else {
                        self.outcome = Some(StreamOutcome::Whole);
                    }
                }
                return None;
            }
        }

        // Send the very first result immediately so the user's cursor function renders with zero
        // batching delay; afterwards coalesce already-ready items into batches of up to 32.
        if self.delivered_first {
            while batch.len() < MAX_BATCH_SIZE {
                match self.rx.try_recv() {
                    Ok(WorkerMsg::Done(entry, decomp)) => {
                        batch.push((entry, decomp));
                        self.delivered_count += 1;
                    }
                    Ok(WorkerMsg::InitError(why)) => {
                        self.outcome = Some(StreamOutcome::Lost(io::Error::other(why)));
                        break;
                    }
                    Err(_) => break,
                }
            }
        } else {
            self.delivered_first = true;
        }

        Some(ProgramUpdate::Decompiled(batch))
    }

    fn outcome(&self) -> Option<&StreamOutcome> {
        self.outcome.as_ref()
    }
}

fn worker_loop(spec: WorkerSpawnSpec, queue: Arc<SharedQueue>, tx: mpsc::Sender<WorkerMsg>) {
    let mut worker = match WorkerProcess::spawn(
        &spec.worker_bin,
        &spec.sleigh_home,
        &spec.arch_id,
        &spec.init,
    ) {
        Ok(w) => w,
        Err(err) => {
            let _ = tx.send(WorkerMsg::InitError(err.to_string()));
            return;
        }
    };
    let mut edit_cursor = 0usize;

    while let Some((entry, edits)) = queue.pop_next(edit_cursor) {
        if queue.is_cancelled() {
            break;
        }
        if !edits.is_empty() {
            if apply_edits(&mut worker, &edits).is_err() {
                // Respawn and replay all edits if worker died mid-edit.
                match respawn_synced(&spec, &queue) {
                    Ok((fresh, synced)) => {
                        worker = fresh;
                        edit_cursor = synced;
                    }
                    Err(err) => {
                        let _ = tx.send(WorkerMsg::InitError(err.to_string()));
                        return;
                    }
                }
            } else {
                edit_cursor += edits.len();
            }
        }

        let decomp = match worker.decompile(entry) {
            Ok(d) => d,
            Err(err) => {
                // Worker crashed or closed pipe on this function; respawn a clean worker for
                // remaining functions and record the failure cleanly.
                let failed = Decompilation {
                    status: DecompilationStatus::Failed,
                    signature: String::new(),
                    c_code: String::new(),
                    error_message: Some(format!("Native decompiler worker error: {err}")),
                    lines: Vec::new(),
                };
                if tx.send(WorkerMsg::Done(entry, failed)).is_err() {
                    break;
                }
                if queue.is_cancelled() {
                    break;
                }
                match respawn_synced(&spec, &queue) {
                    Ok((fresh, synced)) => {
                        worker = fresh;
                        edit_cursor = synced;
                    }
                    Err(_) => return,
                }
                continue;
            }
        };

        if tx.send(WorkerMsg::Done(entry, decomp)).is_err() {
            break;
        }
    }

    worker.shutdown();
}

pub(crate) fn apply_edits(worker: &mut WorkerProcess, edits: &[WorkerEdit]) -> io::Result<()> {
    for edit in edits {
        match edit {
            WorkerEdit::Rename { entry, name } => worker.rename(*entry, name)?,
            WorkerEdit::Comment {
                func_entry,
                addr,
                text,
            } => worker.comment(*func_entry, *addr, text)?,
        }
    }
    Ok(())
}

fn respawn_synced(
    spec: &WorkerSpawnSpec,
    queue: &SharedQueue,
) -> io::Result<(WorkerProcess, usize)> {
    let mut worker = WorkerProcess::spawn(
        &spec.worker_bin,
        &spec.sleigh_home,
        &spec.arch_id,
        &spec.init,
    )?;
    let all_edits = queue.snapshot_edits(0);
    apply_edits(&mut worker, &all_edits)?;
    Ok((worker, all_edits.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_queue_prioritizes_focused_entries_without_duplicates() {
        let queue = SharedQueue::new(
            vec![Address(0x1000), Address(0x2000), Address(0x3000)],
            Some(Address(0x2000)),
        );
        queue.focus(&[Address(0x3000), Address(0x1000)]);

        assert_eq!(queue.pop_next(0).unwrap().0, Address(0x3000));
        assert_eq!(queue.pop_next(0).unwrap().0, Address(0x1000));
        assert_eq!(queue.pop_next(0).unwrap().0, Address(0x2000));
        assert!(queue.pop_next(0).is_none());
    }
}
