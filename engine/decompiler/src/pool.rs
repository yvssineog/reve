use std::{
    collections::{HashSet, VecDeque},
    io,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread::{self, JoinHandle},
};

use reve_model::{
    Address, Decompilation, DecompilationStatus, ProgramStream, ProgramUpdate, Steer, Stopper,
    StreamOutcome,
};

use crate::{protocol::WorkerPayload, worker::WorkerProcess};

const MAX_BATCH_SIZE: usize = 32;

#[derive(Clone, Debug)]
pub(crate) enum WorkerEdit {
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

#[derive(Clone, Debug)]
pub(crate) struct WorkerSpawnSpec {
    pub worker_bin: PathBuf,
    pub sleigh_home: PathBuf,
    pub arch_id: String,
    pub payload: WorkerPayload,
}

impl WorkerSpawnSpec {
    pub(crate) fn spawn(&self) -> io::Result<WorkerProcess> {
        WorkerProcess::spawn(
            &self.worker_bin,
            &self.sleigh_home,
            &self.arch_id,
            &self.payload,
        )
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
}

struct QueueInner {
    focused: VecDeque<Address>,
    remaining: VecDeque<Address>,
    claimed: HashSet<Address>,
    edits: Vec<WorkerEdit>,
    cancelled: bool,
}

pub(crate) struct WorkQueue {
    inner: Mutex<QueueInner>,
    stopped: AtomicBool,
}

impl WorkQueue {
    pub(crate) fn new(entries: Vec<Address>, initial_focus: Option<Address>) -> Self {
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
            stopped: AtomicBool::new(false),
        }
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    pub(crate) fn focus(&self, entries: &[Address]) {
        let mut guard = self.inner.lock().expect("queue lock poisoned");
        for &entry in entries.iter().rev() {
            if !guard.claimed.contains(&entry) {
                guard.focused.push_front(entry);
            }
        }
    }

    pub(crate) fn push_edit(&self, edit: WorkerEdit) {
        self.inner
            .lock()
            .expect("queue lock poisoned")
            .edits
            .push(edit);
    }

    pub(crate) fn snapshot_edits(&self, from: usize) -> Vec<WorkerEdit> {
        let guard = self.inner.lock().expect("queue lock poisoned");
        guard.edits.get(from..).unwrap_or(&[]).to_vec()
    }

    pub(crate) fn cancel(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        self.inner.lock().expect("queue lock poisoned").cancelled = true;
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

struct PoolSteer {
    queue: Arc<WorkQueue>,
}

impl Steer for PoolSteer {
    fn focus(&self, entries: &[Address]) {
        self.queue.focus(entries);
    }
}

struct PoolStopper {
    queue: Arc<WorkQueue>,
}

impl Stopper for PoolStopper {
    fn stop(&self) {
        self.queue.cancel();
    }
}

enum WorkerMessage {
    Done(Address, Decompilation),
    InitError(String),
}

pub(crate) struct WorkerPool {
    queue: Arc<WorkQueue>,
    rx: mpsc::Receiver<WorkerMessage>,
    handles: Vec<JoinHandle<()>>,
    outcome: Option<StreamOutcome>,
    delivered_first: bool,
    total_expected: usize,
    delivered_count: usize,
}

impl WorkerPool {
    pub(crate) fn start(
        spec: WorkerSpawnSpec,
        queue: Arc<WorkQueue>,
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
            handles.push(thread::spawn(move || Self::worker_loop(spec, queue, tx)));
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

    pub(crate) fn stopper(&self) -> Arc<dyn Stopper> {
        Arc::new(PoolStopper {
            queue: Arc::clone(&self.queue),
        })
    }

    fn join_all(&mut self) {
        for handle in self.handles.drain(..) {
            let _ = handle.join();
        }
    }

    fn worker_loop(spec: WorkerSpawnSpec, queue: Arc<WorkQueue>, tx: mpsc::Sender<WorkerMessage>) {
        let mut worker = match spec.spawn() {
            Ok(w) => w,
            Err(err) => {
                let _ = tx.send(WorkerMessage::InitError(err.to_string()));
                return;
            }
        };
        let mut edit_cursor = 0usize;

        while let Some((entry, edits)) = queue.pop_next(edit_cursor) {
            if queue.is_cancelled() {
                break;
            }
            if !edits.is_empty() {
                if WorkerSpawnSpec::apply_edits(&mut worker, &edits).is_err() {
                    match Self::respawn_synced(&spec, &queue) {
                        Ok((fresh, synced)) => {
                            worker = fresh;
                            edit_cursor = synced;
                        }
                        Err(err) => {
                            let _ = tx.send(WorkerMessage::InitError(err.to_string()));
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
                    let failed = Decompilation {
                        status: DecompilationStatus::Failed,
                        signature: String::new(),
                        c_code: String::new(),
                        error_message: Some(format!("Decompiler worker error: {err}")),
                        lines: Vec::new(),
                    };
                    if tx.send(WorkerMessage::Done(entry, failed)).is_err() || queue.is_cancelled()
                    {
                        break;
                    }
                    match Self::respawn_synced(&spec, &queue) {
                        Ok((fresh, synced)) => {
                            worker = fresh;
                            edit_cursor = synced;
                        }
                        Err(_) => return,
                    }
                    continue;
                }
            };

            if tx.send(WorkerMessage::Done(entry, decomp)).is_err() {
                break;
            }
        }

        worker.shutdown();
    }

    fn respawn_synced(
        spec: &WorkerSpawnSpec,
        queue: &WorkQueue,
    ) -> io::Result<(WorkerProcess, usize)> {
        let mut worker = spec.spawn()?;
        let all_edits = queue.snapshot_edits(0);
        WorkerSpawnSpec::apply_edits(&mut worker, &all_edits)?;
        Ok((worker, all_edits.len()))
    }
}

impl Drop for WorkerPool {
    fn drop(&mut self) {
        self.queue.cancel();
        self.join_all();
    }
}

impl ProgramStream for WorkerPool {
    fn steer(&self) -> Arc<dyn Steer> {
        Arc::new(PoolSteer {
            queue: Arc::clone(&self.queue),
        })
    }

    fn next_update(&mut self) -> Option<ProgramUpdate> {
        let mut batch = Vec::new();
        match self.rx.recv() {
            Ok(WorkerMessage::Done(entry, decomp)) => {
                batch.push((entry, decomp));
                self.delivered_count += 1;
            }
            Ok(WorkerMessage::InitError(why)) => {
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
                            "decompiler stopped before completing every function",
                        )));
                    } else {
                        self.outcome = Some(StreamOutcome::Whole);
                    }
                }
                return None;
            }
        }

        // Flush the very first decompilation immediately so the cursor view renders without delay.
        if self.delivered_first {
            while batch.len() < MAX_BATCH_SIZE {
                match self.rx.try_recv() {
                    Ok(WorkerMessage::Done(entry, decomp)) => {
                        batch.push((entry, decomp));
                        self.delivered_count += 1;
                    }
                    Ok(WorkerMessage::InitError(why)) => {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn work_queue_prioritizes_focused_entries_without_duplicates() {
        let queue = WorkQueue::new(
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
