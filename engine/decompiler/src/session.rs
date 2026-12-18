use std::{io, sync::Arc};

use reve_model::{
    Address, Changes, Edit, EditError, EngineSession, FunctionChange, ProgramStream, Stopper,
};

use crate::{
    edit_file::EditFile,
    edits::EditStore,
    index::ProgramIndex,
    pool::{WorkQueue, WorkerEdit, WorkerPool, WorkerSpawnSpec},
    worker::WorkerProcess,
};

/// Live decompiler session handling streaming decompilations and persisted edits.
pub struct DecompilerSession {
    // First, so its lock is released before a pool that was never streamed joins its workers.
    file: EditFile,
    spec: WorkerSpawnSpec,
    queue: Arc<WorkQueue>,
    stream: Option<WorkerPool>,
    stopper: Arc<dyn Stopper>,
    edit_worker: Option<WorkerProcess>,
    edit_cursor: usize,
    edits: EditStore,
    index: ProgramIndex,
}

impl DecompilerSession {
    pub(crate) fn new(
        spec: WorkerSpawnSpec,
        queue: Arc<WorkQueue>,
        stream: WorkerPool,
        file: EditFile,
        edits: EditStore,
        index: ProgramIndex,
    ) -> Self {
        let stopper = stream.stopper();
        Self {
            file,
            spec,
            queue,
            stream: Some(stream),
            stopper,
            edit_worker: None,
            edit_cursor: 0,
            edits,
            index,
        }
    }

    fn ensure_edit_worker(&mut self) -> Result<&mut WorkerProcess, EditError> {
        let worker = match &mut self.edit_worker {
            Some(worker) => {
                let pending = self.queue.snapshot_edits(self.edit_cursor);
                if !pending.is_empty() {
                    WorkerSpawnSpec::apply_edits(worker, &pending).map_err(EditError::Lost)?;
                    self.edit_cursor += pending.len();
                }
                worker
            }
            slot @ None => {
                let mut worker = self.spec.spawn().map_err(EditError::Lost)?;
                let all = self.queue.snapshot_edits(0);
                WorkerSpawnSpec::apply_edits(&mut worker, &all).map_err(EditError::Lost)?;
                self.edit_cursor = all.len();
                slot.insert(worker)
            }
        };
        Ok(worker)
    }

    fn persist_edits(&self) -> Result<(), EditError> {
        self.file.save(&self.edits).map_err(EditError::Lost)
    }

    fn apply_rename(&mut self, entry: Address, name: &str) -> Result<Changes, EditError> {
        let Some(original) = self.index.original_name(entry).map(str::to_owned) else {
            return Err(EditError::Refused(format!(
                "No function at {:08x}.",
                entry.0
            )));
        };
        let trimmed = name.trim();
        let effective = if trimmed.is_empty() {
            self.edits.renames.remove(&entry.0);
            original
        } else {
            if trimmed.chars().any(char::is_whitespace) {
                return Err(EditError::Refused(
                    "Function names cannot contain whitespace.".into(),
                ));
            }
            self.edits.renames.insert(entry.0, trimmed.to_owned());
            trimmed.to_owned()
        };

        self.index.set_current_name(entry, effective.clone());
        self.persist_edits()?;
        self.queue.push_edit(WorkerEdit::Rename {
            entry,
            name: effective.clone(),
        });

        let mut to_reanalyze: Vec<(Address, String)> = vec![(entry, effective)];
        for &caller in self.index.callers_of(entry) {
            let caller_name = self.index.current_name(caller).unwrap_or("").to_owned();
            to_reanalyze.push((caller, caller_name));
        }

        let mut functions = Vec::with_capacity(to_reanalyze.len());
        let worker = self.ensure_edit_worker()?;
        for (fn_entry, fn_name) in to_reanalyze {
            functions.push(FunctionChange {
                entry: fn_entry,
                name: fn_name,
                decompilation: worker.decompile(fn_entry).ok(),
            });
        }

        Ok(Changes {
            functions,
            ..Changes::default()
        })
    }

    fn apply_comment(&mut self, address: Address, text: &str) -> Result<Changes, EditError> {
        let Some(func_entry) = self.index.function_of(address) else {
            return Err(EditError::Refused(format!(
                "No instruction at {:08x}.",
                address.0
            )));
        };

        let comment_opt = if text.is_empty() {
            self.edits.comments.remove(&address.0);
            None
        } else {
            self.edits.comments.insert(address.0, text.to_owned());
            Some(text.to_owned())
        };
        self.persist_edits()?;

        self.queue.push_edit(WorkerEdit::Comment {
            func_entry,
            addr: address,
            text: text.to_owned(),
        });

        let strings = if comment_opt.is_some() {
            Vec::new()
        } else {
            self.index.original_strings(address)
        };

        Ok(Changes {
            comments: vec![(address, comment_opt)],
            strings: vec![(address, strings)],
            ..Changes::default()
        })
    }

    fn apply_bookmark(&mut self, address: Address, on: bool) -> Result<Changes, EditError> {
        if on {
            self.edits.bookmarks.insert(address.0);
        } else {
            self.edits.bookmarks.remove(&address.0);
        }
        self.persist_edits()?;
        Ok(Changes {
            bookmarks: vec![(address, on)],
            ..Changes::default()
        })
    }
}

impl Drop for DecompilerSession {
    fn drop(&mut self) {
        self.queue.cancel();
        if let Some(worker) = self.edit_worker.take() {
            worker.shutdown();
        }
    }
}

impl EngineSession for DecompilerSession {
    fn updates(&mut self) -> Option<Box<dyn ProgramStream>> {
        self.stream
            .take()
            .map(|s| Box::new(s) as Box<dyn ProgramStream>)
    }

    fn edit(&mut self, edit: &Edit) -> Result<Changes, EditError> {
        if let Some(refusal) = self.file.refusal() {
            return Err(refusal);
        }
        match edit {
            Edit::Rename { entry, name } => self.apply_rename(*entry, name),
            Edit::Comment { address, text } => self.apply_comment(*address, text),
            Edit::Bookmark { address, on } => self.apply_bookmark(*address, *on),
        }
    }

    fn stopper(&self) -> Arc<dyn Stopper> {
        Arc::clone(&self.stopper)
    }

    fn close(mut self: Box<Self>) -> io::Result<()> {
        self.queue.cancel();
        if let Some(worker) = self.edit_worker.take() {
            worker.shutdown();
        }
        Ok(())
    }
}
