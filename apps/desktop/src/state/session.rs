use std::sync::Arc;
use std::{io, mem};

use gpui_kit::*;
use reve_model::{
    Address, Changes, Edit, EditError, EngineSession, HistoryEntry, Program, ProgramStream, Steer,
    Stopper, StreamOutcome, VariableChange,
};

use crate::state::Document;

const BUSY: &str = "An edit is already in progress.";
const CLOSED: &str = "Engine session is not available for edits.";

pub type EditOutcome = Result<(), SharedString>;

/// The engine session died; carries what to tell the user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionLost(pub SharedString);

/// Lets an edit run to its end when the caller stops waiting for the outcome.
struct Unabandoned(Option<Task<EditOutcome>>);

impl Drop for Unabandoned {
    fn drop(&mut self) {
        if let Some(edit) = self.0.take() {
            edit.detach();
        }
    }
}

enum SessionState {
    Idle(Box<dyn EngineSession>),
    Editing {
        stopper: Arc<dyn Stopper>,
        lost: Option<SharedString>,
    },
    Lost(SharedString),
    Closed,
}

pub enum SessionStatus {
    Ready,
    Editing(SharedString),
    Edited(Vec<SharedString>),
    Failed(SharedString),
}

pub struct SessionController {
    state: SessionState,
    status: SessionStatus,
}

impl SessionController {
    pub fn new(session: Option<Box<dyn EngineSession>>) -> Self {
        Self {
            state: session.map_or(SessionState::Closed, SessionState::Idle),
            status: SessionStatus::Ready,
        }
    }

    pub fn status(&self) -> &SessionStatus {
        &self.status
    }

    /// Why no edit can be made here any more, or `None` while the session is alive.
    pub fn unavailable(&self) -> Option<SharedString> {
        match &self.state {
            SessionState::Idle(_) | SessionState::Editing { .. } => None,
            SessionState::Lost(why) => Some(why.clone()),
            SessionState::Closed => Some(CLOSED.into()),
        }
    }

    pub fn close(&mut self) {
        match mem::replace(&mut self.state, SessionState::Closed) {
            SessionState::Idle(session) => {
                let _ = session.close();
            }
            SessionState::Editing { stopper, .. } => stopper.stop(),
            SessionState::Lost(_) | SessionState::Closed => {}
        }
    }

    pub fn stream(
        &mut self,
        updates: Box<dyn ProgramStream>,
        document: WeakEntity<Document>,
        cx: &mut Context<Self>,
    ) -> Arc<dyn Steer> {
        let steer = updates.steer();
        cx.spawn(async move |this, cx| {
            let mut updates = updates;
            loop {
                let next = cx.background_spawn(async move {
                    let batch = updates.next_update();
                    (updates, batch)
                });
                let batch;
                (updates, batch) = next.await;
                let Some(batch) = batch else {
                    break;
                };
                document.update(cx, |doc, cx| doc.fill(batch, cx)).ok();
            }
            document.update(cx, |doc, cx| doc.finish_stream(cx)).ok();
            if let Some(StreamOutcome::Lost(why)) = updates.outcome() {
                let why = Self::describe_loss(why);
                this.update(cx, |this, cx| this.mark_lost(why, cx)).ok();
            }
        })
        .detach();
        steer
    }

    /// Starts `edit` and resolves with what became of it; the edit finishes even if the task is dropped.
    pub fn edit(
        &mut self,
        edit: Edit,
        document: Entity<Document>,
        cx: &mut Context<Self>,
    ) -> Task<EditOutcome> {
        let pending = Self::describe_pending(&edit);
        let made = move |session: &mut dyn EngineSession| {
            let changes = session.edit(&edit);
            (edit, changes)
        };
        self.start(pending, made, Self::describe_result, document, cx)
    }

    /// Takes back an edit of the history, with the same promise as `edit`.
    pub fn undo(
        &mut self,
        entry: HistoryEntry,
        document: Entity<Document>,
        cx: &mut Context<Self>,
    ) -> Task<EditOutcome> {
        let undone = move |session: &mut dyn EngineSession| {
            let changes = session.undo(entry.id);
            (entry.edit, changes)
        };
        let describe = |edit: &Edit, changes: &Changes, program: &Program| {
            let undid = format!("Undid: {}", Self::describe(edit, program));
            Self::with_count(vec![undid.into()], changes)
        };
        self.start("Undoing a change".into(), undone, describe, document, cx)
    }

    fn start(
        &mut self,
        pending: SharedString,
        work: impl FnOnce(&mut dyn EngineSession) -> (Edit, Result<Changes, EditError>) + Send + 'static,
        describe: impl FnOnce(&Edit, &Changes, &Program) -> Vec<SharedString> + 'static,
        document: Entity<Document>,
        cx: &mut Context<Self>,
    ) -> Task<EditOutcome> {
        let mut session = match mem::replace(&mut self.state, SessionState::Closed) {
            SessionState::Idle(session) => session,
            state => {
                self.state = state;
                // ponytail: one edit at a time, later ones are turned away; queue them here if that grates.
                let why = self.unavailable().unwrap_or_else(|| BUSY.into());
                return Task::ready(Err(why));
            }
        };
        self.status = SessionStatus::Editing(pending);
        self.state = SessionState::Editing {
            stopper: session.stopper(),
            lost: None,
        };
        cx.notify();

        let document = document.downgrade();
        let made = cx.background_spawn(async move {
            let (edit, changes) = work(session.as_mut());
            (session, edit, changes)
        });
        let finished = cx.spawn(async move |this, cx| {
            let (session, edit, changes) = made.await;
            this.update(cx, |this, cx| {
                let describe =
                    |changes: &Changes, program: &Program| describe(&edit, changes, program);
                this.finish_edit(session, describe, changes, &document, cx)
            })
            .unwrap_or_else(|_| Err(CLOSED.into()))
        });
        let mut finished = Unabandoned(Some(finished));
        cx.spawn(async move |_, _| {
            let edit = finished.0.as_mut().expect("held until dropped");
            edit.await
        })
    }

    fn mark_lost(&mut self, why: SharedString, cx: &mut Context<Self>) {
        match &mut self.state {
            SessionState::Idle(_) => self.lose(why, cx),
            SessionState::Editing { lost, .. } => *lost = Some(why),
            SessionState::Lost(_) | SessionState::Closed => {}
        }
    }

    fn lose(&mut self, why: SharedString, cx: &mut Context<Self>) {
        self.state = SessionState::Lost(why.clone());
        self.status = SessionStatus::Failed(why.clone());
        cx.emit(SessionLost(why));
        cx.notify();
    }

    fn finish_edit(
        &mut self,
        session: Box<dyn EngineSession>,
        describe: impl FnOnce(&Changes, &Program) -> Vec<SharedString>,
        changes: Result<Changes, EditError>,
        document: &WeakEntity<Document>,
        cx: &mut Context<Self>,
    ) -> EditOutcome {
        let SessionState::Editing { lost, .. } = &mut self.state else {
            return Err(CLOSED.into());
        };
        let mut lost = lost.take();
        let said = match changes {
            Ok(changes) => Ok(document
                .update(cx, |doc, cx| {
                    let said = describe(&changes, doc.program());
                    doc.apply(&changes, cx);
                    said
                })
                .unwrap_or_default()),
            Err(EditError::Refused(why)) => Err(SharedString::from(why)),
            Err(EditError::Lost(error)) => {
                let why = lost.get_or_insert(Self::describe_loss(&error));
                Err(why.clone())
            }
        };
        if let Some(why) = lost {
            self.lose(why, cx);
            return said.map(|_| ());
        }
        self.state = SessionState::Idle(session);
        self.status = match &said {
            Ok(lines) => SessionStatus::Edited(lines.clone()),
            Err(why) => SessionStatus::Failed(why.clone()),
        };
        cx.notify();
        said.map(|_| ())
    }

    fn function_name(program: &Program, entry: Address) -> &str {
        program
            .functions
            .binary_search_by_key(&entry, |function| function.entry)
            .map_or("", |ix| &program.functions[ix].name)
    }

    fn describe_loss(why: &io::Error) -> SharedString {
        format!("Engine session lost: {why}. Reopen the binary to edit it.").into()
    }

    fn describe_pending(edit: &Edit) -> SharedString {
        match edit {
            Edit::Rename { name, .. } if name.is_empty() => "Restoring default name".into(),
            Edit::Rename { name, .. } => format!("Renaming to {name}").into(),
            Edit::Comment { .. } => "Saving comment".into(),
            Edit::Bookmark { .. } => "Saving bookmark".into(),
            Edit::Variables { .. } => "Changing variables".into(),
        }
    }

    /// What the edit does, once it is made or in the list of changes.
    pub fn describe(edit: &Edit, program: &Program) -> String {
        match edit {
            Edit::Rename { entry, name } if name.is_empty() => {
                format!("Restored the name of {:08x}", entry.0)
            }
            Edit::Rename { name, .. } => format!("Renamed to {name}"),
            Edit::Comment { address, text } if text.is_empty() => {
                format!("Removed comment at {:08x}", address.0)
            }
            Edit::Comment { address, .. } => format!("Saved comment at {:08x}", address.0),
            Edit::Bookmark { address, on: true } => format!("Bookmarked {:08x}", address.0),
            Edit::Bookmark { address, on: false } => {
                format!("Removed bookmark at {:08x}", address.0)
            }
            Edit::Variables { function, changes } => {
                let changes: Vec<_> = changes.iter().map(Self::describe_variable).collect();
                let function = Self::function_name(program, *function);
                format!("{} in {function}", changes.join(", "))
            }
        }
    }

    fn describe_variable(change: &VariableChange) -> String {
        let VariableChange { variable, name, ty } = change;
        match (name.as_deref(), ty) {
            (Some(""), _) => format!("Restored {variable}"),
            (Some(name), None) => format!("Renamed {variable} to {name}"),
            (Some(name), Some(ty)) => format!("Made {variable} {ty} {name}"),
            (None, Some(ty)) => format!("Made {variable} {ty}"),
            (None, None) => format!("Kept {variable}"),
        }
    }

    fn describe_result(edit: &Edit, changes: &Changes, program: &Program) -> Vec<SharedString> {
        let said = match edit {
            Edit::Rename { entry, .. } => {
                let changed = changes.functions.iter();
                let now = changed
                    .filter(|change| change.entry == *entry)
                    .map(|change| change.name.as_str())
                    .next()
                    .unwrap_or_default();
                format!("Renamed {} to {now}", Self::function_name(program, *entry))
            }
            edit => Self::describe(edit, program),
        };
        Self::with_count(vec![said.into()], changes)
    }

    fn with_count(mut lines: Vec<SharedString>, changes: &Changes) -> Vec<SharedString> {
        let changed = changes.functions.iter();
        match changed
            .filter(|change| change.decompilation.is_some())
            .count()
        {
            0 => {}
            1 => lines.push("Decompiled 1 function again".into()),
            n => lines.push(format!("Decompiled {n} functions again").into()),
        }
        lines
    }
}

impl Drop for SessionController {
    fn drop(&mut self) {
        self.close();
    }
}

impl EventEmitter<SessionLost> for SessionController {}

#[cfg(test)]
mod tests {
    use std::io;

    use gpui_kit::{AppContext as _, Entity, Task, TestAppContext};
    use reve_model::{
        Address, Changes, Decompilation, Edit, EditError, Function, FunctionChange, Program,
        StreamOutcome,
    };

    use super::{EditOutcome, SessionController, SessionLost, SessionState, SessionStatus};
    use crate::state::Document;
    use crate::state::testing::{self, FakeSession, FakeStream};

    const LOST: &str = "Engine session lost: worker exited. Reopen the binary to edit it.";

    const BOOKMARK: Edit = Edit::Bookmark {
        address: Address(0x1004),
        on: true,
    };

    fn rename(name: &str) -> Edit {
        Edit::Rename {
            entry: Address(0x1010),
            name: name.into(),
        }
    }

    fn open(cx: &mut TestAppContext, session: Box<FakeSession>) -> Entity<Document> {
        testing::open_editable(cx, testing::demo_program(), session)
    }

    type EditTask = Task<EditOutcome>;

    fn request(cx: &mut TestAppContext, document: &Entity<Document>, edit: Edit) -> EditTask {
        let session = cx.read(|cx| document.read(cx).session().clone());
        let document = document.clone();
        session.update(cx, |session, cx| session.edit(edit, document, cx))
    }

    async fn outcome(_: &mut TestAppContext, requested: EditTask) -> Result<(), String> {
        requested.await.map_err(|why| why.to_string())
    }

    fn status(cx: &TestAppContext, document: &Entity<Document>) -> (bool, String) {
        cx.read(|cx| {
            let session = document.read(cx).session().read(cx);
            let said = match session.status() {
                SessionStatus::Ready => "ready".to_owned(),
                SessionStatus::Editing(doing) => format!("editing: {doing}"),
                SessionStatus::Edited(lines) => format!("edited: {}", lines.join("; ")),
                SessionStatus::Failed(why) => format!("failed: {why}"),
            };
            (matches!(session.state, SessionState::Idle(_)), said)
        })
    }

    fn worker_exited() -> io::Error {
        io::Error::other("worker exited")
    }

    #[gpui::test]
    async fn an_edit_that_succeeds_changes_the_document(cx: &mut TestAppContext) {
        let document = open(cx, FakeSession::new(Vec::new()));

        let saved = request(cx, &document, BOOKMARK);
        assert_eq!(
            status(cx, &document),
            (false, "editing: Saving bookmark".into())
        );
        assert_eq!(outcome(cx, saved).await, Ok(()));

        assert!(cx.read(|cx| document.read(cx).is_bookmarked(Address(0x1004))));
        assert_eq!(
            status(cx, &document),
            (true, "edited: Bookmarked 00001004".into())
        );
    }

    #[gpui::test]
    async fn a_refused_edit_says_why_and_leaves_the_session_usable(cx: &mut TestAppContext) {
        let refusal = || EditError::Refused("Function names cannot contain whitespace.".into());
        let document = open(cx, FakeSession::new(vec![Err(refusal())]));

        let renamed = request(cx, &document, rename("two words"));
        assert_eq!(outcome(cx, renamed).await, Err(refusal().to_string()));
        assert_eq!(
            cx.read(|cx| document.read(cx).label(Address(0x1010))),
            "helper"
        );
        assert_eq!(
            status(cx, &document),
            (
                true,
                "failed: Function names cannot contain whitespace.".into()
            )
        );

        let renamed = request(cx, &document, rename("parse"));
        assert_eq!(outcome(cx, renamed).await, Ok(()));
        assert_eq!(
            cx.read(|cx| document.read(cx).label(Address(0x1010))),
            "parse"
        );
    }

    #[gpui::test]
    async fn an_edit_that_loses_the_session_fails_and_ends_editing(cx: &mut TestAppContext) {
        let broken = EditError::Lost(worker_exited());
        let document = open(cx, FakeSession::new(vec![Err(broken)]));
        let session = cx.read(|cx| document.read(cx).session().clone());
        let mut lost = cx.events(&session);

        let saved = request(cx, &document, BOOKMARK);
        assert_eq!(outcome(cx, saved).await, Err(LOST.to_owned()));
        assert_eq!(status(cx, &document), (false, format!("failed: {LOST}")));
        assert_eq!(lost.try_recv().ok(), Some(SessionLost(LOST.into())));

        let again = request(cx, &document, BOOKMARK);
        assert_eq!(outcome(cx, again).await, Err(LOST.to_owned()));
        assert!(lost.try_recv().is_err(), "the loss is announced once");
    }

    #[gpui::test]
    async fn a_lost_stream_ends_editing_and_says_why(cx: &mut TestAppContext) {
        let stream = FakeStream::new(Vec::new(), StreamOutcome::Lost(worker_exited()));
        let document = cx.update(|cx| {
            let session = FakeSession::new(Vec::new());
            let session = cx.new(|_| SessionController::new(Some(session)));
            cx.new(|cx| Document::new(testing::demo_program(), session, Some(stream), cx))
        });
        let session = cx.read(|cx| document.read(cx).session().clone());
        let mut lost = cx.events(&session);

        cx.run_until_parked();
        assert_eq!(lost.try_recv().ok(), Some(SessionLost(LOST.into())));
        assert_eq!(status(cx, &document), (false, format!("failed: {LOST}")));

        let saved = request(cx, &document, BOOKMARK);
        assert_eq!(outcome(cx, saved).await, Err(LOST.to_owned()));
    }

    #[gpui::test]
    async fn a_session_lost_while_editing_keeps_the_edit_and_ends_editing(cx: &mut TestAppContext) {
        let document = open(cx, FakeSession::new(Vec::new()));

        let session = cx.read(|cx| document.read(cx).session().clone());
        let mut lost = cx.events(&session);

        let saved = request(cx, &document, BOOKMARK);
        session.update(cx, |session, cx| session.mark_lost(LOST.into(), cx));
        assert!(lost.try_recv().is_err(), "not while the edit is running");
        assert_eq!(outcome(cx, saved).await, Ok(()));

        assert!(cx.read(|cx| document.read(cx).is_bookmarked(Address(0x1004))));
        assert_eq!(status(cx, &document), (false, format!("failed: {LOST}")));
        assert_eq!(lost.try_recv().ok(), Some(SessionLost(LOST.into())));
    }

    #[gpui::test]
    fn an_edit_nobody_waits_for_still_finishes(cx: &mut TestAppContext) {
        let document = open(cx, FakeSession::new(Vec::new()));

        drop(request(cx, &document, BOOKMARK));
        cx.run_until_parked();

        assert!(cx.read(|cx| document.read(cx).is_bookmarked(Address(0x1004))));
        assert_eq!(
            status(cx, &document),
            (true, "edited: Bookmarked 00001004".into())
        );
    }

    #[gpui::test]
    async fn an_edit_requested_during_another_is_turned_away(cx: &mut TestAppContext) {
        let fake = FakeSession::new(Vec::new());
        let asked = fake.asked();
        let document = open(cx, fake);

        let renamed = request(cx, &document, rename("parse"));
        let saved = request(cx, &document, BOOKMARK);
        assert_eq!(
            outcome(cx, saved).await,
            Err("An edit is already in progress.".to_owned())
        );
        assert_eq!(outcome(cx, renamed).await, Ok(()));

        assert_eq!(*asked.lock().unwrap(), [rename("parse")]);
        assert!(!cx.read(|cx| document.read(cx).is_bookmarked(Address(0x1004))));
        assert_eq!(
            status(cx, &document),
            (true, "edited: Renamed helper to parse".into())
        );
    }

    #[test]
    fn renames_report_both_names_and_redecompiled_count() {
        let function = |name: &str, entry| Function {
            name: name.into(),
            entry: Address(entry),
            size: 0,
            instructions: Vec::new(),
            namespace: Vec::new(),
            plate: None,
            signature: None,
            decompilation: None,
        };
        let program = Program {
            name: "demo".into(),
            architecture: "x86:LE:64:default".into(),
            functions: vec![function("main", 0x1000), function("FUN_00001010", 0x1010)],
            bookmarks: Vec::new(),
            references: reve_model::References::default(),
            imports: reve_model::Imports::default(),
            sha256: [0; 32],
            start: None,
            history: Vec::new(),
            strings: Vec::new(),
            call_returns: Vec::new(),
            unbounded_switches: Vec::new(),
        };
        let change = |name: &str, entry| FunctionChange {
            entry: Address(entry),
            name: name.into(),
            signature: None,
            decompilation: Some(Decompilation::Succeeded {
                signature: String::new(),
                lines: Vec::new(),
            }),
        };
        let changes = Changes {
            functions: vec![change("parse", 0x1010), change("main", 0x1000)],
            ..Changes::default()
        };
        let edit = Edit::Rename {
            entry: Address(0x1010),
            name: "parse".into(),
        };
        assert_eq!(
            SessionController::describe_result(&edit, &changes, &program),
            [
                "Renamed FUN_00001010 to parse",
                "Decompiled 2 functions again"
            ]
        );
        let bookmark = Edit::Bookmark {
            address: Address(0x1000),
            on: true,
        };
        assert_eq!(
            SessionController::describe_result(&bookmark, &Changes::default(), &program),
            ["Bookmarked 00001000"]
        );
    }
}
