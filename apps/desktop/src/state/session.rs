use std::mem;
use std::sync::Arc;

use gpui_kit::*;
use reve_model::{
    Address, Changes, Edit, EditError, EngineSession, Program, ProgramStream, ProgramUpdate, Steer,
    Stopper, StreamOutcome,
};

use crate::state::Document;

const SESSION_LOST: &str = "Engine session lost; reopen the binary to edit it.";

enum SessionState {
    Idle(Box<dyn EngineSession>),
    Editing {
        stopper: Arc<dyn Stopper>,
        lost: bool,
    },
    Gone,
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
            state: session.map_or(SessionState::Gone, SessionState::Idle),
            status: SessionStatus::Ready,
        }
    }

    pub fn status(&self) -> &SessionStatus {
        &self.status
    }

    pub fn is_ready(&self) -> bool {
        matches!(self.state, SessionState::Idle(_))
    }

    pub fn close(&mut self) {
        match mem::replace(&mut self.state, SessionState::Gone) {
            SessionState::Idle(session) => {
                let _ = session.close();
            }
            SessionState::Editing { stopper, .. } => stopper.stop(),
            SessionState::Gone => {}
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
                    let item = updates.next_update();
                    (updates, item)
                });
                let item;
                (updates, item) = next.await;
                let Some(item) = item else {
                    break;
                };
                match item {
                    ProgramUpdate::Program(program) => {
                        document
                            .update(cx, |doc, cx| doc.replace(*program, cx))
                            .ok();
                    }
                    ProgramUpdate::Decompiled(batch) => {
                        document.update(cx, |doc, cx| doc.fill(batch, cx)).ok();
                    }
                }
            }
            document.update(cx, |doc, cx| doc.finish_stream(cx)).ok();
            if let Some(StreamOutcome::Lost(why)) = updates.outcome() {
                eprintln!("decompiling: {why}");
                this.update(cx, |this, cx| this.mark_lost(cx)).ok();
            }
        })
        .detach();
        steer
    }

    pub fn edit(
        &mut self,
        edit: Edit,
        document: Entity<Document>,
        cx: &mut Context<Self>,
    ) -> Result<(), SharedString> {
        let mut session = match mem::replace(&mut self.state, SessionState::Gone) {
            SessionState::Idle(session) => session,
            state => {
                self.state = state;
                return Err(match &self.status {
                    SessionStatus::Editing(_) => "An edit is already in progress.".into(),
                    SessionStatus::Failed(why) => why.clone(),
                    SessionStatus::Ready | SessionStatus::Edited(_) => {
                        "Engine session is not available for edits.".into()
                    }
                });
            }
        };
        self.status = SessionStatus::Editing(Self::describe_pending(&edit));
        self.state = SessionState::Editing {
            stopper: session.stopper(),
            lost: false,
        };
        cx.notify();

        let document = document.downgrade();
        let made = cx.background_spawn(async move {
            let changes = session.edit(&edit);
            (session, edit, changes)
        });
        cx.spawn(async move |this, cx| {
            let (session, edit, changes) = made.await;
            this.update(cx, |this, cx| {
                this.finish_edit(session, &edit, changes, &document, cx)
            })
            .ok();
        })
        .detach();
        Ok(())
    }

    fn mark_lost(&mut self, cx: &mut Context<Self>) {
        match &mut self.state {
            SessionState::Idle(_) => {
                self.state = SessionState::Gone;
                self.status = SessionStatus::Failed(SESSION_LOST.into());
                cx.notify();
            }
            SessionState::Editing { lost, .. } => *lost = true,
            SessionState::Gone => {}
        }
    }

    fn finish_edit(
        &mut self,
        session: Box<dyn EngineSession>,
        edit: &Edit,
        changes: Result<Changes, EditError>,
        document: &WeakEntity<Document>,
        cx: &mut Context<Self>,
    ) {
        let SessionState::Editing { lost, .. } = self.state else {
            return;
        };
        let summary = changes.map(|changes| {
            document
                .update(cx, |doc, cx| {
                    let summary = Self::describe_result(edit, &changes, doc.program());
                    doc.apply(&changes, cx);
                    summary
                })
                .unwrap_or_default()
        });
        (self.state, self.status) = match summary {
            _ if lost => (
                SessionState::Gone,
                SessionStatus::Failed(SESSION_LOST.into()),
            ),
            Ok(lines) => (SessionState::Idle(session), SessionStatus::Edited(lines)),
            Err(EditError::Refused(why)) => (
                SessionState::Idle(session),
                SessionStatus::Failed(why.into()),
            ),
            Err(error) => {
                eprintln!("editing: {error}");
                (
                    SessionState::Gone,
                    SessionStatus::Failed(SESSION_LOST.into()),
                )
            }
        };
        cx.notify();
    }

    fn function_name(program: &Program, entry: Address) -> &str {
        program
            .functions
            .binary_search_by_key(&entry, |function| function.entry)
            .map_or("", |ix| &program.functions[ix].name)
    }

    fn describe_pending(edit: &Edit) -> SharedString {
        match edit {
            Edit::Rename { name, .. } if name.is_empty() => "Restoring default name".into(),
            Edit::Rename { name, .. } => format!("Renaming to {name}").into(),
            Edit::Comment { .. } => "Saving comment".into(),
            Edit::Bookmark { .. } => "Saving bookmark".into(),
        }
    }

    fn describe_result(edit: &Edit, changes: &Changes, program: &Program) -> Vec<SharedString> {
        let mut lines: Vec<SharedString> = match edit {
            Edit::Rename { entry, .. } => {
                let now = changes
                    .functions
                    .iter()
                    .find(|change| change.entry == *entry)
                    .map_or("", |change| &change.name);
                vec![format!("Renamed {} to {now}", Self::function_name(program, *entry)).into()]
            }
            Edit::Comment { address, text } if text.is_empty() => {
                vec![format!("Removed comment at {:08x}", address.0).into()]
            }
            Edit::Comment { address, .. } => {
                vec![format!("Saved comment at {:08x}", address.0).into()]
            }
            Edit::Bookmark { address, on: true } => {
                vec![format!("Bookmarked {:08x}", address.0).into()]
            }
            Edit::Bookmark { address, on: false } => {
                vec![format!("Removed bookmark at {:08x}", address.0).into()]
            }
        };
        let decompiled = changes
            .functions
            .iter()
            .filter(|change| change.decompilation.is_some())
            .count();
        match decompiled {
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

#[cfg(test)]
mod tests {
    use reve_model::{Address, Changes, Decompilation, Edit, Function, FunctionChange, Program};

    use super::SessionController;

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
        };
        let change = |name: &str, entry| FunctionChange {
            entry: Address(entry),
            name: name.into(),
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
