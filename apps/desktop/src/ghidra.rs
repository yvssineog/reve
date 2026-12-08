use std::mem;
use std::sync::Arc;

use gpui_kit::*;
use reve_model::{
    Address, Changes, Edit, EditError, EngineSession, Program, ProgramStream, ProgramUpdate, Steer,
    Stopper, StreamOutcome,
};

use crate::panes::listing::Listing;

const LOST: &str = "Lost Ghidra; reopen the binary to edit it.";

pub struct Ghidra {
    session: Session,
    status: Status,
}

enum Session {
    Idle(Box<dyn EngineSession>),
    // Out on a background thread making an edit; `lost` once the stream found Ghidra gone.
    Editing {
        stopper: Arc<dyn Stopper>,
        lost: bool,
    },
    Gone,
}

// Closing the binary or its window drops this. An idle session closes on its own as it drops,
// but one out making an edit would wait on Ghidra for as long as Ghidra takes.
impl Drop for Ghidra {
    fn drop(&mut self) {
        self.close();
    }
}

// What Ghidra is doing, as the footer says it.
pub enum Status {
    Ready,
    // The edit it is making.
    Editing(SharedString),
    // What the last edit did, a field each.
    Edited(Vec<SharedString>),
    // Why the last edit didn't happen, or why none can.
    Failed(SharedString),
}

impl Ghidra {
    pub fn new(session: Option<Box<dyn EngineSession>>) -> Self {
        Self {
            session: session.map_or(Session::Gone, Session::Idle),
            status: Status::Ready,
        }
    }

    pub fn status(&self) -> &Status {
        &self.status
    }

    // Closes the binary's session now, so the next open of the same binary finds it free. One
    // out making an edit is stopped and goes once that edit gives it back.
    pub fn close(&mut self) {
        match mem::replace(&mut self.session, Session::Gone) {
            Session::Idle(session) => {
                let _ = session.close();
            }
            Session::Editing { stopper, .. } => stopper.stop(),
            Session::Gone => {}
        }
    }

    // Whether the engine can take an edit now: it has opened the binary and isn't making another.
    pub fn ready(&self) -> bool {
        matches!(self.session, Session::Idle(_))
    }

    pub fn stream(
        &mut self,
        updates: Box<dyn ProgramStream>,
        listing: WeakEntity<Listing>,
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
                        listing
                            .update(cx, |listing, cx| listing.replace(*program, cx))
                            .ok();
                    }
                    ProgramUpdate::Decompiled(batch) => {
                        listing
                            .update(cx, |listing, cx| listing.fill(batch, cx))
                            .ok();
                    }
                }
            }
            listing.update(cx, |listing, cx| listing.streamed(cx)).ok();
            if let Some(StreamOutcome::Lost(why)) = updates.outcome() {
                eprintln!("decompiling in Ghidra: {why}");
                this.update(cx, |this, cx| this.lost(cx)).ok();
            }
        })
        .detach();
        steer
    }

    fn lost(&mut self, cx: &mut Context<Self>) {
        match &mut self.session {
            Session::Idle(_) => {
                self.session = Session::Gone;
                self.status = Status::Failed(LOST.into());
                cx.notify();
            }
            Session::Editing { lost, .. } => *lost = true,
            Session::Gone => {}
        }
    }

    // Has Ghidra make `edit` off the main thread, then shows what it changed in `listing`. Fails
    // at once, saying why, while Ghidra is busy or gone; otherwise the status says how
    // it went. Reads nothing from `listing` yet, so the listing can ask for edits itself.
    pub fn edit(
        &mut self,
        edit: Edit,
        listing: Entity<Listing>,
        cx: &mut Context<Self>,
    ) -> Result<(), SharedString> {
        let mut session = match mem::replace(&mut self.session, Session::Gone) {
            Session::Idle(session) => session,
            session => {
                self.session = session;
                return Err(match &self.status {
                    Status::Editing(_) => "Ghidra is still making the last edit.".into(),
                    Status::Failed(why) => why.clone(),
                    Status::Ready | Status::Edited(_) => "Ghidra can't make edits.".into(),
                });
            }
        };
        self.status = Status::Editing(doing(&edit));
        self.session = Session::Editing {
            stopper: session.stopper(),
            lost: false,
        };
        cx.notify();
        // Weak, so closing the binary drops the listing and this, which stops Ghidra.
        let listing = listing.downgrade();
        let made = cx.background_spawn(async move {
            let changes = session.edit(&edit);
            (session, edit, changes)
        });
        cx.spawn(async move |this, cx| {
            let (session, edit, changes) = made.await;
            this.update(cx, |this, cx| {
                this.made(session, &edit, changes, &listing, cx)
            })
            .ok();
        })
        .detach();
        Ok(())
    }

    // Takes the session back and shows what the edit changed, or why it didn't. A lost
    // connection drops the session, which closes Ghidra.
    fn made(
        &mut self,
        session: Box<dyn EngineSession>,
        edit: &Edit,
        changes: Result<Changes, EditError>,
        listing: &WeakEntity<Listing>,
        cx: &mut Context<Self>,
    ) {
        let Session::Editing { lost, .. } = self.session else {
            return;
        };
        let made = changes.map(|changes| {
            listing
                .update(cx, |listing, cx| {
                    let said = said(edit, &changes, listing.program());
                    listing.apply(&changes, cx);
                    said
                })
                .unwrap_or_default()
        });
        (self.session, self.status) = match made {
            _ if lost => (Session::Gone, Status::Failed(LOST.into())),
            Ok(said) => (Session::Idle(session), Status::Edited(said)),
            Err(EditError::Refused(why)) => (Session::Idle(session), Status::Failed(why.into())),
            Err(error) => {
                eprintln!("editing in Ghidra: {error}");
                (Session::Gone, Status::Failed(LOST.into()))
            }
        };
        cx.notify();
    }
}

// The name of the function at `entry`.
fn name(program: &Program, entry: Address) -> &str {
    program
        .functions
        .binary_search_by_key(&entry, |function| function.entry)
        .map_or("", |ix| &program.functions[ix].name)
}

// What making `edit` reads as.
fn doing(edit: &Edit) -> SharedString {
    match edit {
        Edit::Rename { name, .. } if name.is_empty() => "Giving back Ghidra's name".into(),
        Edit::Rename { name, .. } => format!("Renaming to {name}").into(),
        Edit::Comment { .. } => "Saving the comment".into(),
        Edit::Bookmark { .. } => "Saving the bookmark".into(),
    }
}

// What `edit` did to `program`, read before its changes go in: the edit, then how many
// functions Ghidra decompiled again.
fn said(edit: &Edit, changes: &Changes, program: &Program) -> Vec<SharedString> {
    let mut said: Vec<SharedString> = match edit {
        Edit::Rename { entry, .. } => {
            let now = changes
                .functions
                .iter()
                .find(|change| change.entry == *entry);
            let now = now.map_or("", |change| &change.name);
            vec![format!("Renamed {} to {now}", name(program, *entry)).into()]
        }
        Edit::Comment { address, text } if text.is_empty() => {
            vec![format!("Removed the comment at {:08x}", address.0).into()]
        }
        Edit::Comment { address, .. } => {
            vec![format!("Saved the comment at {:08x}", address.0).into()]
        }
        Edit::Bookmark { address, on: true } => {
            vec![format!("Bookmarked {:08x}", address.0).into()]
        }
        Edit::Bookmark { address, on: false } => {
            vec![format!("Removed the bookmark at {:08x}", address.0).into()]
        }
    };
    let decompiled = changes
        .functions
        .iter()
        .filter(|change| change.decompilation.is_some())
        .count();
    match decompiled {
        0 => {}
        1 => said.push("Decompiled 1 function again".into()),
        n => said.push(format!("Decompiled {n} functions again").into()),
    }
    said
}

#[cfg(test)]
mod tests {
    use reve_model::{Address, Changes, Decompilation, Edit, Function, FunctionChange, Program};

    use super::said;

    #[test]
    fn renames_say_both_names_and_how_much_was_decompiled_again() {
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
            format: "ELF".into(),
            architecture: "x86:LE:64:default".into(),
            address_size_bits: 64,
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
            decompilation: Some(Decompilation::default()),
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
            said(&edit, &changes, &program),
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
            said(&bookmark, &Changes::default(), &program),
            ["Bookmarked 00001000"]
        );
    }
}
