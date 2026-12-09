use gpui_kit::component::input::{InputEvent, InputState};
use gpui_kit::*;
use reve_model::{Address, Edit};

use crate::state::{Document, SessionController, SessionStatus};

pub enum CommentSubmit {
    Busy,
    Unchanged,
    Saving,
    Failed(SharedString),
}

pub enum CommentOutcome {
    Pending,
    Saved,
    Failed,
}

pub struct CommentHooks<V> {
    pub on_blur: fn(&mut V, &mut Window, &mut Context<V>),
    pub on_session: fn(&mut V, Entity<SessionController>, &mut Window, &mut Context<V>),
}

pub struct CommentEditor {
    row: usize,
    address: Address,
    field: Entity<InputState>,
    original: String,
    saving: bool,
    _subscriptions: [Subscription; 2],
}

impl CommentEditor {
    pub fn open<V: 'static>(
        row: usize,
        address: Address,
        existing: Option<&str>,
        session: &Entity<SessionController>,
        hooks: CommentHooks<V>,
        window: &mut Window,
        cx: &mut Context<V>,
    ) -> Self {
        let original = existing.unwrap_or_default().to_owned();
        let field = cx.new(|cx| InputState::new(window, cx).default_value(original.clone()));
        let end = original.len();
        field.update(cx, |field, cx| {
            field.focus(window, cx);
            field.set_selected_range(end..end, cx);
        });
        let on_blur = hooks.on_blur;
        let blur = cx.subscribe_in(&field, window, move |this, _, event, window, cx| {
            if let InputEvent::Blur = event {
                on_blur(this, window, cx);
            }
        });
        let saved = cx.observe_in(session, window, hooks.on_session);
        Self {
            row,
            address,
            field,
            original,
            saving: false,
            _subscriptions: [blur, saved],
        }
    }

    pub fn row(&self) -> usize {
        self.row
    }

    pub fn address(&self) -> Address {
        self.address
    }

    pub fn field(&self) -> &Entity<InputState> {
        &self.field
    }

    pub fn is_saving(&self) -> bool {
        self.saving
    }

    pub fn submit(
        &mut self,
        document: Entity<Document>,
        session: &Entity<SessionController>,
        cx: &mut App,
    ) -> CommentSubmit {
        if self.saving {
            return CommentSubmit::Busy;
        }
        let text = self.field.read(cx).value().trim().to_owned();
        if text == self.original {
            return CommentSubmit::Unchanged;
        }
        let edit = Edit::Comment {
            address: self.address,
            text,
        };
        match session.update(cx, |session, cx| session.edit(edit, document, cx)) {
            Ok(()) => {
                self.saving = true;
                self.field
                    .update(cx, |field, cx| field.set_readonly(true, cx));
                CommentSubmit::Saving
            }
            Err(why) => CommentSubmit::Failed(why),
        }
    }

    pub fn on_session_status(
        &mut self,
        session: &Entity<SessionController>,
        cx: &mut App,
    ) -> CommentOutcome {
        if !self.saving {
            return CommentOutcome::Pending;
        }
        match session.read(cx).status() {
            SessionStatus::Edited(_) => CommentOutcome::Saved,
            SessionStatus::Failed(_) => {
                self.saving = false;
                self.field
                    .update(cx, |field, cx| field.set_readonly(false, cx));
                CommentOutcome::Failed
            }
            SessionStatus::Ready | SessionStatus::Editing(_) => CommentOutcome::Pending,
        }
    }
}
