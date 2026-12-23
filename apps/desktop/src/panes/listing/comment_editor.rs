use gpui_kit::component::input::{InputEvent, InputState};
use gpui_kit::*;
use reve_model::{Address, Edit};

pub struct CommentEditor {
    row: usize,
    address: Address,
    field: Entity<InputState>,
    original: String,
    saving: Option<Task<()>>,
    _blur: Subscription,
}

impl CommentEditor {
    pub fn open<V: 'static>(
        row: usize,
        address: Address,
        existing: Option<&str>,
        on_blur: fn(&mut V, &mut Window, &mut Context<V>),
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
        let blur = cx.subscribe_in(&field, window, move |this, _, event, window, cx| {
            if let InputEvent::Blur = event {
                on_blur(this, window, cx);
            }
        });
        Self {
            row,
            address,
            field,
            original,
            saving: None,
            _blur: blur,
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
        self.saving.is_some()
    }

    /// The edit that saves what was typed, unless it is what was already there.
    pub fn edit(&self, cx: &App) -> Option<Edit> {
        let text = self.field.read(cx).value().trim().to_owned();
        (text != self.original).then_some(Edit::Comment {
            address: self.address,
            text,
        })
    }

    /// Holds the field read-only for as long as `saving` runs.
    pub fn lock(&mut self, saving: Task<()>, cx: &mut App) {
        self.saving = Some(saving);
        self.field
            .update(cx, |field, cx| field.set_readonly(true, cx));
    }

    pub fn unlock(&mut self, cx: &mut App) {
        self.saving = None;
        self.field
            .update(cx, |field, cx| field.set_readonly(false, cx));
    }
}
