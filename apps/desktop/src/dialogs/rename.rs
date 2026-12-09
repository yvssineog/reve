use std::cell::Cell;

use gpui_kit::base::actions::Confirm;
use gpui_kit::component::dialog::DialogEntrance;
use gpui_kit::component::input::{Input, InputState};
use gpui_kit::component::spinner::Spinner;
use gpui_kit::component::{ActiveTheme as _, Sizable as _, WindowExt as _, h_flex, v_flex};
use gpui_kit::*;
use reve_model::{Address, Edit};

use crate::app::assets::AppAssets;
use crate::app::theme::{ThemeColors, key_badge};
use crate::dialogs::picker::PICKER_GLYPH;
use crate::state::{Document, SessionController, SessionStatus};

enum RenameState {
    Typing,
    Renaming,
    Refused(SharedString),
}

pub struct RenameDialog {
    field: Entity<InputState>,
    entry: Address,
    original_name: String,
    document: Entity<Document>,
    session: Entity<SessionController>,
    state: RenameState,
    _session: Subscription,
}

impl RenameDialog {
    pub fn open(
        document: Entity<Document>,
        session: Entity<SessionController>,
        window: &mut Window,
        cx: &mut App,
    ) {
        let (entry, original_name) = {
            let function = document.read(cx).named_function();
            (function.entry, function.name.clone())
        };
        let field = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(original_name.clone())
                .placeholder(format!("FUN_{:08x}", entry.0))
        });
        let rename = cx.new(|cx| RenameDialog {
            _session: cx.observe_in(&session, window, Self::on_session_update),
            field: field.clone(),
            entry,
            original_name,
            document,
            session,
            state: RenameState::Typing,
        });
        let opening = Cell::new(true);
        window.open_dialog(cx, move |dialog, window, cx| {
            if opening.replace(false) {
                field.update(cx, |field, cx| {
                    field.focus(window, cx);
                    field.select_all(window, cx);
                });
            }
            dialog
                .w(px(480.))
                .margin_top(px(72.))
                .p_0()
                .min_h_0()
                .rounded(px(12.))
                .close_button(false)
                .entrance(DialogEntrance::None)
                .child(rename.clone())
        });
    }

    fn submit(&mut self, _: &Confirm, window: &mut Window, cx: &mut Context<Self>) {
        if let RenameState::Renaming = self.state {
            return;
        }
        let name = self.field.read(cx).value().trim().to_owned();
        if name == self.original_name {
            window.close_dialog(cx);
            return;
        }
        let edit = Edit::Rename {
            entry: self.entry,
            name,
        };
        let document = self.document.clone();
        self.state = match self
            .session
            .update(cx, |session, cx| session.edit(edit, document, cx))
        {
            Ok(()) => RenameState::Renaming,
            Err(why) => RenameState::Refused(why),
        };
        cx.notify();
    }

    fn on_session_update(
        &mut self,
        session: Entity<SessionController>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !matches!(self.state, RenameState::Renaming) {
            return;
        }
        match session.read(cx).status() {
            SessionStatus::Edited(_) => window.close_dialog(cx),
            SessionStatus::Failed(why) => {
                self.state = RenameState::Refused(why.clone());
                cx.notify();
            }
            SessionStatus::Ready | SessionStatus::Editing(_) => {}
        }
    }
}

impl Render for RenameDialog {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let colors = ThemeColors::of(cx);
        let note = match &self.state {
            RenameState::Typing => None,
            RenameState::Renaming => Some(
                h_flex()
                    .gap_2()
                    .text_color(colors.fg_3)
                    .child(Spinner::new().with_size(px(12.)).color(colors.fg_3))
                    .child("Renaming and re-decompiling callers…"),
            ),
            RenameState::Refused(why) => {
                Some(h_flex().text_color(cx.theme().danger).child(why.clone()))
            }
        };
        v_flex()
            .on_action(cx.listener(Self::submit))
            .child(
                h_flex()
                    .h(px(44.))
                    .px(px(16.))
                    .gap(px(10.))
                    .child(
                        AppAssets::icon("function-duotone", PICKER_GLYPH).text_color(colors.symbol),
                    )
                    .child(
                        div().flex_1().min_w_0().child(
                            Input::new(&self.field)
                                .appearance(false)
                                .p_0()
                                .text_size(px(14.)),
                        ),
                    )
                    .child(key_badge("Esc", cx)),
            )
            .children(note.map(|note| {
                note.min_h(px(36.))
                    .px(px(16.))
                    .py(px(8.))
                    .border_t_1()
                    .border_color(colors.hairline)
                    .text_size(px(12.))
            }))
    }
}
