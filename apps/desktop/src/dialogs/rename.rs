use std::cell::Cell;

use gpui_kit::base::actions::Confirm;
use gpui_kit::component::dialog::DialogEntrance;
use gpui_kit::component::input::{Input, InputState};
use gpui_kit::component::spinner::Spinner;
use gpui_kit::component::{ActiveTheme as _, Sizable as _, WindowExt as _, h_flex, v_flex};
use gpui_kit::*;
use reve_model::{Address, Edit, VariableChange};

use crate::app::assets::AppAssets;
use crate::app::theme::{ThemeColors, key_badge};
use crate::dialogs::picker::PICKER_GLYPH;
use crate::state::{Document, SessionController};

/// What the text in the dialog is for.
enum Subject {
    Function(Address),
    VariableName { function: Address, variable: String },
    VariableType { function: Address, variable: String },
}

impl Subject {
    fn edit(&self, text: String) -> Edit {
        let (function, change) = match self {
            Self::Function(entry) => {
                return Edit::Rename {
                    entry: *entry,
                    name: text,
                };
            }
            Self::VariableName { function, variable } => {
                let (variable, name) = (variable.clone(), Some(text));
                (
                    function,
                    VariableChange {
                        variable,
                        name,
                        ty: None,
                    },
                )
            }
            Self::VariableType { function, variable } => {
                let (variable, ty) = (variable.clone(), Some(text));
                (
                    function,
                    VariableChange {
                        variable,
                        name: None,
                        ty,
                    },
                )
            }
        };
        Edit::Variables {
            function: *function,
            changes: vec![change],
        }
    }

    fn placeholder(&self) -> String {
        match self {
            Self::Function(entry) => format!("FUN_{:08x}", entry.0),
            Self::VariableName { .. } => "The decompiler's name".into(),
            Self::VariableType { variable, .. } => format!("Type of {variable}, such as char *"),
        }
    }

    fn glyph(&self) -> &'static str {
        match self {
            Self::Function(_) => "function-duotone",
            Self::VariableName { .. } | Self::VariableType { .. } => "brackets-curly-duotone",
        }
    }
}

enum RenameState {
    Typing,
    Renaming { _outcome: Task<()> },
    Refused(SharedString),
}

pub struct RenameDialog {
    field: Entity<InputState>,
    subject: Subject,
    original: String,
    document: Entity<Document>,
    session: Entity<SessionController>,
    state: RenameState,
}

impl RenameDialog {
    pub fn open(document: Entity<Document>, window: &mut Window, cx: &mut App) {
        let function = document.read(cx).named_function();
        let (subject, original) = (Subject::Function(function.entry), function.name.clone());
        Self::show(subject, original, document, window, cx);
    }

    /// Renames the `variable` of `function`.
    pub fn open_name(
        (function, variable): (Address, String),
        document: Entity<Document>,
        window: &mut Window,
        cx: &mut App,
    ) {
        let original = variable.clone();
        let subject = Subject::VariableName { function, variable };
        Self::show(subject, original, document, window, cx);
    }

    /// Changes the type of the `variable` of `function`, now `ty`.
    pub fn open_type(
        (function, variable): (Address, String),
        ty: String,
        document: Entity<Document>,
        window: &mut Window,
        cx: &mut App,
    ) {
        let subject = Subject::VariableType { function, variable };
        Self::show(subject, ty, document, window, cx);
    }

    fn show(
        subject: Subject,
        original: String,
        document: Entity<Document>,
        window: &mut Window,
        cx: &mut App,
    ) {
        let session = document.read(cx).session().clone();
        let field = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(original.clone())
                .placeholder(subject.placeholder())
        });
        let rename = cx.new(|_| RenameDialog {
            field: field.clone(),
            subject,
            original,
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
        if let RenameState::Renaming { .. } = self.state {
            return;
        }
        let text = self.field.read(cx).value().trim().to_owned();
        if text == self.original {
            window.close_dialog(cx);
            return;
        }
        let edit = self.subject.edit(text);
        let document = self.document.clone();
        let renamed = self
            .session
            .update(cx, |session, cx| session.edit(edit, document, cx));
        let outcome = cx.spawn_in(window, async move |this, cx| {
            let outcome = renamed.await;
            this.update_in(cx, |this, window, cx| match outcome {
                Ok(()) => window.close_dialog(cx),
                Err(why) => {
                    this.state = RenameState::Refused(why);
                    cx.notify();
                }
            })
            .ok();
        });
        self.state = RenameState::Renaming { _outcome: outcome };
        cx.notify();
    }
}

impl Render for RenameDialog {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let colors = ThemeColors::of(cx);
        let note = match &self.state {
            RenameState::Typing => None,
            RenameState::Renaming { .. } => Some(
                h_flex()
                    .gap_2()
                    .text_color(colors.fg_3)
                    .child(Spinner::new().with_size(px(12.)).color(colors.fg_3))
                    .child("Decompiling again…"),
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
                        AppAssets::icon(self.subject.glyph(), PICKER_GLYPH)
                            .text_color(colors.symbol),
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

#[cfg(test)]
mod tests {
    use gpui_kit::component::WindowExt as _;
    use gpui_kit::{
        AnyWindowHandle, AppContext as _, Empty, Entity, TestAppContext, WindowOptions,
    };
    use reve_model::{Address, EditError};

    use super::RenameDialog;
    use crate::state::Document;
    use crate::state::testing::{self, FakeSession};

    fn rename_main(
        cx: &mut TestAppContext,
        session: Box<FakeSession>,
        name: &str,
    ) -> (AnyWindowHandle, Entity<Document>) {
        let document = testing::open_editable(cx, testing::demo_program(), session);
        let (window, _) = cx
            .update(|cx| {
                gpui_kit::init(cx);
                gpui_kit::open_window(WindowOptions::default(), cx, |_, cx| cx.new(|_| Empty))
            })
            .unwrap();
        cx.update_window(window, |_, window, cx| {
            RenameDialog::open(document.clone(), window, cx)
        })
        .unwrap();
        cx.run_until_parked();
        cx.simulate_input(window, name);
        cx.simulate_keystrokes(window, "enter");
        cx.run_until_parked();
        (window, document)
    }

    fn open_dialog(cx: &mut TestAppContext, window: AnyWindowHandle) -> bool {
        cx.update_window(window, |_, window, cx| window.has_active_dialog(cx))
            .unwrap()
    }

    #[gpui::test]
    fn a_rename_that_succeeds_closes_the_dialog(cx: &mut TestAppContext) {
        let (window, document) = rename_main(cx, FakeSession::new(Vec::new()), "start");

        assert_eq!(
            cx.read(|cx| document.read(cx).label(Address(0x1000))),
            "start"
        );
        assert!(!open_dialog(cx, window));
    }

    #[gpui::test]
    fn a_refused_rename_keeps_the_dialog_open_for_another_try(cx: &mut TestAppContext) {
        let refusal = EditError::Refused("Function names cannot contain whitespace.".into());
        let (window, document) = rename_main(cx, FakeSession::new(vec![Err(refusal)]), "st art");

        assert_eq!(
            cx.read(|cx| document.read(cx).label(Address(0x1000))),
            "main"
        );
        assert!(open_dialog(cx, window));

        cx.simulate_keystrokes(window, "enter");
        cx.run_until_parked();
        assert_eq!(
            cx.read(|cx| document.read(cx).label(Address(0x1000))),
            "st art"
        );
        assert!(!open_dialog(cx, window));
    }
}
