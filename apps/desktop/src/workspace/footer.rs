use gpui_kit::component::spinner::Spinner;
use gpui_kit::component::{ActiveTheme as _, Sizable as _, h_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::app::theme::ThemeColors;
use crate::state::{Document, SessionStatus};

pub struct StatusBar;

impl StatusBar {
    pub fn render(name: &SharedString, document: &Entity<Document>, cx: &App) -> Div {
        let colors = ThemeColors::of(cx);
        let theme = cx.theme();
        let line = |text: SharedString| div().min_w_0().truncate().child(text);
        let doc = document.read(cx);
        let program = doc.program();

        h_flex()
            .h(px(28.))
            .px_3()
            .gap_4()
            .border_t_1()
            .border_color(theme.border)
            .text_xs()
            .text_color(colors.fg_3)
            .child(line(name.clone()))
            .child(
                div()
                    .flex_none()
                    .font_family(theme.mono_font_family.clone())
                    .child(program.architecture.clone()),
            )
            .child(
                div()
                    .flex_none()
                    .child(format!("{} functions", program.functions.len())),
            )
            .map(|footer| match doc.session().read(cx).status() {
                SessionStatus::Ready => footer,
                SessionStatus::Editing(doing) => footer
                    .child(Spinner::new().with_size(px(12.)).color(colors.fg_3))
                    .child(line(format!("{doing}…").into())),
                SessionStatus::Edited(said) => footer.children(said.iter().cloned().map(line)),
                SessionStatus::Failed(why) => {
                    footer.child(line(why.clone()).text_color(theme.danger))
                }
            })
    }
}
