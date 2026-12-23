use std::time::Duration;

use gpui_kit::component::button::{Button, ButtonCustomVariant, ButtonVariants as _};
use gpui_kit::component::{ActiveTheme as _, Disableable as _, Placement, TitleBar, h_flex};
use gpui_kit::*;

use crate::app::actions::{GoBack, GoForward, GoTo, ToggleAppearance, ToggleBottom, ToggleSidebar};
use crate::app::commands;
use crate::app::theme::key_badge;
use crate::state::Document;
use crate::workspace::binary::Layout;
use crate::workspace::file_menu;

pub const TITLE_BAR_HEIGHT: Pixels = px(42.);
const WINDOW_BUTTONS: Pixels = if cfg!(target_os = "macos") {
    px(78.)
} else {
    px(0.)
};

/// The title bar of every screen: the File menu, with `beside` next to it.
pub fn title_bar(beside: impl IntoIterator<Item = Button>, cx: &App) -> TitleBar {
    TitleBar::new().h(TITLE_BAR_HEIGHT).px_1p5().child(
        h_flex().flex_1().child(
            controls()
                .debug_selector(|| "File".to_owned())
                .ml(WINDOW_BUTTONS)
                .child(file_menu::button(cx))
                .children(beside),
        ),
    )
}

pub fn render(layout: Layout, document: &Document, window: &Window, cx: &App) -> TitleBar {
    let sidebar = button(&ToggleSidebar, layout.sidebar_open(), cx);
    let bottom = button(&ToggleBottom, layout.bottom_open(), cx);
    let appearance = button(&ToggleAppearance, cx.theme().mode.is_dark(), cx);
    let back = button(&GoBack, false, cx).disabled(!document.can_go_back());
    let forward = button(&GoForward, false, cx).disabled(!document.can_go_forward());

    title_bar([sidebar, back, forward], cx)
        .child(controls().child(go_to_button(window, cx)))
        .child(
            h_flex()
                .flex_1()
                .justify_end()
                .child(controls().child(appearance).child(bottom)),
        )
}

fn button(action: &'static dyn Action, on: bool, cx: &App) -> Button {
    let command = commands::of(action);
    let ink = cx.theme().foreground;
    Button::new(command.name())
        .custom(
            ButtonCustomVariant::new(cx)
                .foreground(ink.opacity(0.64))
                .hover(ink.opacity(0.08))
                .active(ink.opacity(0.12)),
        )
        .size_7()
        .p_0()
        .rounded(px(6.))
        .child(command.icon(on, px(18.)))
        .tooltip_with_action(command.label(on), action, None)
        .tooltip_placement(Placement::Bottom)
        .tooltip_show_delay(Duration::from_millis(400))
        .on_click(move |_, window, cx| window.dispatch_action(action.boxed_clone(), cx))
}

fn go_to_button(window: &Window, cx: &App) -> Button {
    let command = commands::of(&GoTo);
    let ink = cx.theme().foreground;
    Button::new(command.name())
        .custom(
            ButtonCustomVariant::new(cx)
                .foreground(ink.opacity(0.56))
                .hover(ink.opacity(0.14))
                .active(ink.opacity(0.18)),
        )
        .bg(ink.opacity(0.1))
        .h_7()
        .w(px(360.).min(window.viewport_size().width * 0.32))
        .p_0()
        .rounded(px(10.))
        .child(
            h_flex()
                .w_full()
                .gap_2()
                .pl(px(9.))
                .pr(px(5.))
                .text_size(px(12.5))
                .child(command.icon(false, px(14.)))
                .child(command.name())
                .child(key_badge(command.key(cx), cx).ml_auto()),
        )
        .on_click(|_, window, cx| window.dispatch_action(GoTo.boxed_clone(), cx))
}

fn controls() -> Div {
    h_flex()
        .gap_1()
        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
}
