use std::f32::consts::FRAC_PI_2;
use std::time::Duration;

use gpui_kit::component::button::{Button, ButtonCustomVariant, ButtonVariants as _};
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, Icon, Placement, TitleBar, h_flex, oklch,
};
use gpui_kit::*;

use crate::app::actions::{GoBack, GoForward, GoTo, ToggleAppearance, ToggleBottom, ToggleSidebar};
use crate::app::assets::AppAssets;
use crate::app::theme::key_badge;
use crate::state::Document;
use crate::workspace::binary::Layout;
use crate::workspace::file_menu::{FileMenu, TITLE_BAR_HEIGHT};

const GLYPH_SIZE: Pixels = px(18.);

pub fn render(layout: Layout, document: &Document, window: &Window, cx: &App) -> TitleBar {
    let dark = cx.theme().mode.is_dark();
    let (sidebar_open, bottom_open) = (layout.sidebar_open(), layout.bottom_open());
    let sidebar = command(
        tool("sidebar", sidebar_glyph(sidebar_open, GLYPH_SIZE), cx),
        sidebar_label(sidebar_open),
        ToggleSidebar,
    );
    let bottom = command(
        tool("bottom", bottom_glyph(bottom_open, GLYPH_SIZE), cx),
        bottom_label(bottom_open),
        ToggleBottom,
    );
    let appearance = command(
        tool("appearance", appearance_glyph(dark, GLYPH_SIZE), cx),
        appearance_label(dark),
        ToggleAppearance,
    );
    let back = command(
        tool("back", AppAssets::icon("caret-left", GLYPH_SIZE), cx),
        "Back",
        GoBack,
    )
    .disabled(!document.can_go_back());
    let forward = command(
        tool("forward", AppAssets::icon("caret-right", GLYPH_SIZE), cx),
        "Forward",
        GoForward,
    )
    .disabled(!document.can_go_forward());

    TitleBar::new()
        .h(TITLE_BAR_HEIGHT)
        .px_1p5()
        .child(
            h_flex().flex_1().child(
                controls()
                    .ml(FileMenu::left_inset())
                    .child(FileMenu::button(cx))
                    .child(sidebar)
                    .child(back)
                    .child(forward),
            ),
        )
        .child(controls().child(go_to_button(window, cx)))
        .child(
            h_flex()
                .flex_1()
                .justify_end()
                .child(controls().child(appearance).child(bottom)),
        )
}

pub fn sidebar_label(open: bool) -> &'static str {
    if open {
        "Hide Project and Symbol Tree"
    } else {
        "Show Project and Symbol Tree"
    }
}

pub fn bottom_label(open: bool) -> &'static str {
    if open { "Hide windows" } else { "Show windows" }
}

pub fn appearance_label(dark: bool) -> &'static str {
    if dark {
        "Switch to light mode"
    } else {
        "Switch to dark mode"
    }
}

pub fn sidebar_glyph(open: bool, size: Pixels) -> Icon {
    AppAssets::icon(if open { "panel-open" } else { "panel-closed" }, size)
}

pub fn bottom_glyph(open: bool, size: Pixels) -> Icon {
    sidebar_glyph(open, size).rotate(radians(-FRAC_PI_2))
}

pub fn appearance_glyph(dark: bool, size: Pixels) -> Icon {
    let (glyph, hue) = if dark {
        ("moon-duotone", oklch(0.86, 0.15, 88.))
    } else {
        ("sun-duotone", oklch(0.56, 0.17, 298.4))
    };
    AppAssets::icon(glyph, size).text_color(hue)
}

fn tool(id: &'static str, icon: impl IntoElement, cx: &App) -> Button {
    let ink = cx.theme().foreground;
    Button::new(id)
        .custom(
            ButtonCustomVariant::new(cx)
                .foreground(ink.opacity(0.64))
                .hover(ink.opacity(0.08))
                .active(ink.opacity(0.12)),
        )
        .size_7()
        .p_0()
        .rounded(px(6.))
        .child(icon)
}

fn command(button: Button, label: &'static str, action: impl Action + Clone) -> Button {
    button
        .tooltip_with_action(label, &action, None)
        .tooltip_placement(Placement::Bottom)
        .tooltip_show_delay(Duration::from_millis(400))
        .on_click(move |_, window, cx| window.dispatch_action(action.boxed_clone(), cx))
}

fn go_to_button(window: &Window, cx: &App) -> Button {
    let ink = cx.theme().foreground;
    Button::new("go-to")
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
                .child(AppAssets::icon("magnifying-glass-bold", px(14.)))
                .child("Go to address or symbol")
                .child(key_badge("G", cx).ml_auto()),
        )
        .on_click(|_, window, cx| window.dispatch_action(GoTo.boxed_clone(), cx))
}

fn controls() -> Div {
    h_flex()
        .gap_1()
        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
}
