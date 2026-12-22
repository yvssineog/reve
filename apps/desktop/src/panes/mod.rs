pub mod bookmarks;
pub mod decompile;
pub mod functions;
pub mod listing;
pub mod references;
pub mod symbols;
pub mod table;

use std::ops::Range;

use gpui_kit::component::resizable::{ResizablePanel, resizable_panel};
use gpui_kit::component::scroll::Scrollbar;
use gpui_kit::component::{ActiveTheme as _, StyledExt as _, Theme, h_flex, v_flex};
use gpui_kit::*;

use crate::app::assets::AppAssets;
use crate::app::theme::ThemeColors;

/// The advance of one character of the monospace panes.
pub const CHAR_WIDTH: Pixels = px(7.2);
pub const ROW_HEIGHT: Pixels = px(18.);
pub const GUTTER: Pixels = px(12.);

/// The inset that keeps a row's end clear of the scrollbar drawn over it.
pub fn end_gutter() -> Pixels {
    GUTTER + Scrollbar::width()
}

pub fn pane(
    theme: &Theme,
    glyph: &str,
    hue: Hsla,
    title: &'static str,
    detail: Option<SharedString>,
) -> ResizablePanel {
    resizable_panel().flex_col().child(
        header(theme)
            .child(AppAssets::icon(glyph, px(14.)).text_color(hue))
            .child(title)
            .children(detail.map(|detail| quiet(theme, detail))),
    )
}

pub fn tabbed(theme: &Theme, tabs: impl IntoIterator<Item = Stateful<Div>>) -> ResizablePanel {
    resizable_panel()
        .flex_col()
        .child(header(theme).gap_4().children(tabs))
}

pub fn tab(
    theme: &Theme,
    glyph: &str,
    hue: Hsla,
    title: &'static str,
    detail: Option<SharedString>,
    picked: bool,
) -> Stateful<Div> {
    let tab = h_flex()
        .id(title)
        .debug_selector(|| title.to_owned())
        .h_full()
        .gap_2()
        .child(AppAssets::icon(glyph, px(14.)).text_color(hue))
        .child(div().flex_none().child(title));
    // Only a tab with a detail gives way when the names in it are long.
    let tab = match detail {
        Some(detail) => tab.min_w_0().child(quiet(theme, detail)),
        None => tab.flex_none(),
    };
    if picked {
        tab
    } else {
        tab.opacity(0.5).hover(|tab| tab.opacity(0.8))
    }
}

pub fn note(text: impl Into<SharedString>, cx: &App) -> Div {
    v_flex()
        .size_full()
        .justify_center()
        .px_4()
        .text_xs()
        .text_center()
        .text_color(ThemeColors::of(cx).fg_3)
        .child(text.into())
}

pub fn monospace(cx: &App) -> Div {
    div()
        .font_family(cx.theme().mono_font_family.clone())
        .text_size(px(12.))
        .line_height(ROW_HEIGHT)
}

pub fn pressable(row: Stateful<Div>, marked: bool, colors: &ThemeColors) -> Stateful<Div> {
    if marked {
        row.bg(colors.cursor)
    } else {
        row.hover(|row| row.bg(colors.hover))
    }
}

pub fn visible_range(
    scroll: &UniformListScrollHandle,
    row_height: Pixels,
    total_rows: usize,
) -> Range<usize> {
    let state = scroll.0.borrow();
    let height = (state.base_handle.bounds().size.height / row_height).ceil() as usize;
    let top = (-state.base_handle.offset().y / row_height).max(0.) as usize;
    let pending = state.deferred_scroll_to_item.map(|to| to.item_index);
    let top = match pending {
        Some(to) if !(top..top + height).contains(&to) => to.saturating_sub(height / 2),
        _ => top,
    };
    top.min(total_rows)..(top + height).min(total_rows)
}

fn header(theme: &Theme) -> Div {
    h_flex()
        .h(px(32.))
        .flex_none()
        .px_3()
        .gap_2()
        .text_xs()
        .font_medium()
        .text_color(theme.muted_foreground)
}

fn quiet(theme: &Theme, detail: SharedString) -> Div {
    div()
        .debug_selector(|| detail.to_string())
        .min_w_0()
        .truncate()
        .font_normal()
        .text_color(theme.muted_foreground.opacity(0.7))
        .child(detail)
}
