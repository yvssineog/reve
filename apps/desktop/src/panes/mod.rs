pub mod bookmarks;
pub mod changes;
pub mod decompile;
pub mod functions;
pub mod listing;
pub mod references;
pub mod strings;
pub mod symbols;
pub mod table;

use std::ops::Range;

use gpui_kit::base::actions::{Cancel, Confirm, SelectLeft, SelectRight};
use gpui_kit::component::resizable::{ResizablePanel, resizable_panel};
use gpui_kit::component::scroll::Scrollbar;
use gpui_kit::component::{ActiveTheme as _, StyledExt as _, Theme, h_flex, v_flex};
use gpui_kit::*;

use crate::app::actions::{Comment, RenameFunction, ShowReferences, ToggleBookmark};
use crate::app::assets::AppAssets;
use crate::app::theme::ThemeColors;

/// Whatever shows rows and takes the keys.
pub const CONTEXT: &str = "Pane";

/// The advance of one character of the monospace panes.
pub const CHAR_WIDTH: Pixels = px(7.2);
pub const ROW_HEIGHT: Pixels = px(18.);
pub const GUTTER: Pixels = px(12.);

/// Moves a pane's selection, down when positive.
#[derive(Clone, Copy, Debug, PartialEq, Action)]
#[action(namespace = reve, no_json)]
pub enum Step {
    Row(isize),
    HalfPage(isize),
    Page(isize),
}

impl Step {
    /// The row this leads to from the `selected` one of `count`. A page is what `scroll` shows.
    pub fn target(
        self,
        selected: Option<usize>,
        count: usize,
        scroll: &UniformListScrollHandle,
        row_height: Pixels,
    ) -> Option<usize> {
        let height = scroll.0.borrow().base_handle.bounds().size.height;
        let page = ((height / row_height) as isize - 1).max(1);
        let by = match self {
            Self::Row(by) => by,
            Self::HalfPage(by) => by * (page / 2).max(1),
            Self::Page(by) => by * page,
        };
        let last = count.checked_sub(1)?;
        Some(match selected {
            Some(ix) => ix.saturating_add_signed(by).min(last),
            None if by < 0 => last,
            None => 0,
        })
    }
}

pub fn init(cx: &mut App) {
    let steps = [
        ("up", Step::Row(-1)),
        ("k", Step::Row(-1)),
        ("down", Step::Row(1)),
        ("j", Step::Row(1)),
        ("ctrl-u", Step::HalfPage(-1)),
        ("ctrl-d", Step::HalfPage(1)),
        ("pageup", Step::Page(-1)),
        ("pagedown", Step::Page(1)),
    ];
    // The tree has arrows of its own, which wrap around.
    for context in ["Pane && !Input", "Pane > Tree"] {
        cx.bind_keys(steps.map(|(keys, step)| KeyBinding::new(keys, step, Some(context))));
    }
    cx.bind_keys([
        KeyBinding::new("left", SelectLeft, Some("Pane && !Input")),
        KeyBinding::new("right", SelectRight, Some("Pane && !Input")),
        KeyBinding::new("enter", Confirm { secondary: false }, Some(CONTEXT)),
        // Only while typing: elsewhere the key belongs to the command that names it.
        KeyBinding::new("escape", Cancel, Some("Pane > Input")),
    ]);
}

/// Moves the cursor to the row picked in `pane` before a command that acts on the cursor runs.
pub fn act_on_pick<P: 'static>(
    pane: Div,
    go_to_pick: impl Fn(&mut P, &mut Context<P>) + Clone + 'static,
    cx: &Context<P>,
) -> Div {
    fn first<P: 'static, A: Action>(
        go_to_pick: impl Fn(&mut P, &mut Context<P>) + 'static,
        cx: &Context<P>,
    ) -> impl Fn(&A, &mut Window, &mut App) + 'static {
        cx.listener(move |pane, _: &A, _, cx| {
            go_to_pick(pane, cx);
            cx.propagate();
        })
    }
    pane.on_action(first::<P, RenameFunction>(go_to_pick.clone(), cx))
        .on_action(first::<P, Comment>(go_to_pick.clone(), cx))
        .on_action(first::<P, ToggleBookmark>(go_to_pick.clone(), cx))
        .on_action(first::<P, ShowReferences>(go_to_pick, cx))
}

/// The inset that keeps a row's end clear of the scrollbar drawn over it.
pub fn end_gutter() -> Pixels {
    GUTTER + Scrollbar::width()
}

pub fn pane(
    glyph: &str,
    hue: Hsla,
    title: &'static str,
    detail: Option<SharedString>,
    focused: bool,
    cx: &App,
) -> ResizablePanel {
    resizable_panel().flex_col().child(
        header(focused, cx)
            .child(AppAssets::icon(glyph, px(14.)).text_color(hue))
            .child(title)
            .children(detail.map(|detail| quiet(cx.theme(), detail))),
    )
}

pub fn tabbed(
    tabs: impl IntoIterator<Item = Stateful<Div>>,
    focused: bool,
    cx: &App,
) -> ResizablePanel {
    resizable_panel()
        .flex_col()
        .child(header(focused, cx).gap_4().children(tabs))
}

pub fn tab(
    glyph: &str,
    hue: Hsla,
    title: &'static str,
    detail: Option<SharedString>,
    picked: bool,
    cx: &App,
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
        Some(detail) => tab.min_w_0().child(quiet(cx.theme(), detail)),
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

/// Text colour for part of a line. A highlight blends over the line's own colour, so a translucent
/// one is drawn opaque and then faded.
pub fn ink(hue: Hsla) -> HighlightStyle {
    HighlightStyle {
        color: Some(Hsla { a: 1., ..hue }),
        fade_out: Some(1. - hue.a),
        ..HighlightStyle::default()
    }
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

/// The title of a pane, marked while the pane has the keys.
fn header(focused: bool, cx: &App) -> Div {
    let theme = cx.theme();
    let ink = if focused {
        theme.foreground
    } else {
        theme.muted_foreground
    };
    let line = || {
        let line = div().absolute().top_0().left_0().w_full().h(px(2.));
        line.bg(ThemeColors::of(cx).mnemonic)
    };
    h_flex()
        .relative()
        .h(px(32.))
        .flex_none()
        .px_3()
        .gap_2()
        .text_xs()
        .font_medium()
        .text_color(ink)
        .children(focused.then(line))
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
