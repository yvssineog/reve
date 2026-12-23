use std::cell::Cell as Shared;
use std::ops::Range;
use std::rc::Rc;

use gpui_kit::base::actions::Confirm;
use gpui_kit::component::input::Copy;
use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::component::{h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use reve_model::Address;

use crate::app::actions::{CopyAddress, GoToListing};
use crate::app::theme::ThemeColors;
use crate::panes::{self, CHAR_WIDTH, GUTTER, Step};
use crate::state::Document;

const ROW_HEIGHT: Pixels = px(22.);

#[derive(Clone, Copy)]
pub struct Column {
    title: &'static str,
    width: Option<Pixels>,
    right: bool,
}

impl Column {
    /// A column without a width takes the room the others leave.
    pub fn new(title: &'static str, width: impl Into<Option<Pixels>>) -> Self {
        Self {
            title,
            width: width.into(),
            right: false,
        }
    }

    /// A column as wide as `count` characters and the gap after them.
    pub fn chars(title: &'static str, count: usize) -> Self {
        Self::new(title, CHAR_WIDTH * (count + 2) as f32)
    }

    pub fn right(self) -> Self {
        Self {
            right: true,
            ..self
        }
    }

    fn fit(self, cell: Div) -> Div {
        let cell = match self.width {
            Some(width) => cell.flex_none().w(width),
            None => cell.flex_1().min_w_0(),
        };
        if self.right { cell.text_right() } else { cell }
    }
}

pub struct Cell {
    text: SharedString,
    hue: Hsla,
    lead: Option<(usize, Hsla)>,
}

impl Cell {
    pub fn new(text: impl Into<SharedString>, hue: Hsla) -> Self {
        Self {
            text: text.into(),
            hue,
            lead: None,
        }
    }

    /// Another colour for the first `len` bytes.
    pub fn lead(self, len: usize, hue: Hsla) -> Self {
        Self {
            lead: Some((len, hue)),
            ..self
        }
    }

    fn render(self) -> Div {
        let lead = self.lead.map(|(len, hue)| (0..len, hue.into()));
        div()
            .truncate()
            .text_color(self.hue)
            .child(StyledText::new(self.text).with_highlights(lead))
    }
}

/// One cell for each column, and the address that pressing the row goes to.
pub struct Row {
    pub cells: [Cell; 4],
    pub to: Option<Address>,
}

pub struct Table {
    document: Entity<Document>,
    focus: FocusHandle,
    /// The row picked by key, and the cursor at that time. Once that moves, its own row counts.
    picked: Rc<Shared<Option<(Address, usize)>>>,
    scroll: UniformListScrollHandle,
}

impl Table {
    pub fn new(document: Entity<Document>, cx: &App) -> Self {
        Self {
            document,
            focus: cx.focus_handle(),
            picked: Rc::default(),
            scroll: UniformListScrollHandle::new(),
        }
    }

    pub fn scroll(&self) -> &UniformListScrollHandle {
        &self.scroll
    }

    pub fn visible_rows(&self, count: usize) -> Range<usize> {
        panes::visible_range(&self.scroll, ROW_HEIGHT, count)
    }

    /// Picks a row before any key does, so that `enter` goes there.
    pub fn pick(&self, ix: usize, cx: &App) {
        self.picked
            .set(Some((self.document.read(cx).address(), ix)));
    }

    /// The row picked by key or press, while the cursor is where that left it.
    pub fn picked(&self, cx: &App) -> Option<usize> {
        let cursor = self.document.read(cx).address();
        let picked = self.picked.get().filter(|(at, _)| *at == cursor);
        picked.map(|(_, ix)| ix)
    }

    /// What a pane without rows shows, still with the keys.
    pub fn note(&self, text: String, cx: &App) -> Div {
        self.frame().child(panes::note(text, cx))
    }

    pub fn render<P: 'static>(
        &self,
        columns: [Column; 4],
        count: usize,
        cursor_row: Option<usize>,
        row: fn(&P, usize, &Document, &ThemeColors) -> Row,
        window: &Window,
        cx: &Context<P>,
    ) -> Div {
        let cursor = self.document.read(cx).address();
        let selected = {
            let picked = self.picked.clone();
            move || match picked.get() {
                Some((at, ix)) if at == cursor && ix < count => Some(ix),
                _ => cursor_row,
            }
        };
        let marked = if self.focus.is_focused(window) {
            selected()
        } else {
            cursor_row
        };
        let colors = ThemeColors::of(cx);
        let headings = columns.map(|column| {
            let heading = column.fit(div().child(column.title));
            heading.debug_selector(|| column.title.to_owned())
        });
        let (document, picked) = (self.document.clone(), self.picked.clone());
        let rows = cx.processor(move |pane, range: Range<usize>, _, cx| {
            let colors = ThemeColors::of(cx);
            let doc = document.read(cx);
            range
                .map(|ix| {
                    let Row { cells, to } = row(pane, ix, doc, &colors);
                    let cells = columns.iter().zip(cells).map(|(column, cell)| {
                        let cell = column.fit(cell.render());
                        cell.debug_selector(|| format!("{} {ix}", column.title))
                    });
                    let line = line(cells).id(ix).h(ROW_HEIGHT);
                    let marked = marked == Some(ix);
                    let Some(to) = to else {
                        return line.when(marked, |line| line.bg(colors.cursor));
                    };
                    let (document, picked) = (document.clone(), picked.clone());
                    panes::pressable(line, marked, &colors).on_mouse_down(
                        MouseButton::Left,
                        move |_, window, cx| {
                            // The cursor stays where it is for an address outside the code.
                            let is_code = document.read(cx).at(to).is_some();
                            picked.set(Some((if is_code { to } else { cursor }, ix)));
                            document.update(cx, |doc, cx| doc.go_to(to, cx));
                            window.refresh();
                        },
                    )
                })
                .collect()
        });
        let selected_row = {
            let (document, selected) = (self.document.clone(), selected.clone());
            move |pane: &P, cx: &App| {
                let ix = selected()?;
                let row = row(pane, ix, document.read(cx), &ThemeColors::of(cx));
                Some((ix, row))
            }
        };
        let copy = {
            let selected_row = selected_row.clone();
            cx.listener(move |pane, _: &Copy, _, cx| {
                if let Some((_, row)) = selected_row(pane, cx) {
                    let cells = row.cells.each_ref().map(|cell| cell.text.as_ref());
                    cx.write_to_clipboard(ClipboardItem::new_string(cells.join("\t")));
                }
            })
        };
        let copy_address = {
            let (document, selected_row) = (self.document.clone(), selected_row.clone());
            cx.listener(move |pane, _: &CopyAddress, _, cx| {
                match selected_row(pane, cx).and_then(|(_, row)| row.to) {
                    Some(to) => {
                        let address = document.read(cx).hex(to);
                        cx.write_to_clipboard(ClipboardItem::new_string(address));
                    }
                    None => cx.propagate(),
                }
            })
        };
        let jump = {
            let (document, picked) = (self.document.clone(), self.picked.clone());
            move |pane: &P, cx: &mut Context<P>| {
                let Some((ix, Row { to: Some(to), .. })) = selected_row(pane, cx) else {
                    return false;
                };
                picked.set(Some((to, ix)));
                document.update(cx, |doc, cx| doc.go_to(to, cx));
                true
            }
        };
        let confirm = {
            let jump = jump.clone();
            cx.listener(move |pane, _: &Confirm, window, cx| {
                if jump(pane, cx) {
                    window.dispatch_action(GoToListing.boxed_clone(), cx);
                }
            })
        };
        let go_to_pick = {
            let picked = self.picked.clone();
            move |pane: &mut P, cx: &mut Context<P>| {
                if picked.get().is_some_and(|(at, _)| at == cursor) {
                    jump(pane, cx);
                }
            }
        };
        let step = {
            let (picked, scroll) = (self.picked.clone(), self.scroll.clone());
            cx.listener(move |_, step: &Step, _, cx| {
                if let Some(ix) = step.target(selected(), count, &scroll, ROW_HEIGHT) {
                    picked.set(Some((cursor, ix)));
                    scroll.scroll_to_item(ix, ScrollStrategy::Nearest);
                    cx.notify();
                }
            })
        };
        let list = uniform_list("rows", count, rows)
            .track_scroll(&self.scroll)
            .size_full()
            .pb_10();
        panes::act_on_pick(self.frame(), go_to_pick, cx)
            .on_action(copy)
            .on_action(copy_address)
            .on_action(confirm)
            .on_action(step)
            .child(
                line(headings)
                    .flex_none()
                    .h(px(24.))
                    .border_b_1()
                    .border_color(colors.hairline)
                    .text_size(px(11.5))
                    .text_color(colors.fg_3),
            )
            .child(
                panes::monospace(cx)
                    .flex_1()
                    .min_h_0()
                    .text_color(colors.fg)
                    .child(list)
                    .vertical_scrollbar(&self.scroll),
            )
    }

    fn frame(&self) -> Div {
        v_flex()
            .size_full()
            .key_context(panes::CONTEXT)
            .track_focus(&self.focus)
    }
}

impl Focusable for Table {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus.clone()
    }
}

fn line(cells: impl IntoIterator<Item = Div>) -> Div {
    h_flex()
        .w_full()
        .pl(GUTTER)
        .pr(panes::end_gutter())
        .gap_4()
        .children(cells)
}
