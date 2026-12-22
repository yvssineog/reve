use std::ops::Range;

use gpui_kit::component::input::Copy;
use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::component::{h_flex, v_flex};
use gpui_kit::*;
use reve_model::Address;

use crate::app::actions::CopyAddress;
use crate::app::theme::ThemeColors;
use crate::panes::{self, CHAR_WIDTH, GUTTER};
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
    scroll: UniformListScrollHandle,
}

impl Table {
    pub fn new(document: Entity<Document>, cx: &App) -> Self {
        Self {
            document,
            focus: cx.focus_handle(),
            scroll: UniformListScrollHandle::new(),
        }
    }

    pub fn scroll(&self) -> &UniformListScrollHandle {
        &self.scroll
    }

    pub fn visible_rows(&self, count: usize) -> Range<usize> {
        panes::visible_range(&self.scroll, ROW_HEIGHT, count)
    }

    /// `selected` is the row the cursor is on.
    pub fn render<P: 'static>(
        &self,
        columns: [Column; 4],
        count: usize,
        selected: Option<usize>,
        row: fn(&P, usize, &Document, &ThemeColors) -> Row,
        cx: &Context<P>,
    ) -> Div {
        let colors = ThemeColors::of(cx);
        let headings = columns.map(|column| {
            let heading = column.fit(div().child(column.title));
            heading.debug_selector(|| column.title.to_owned())
        });
        let document = self.document.clone();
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
                    let Some(to) = to else { return line };
                    let document = document.clone();
                    panes::pressable(line, selected == Some(ix), &colors)
                        .on_mouse_down(MouseButton::Left, move |_, _, cx| {
                            document.update(cx, |doc, cx| doc.go_to(to, cx))
                        })
                })
                .collect()
        });
        let selected_row = move |pane: &P, doc: &Document, cx: &App| {
            Some(row(pane, selected?, doc, &ThemeColors::of(cx)))
        };
        let copy = {
            let document = self.document.clone();
            cx.listener(move |pane, _: &Copy, _, cx| {
                if let Some(row) = selected_row(pane, document.read(cx), cx) {
                    let cells = row.cells.each_ref().map(|cell| cell.text.as_ref());
                    cx.write_to_clipboard(ClipboardItem::new_string(cells.join("\t")));
                }
            })
        };
        let copy_address = {
            let document = self.document.clone();
            cx.listener(move |pane, _: &CopyAddress, _, cx| {
                let doc = document.read(cx);
                match selected_row(pane, doc, cx).and_then(|row| row.to) {
                    Some(to) => cx.write_to_clipboard(ClipboardItem::new_string(doc.hex(to))),
                    None => cx.propagate(),
                }
            })
        };
        let list = uniform_list("rows", count, rows)
            .track_scroll(&self.scroll)
            .size_full()
            .pb_10();
        v_flex()
            .size_full()
            .track_focus(&self.focus)
            .on_action(copy)
            .on_action(copy_address)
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
