use std::ops::Range;

use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::component::{h_flex, v_flex};
use gpui_kit::*;
use reve_model::Address;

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

/// One cell for each column, and the address that pressing the row goes to.
pub struct Row {
    pub cells: [Div; 4],
    pub to: Option<Address>,
    pub marked: bool,
}

pub struct Table {
    document: Entity<Document>,
    scroll: UniformListScrollHandle,
}

impl Table {
    pub fn new(document: Entity<Document>) -> Self {
        Self {
            document,
            scroll: UniformListScrollHandle::new(),
        }
    }

    pub fn scroll(&self) -> &UniformListScrollHandle {
        &self.scroll
    }

    pub fn visible_rows(&self, count: usize) -> Range<usize> {
        panes::visible_range(&self.scroll, ROW_HEIGHT, count)
    }

    pub fn render<P: 'static>(
        &self,
        id: &'static str,
        columns: [Column; 4],
        count: usize,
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
                    let Row { cells, to, marked } = row(pane, ix, doc, &colors);
                    let cells = columns.iter().zip(cells).map(|(column, cell)| {
                        let cell = column.fit(cell);
                        cell.debug_selector(|| format!("{} {ix}", column.title))
                    });
                    let line = line(cells).id(ix).h(ROW_HEIGHT);
                    let Some(to) = to else { return line };
                    let document = document.clone();
                    panes::pressable(line, marked, &colors)
                        .on_mouse_down(MouseButton::Left, move |_, _, cx| {
                            document.update(cx, |doc, cx| doc.go_to(to, cx))
                        })
                })
                .collect()
        });
        let list = uniform_list(id, count, rows)
            .track_scroll(&self.scroll)
            .size_full()
            .pb_10();
        v_flex()
            .size_full()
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

pub fn cell(text: impl Into<SharedString>, hue: Hsla) -> Div {
    div().truncate().text_color(hue).child(text.into())
}

fn line(cells: impl IntoIterator<Item = Div>) -> Div {
    h_flex()
        .w_full()
        .pl(GUTTER)
        .pr(panes::end_gutter())
        .gap_4()
        .children(cells)
}
