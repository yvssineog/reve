use std::ops::Range;

use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::component::{h_flex, v_flex};
use gpui_kit::*;
use reve_model::{Address, Reference, Site};

use crate::app::theme::ThemeColors;
use crate::panes::{GUTTER, PaneChrome};
use crate::state::Document;
use crate::state::document::CHAR_WIDTH;
use crate::state::format::CodeFormatter;

const TABLE_ROW_HEIGHT: Pixels = px(22.);
const FUNCTION_COL: Pixels = px(220.);
const CODE_UNIT_COL: Pixels = px(280.);
const LOCATION_HEADING: &str = "From Location";

pub struct ReferencesPane {
    document: Entity<Document>,
    target: Option<Address>,
    rows: Vec<Reference>,
    location_width: Pixels,
    seen: (Address, usize),
    scroll: UniformListScrollHandle,
    _sync: Subscription,
}

impl ReferencesPane {
    pub fn new(document: Entity<Document>, cx: &mut Context<Self>) -> Self {
        let seen = {
            let doc = document.read(cx);
            (doc.address(), doc.edits())
        };
        Self {
            target: None,
            rows: Vec::new(),
            location_width: px(0.),
            seen,
            _sync: cx.observe(&document, |this, _, cx| this.sync(cx)),
            document,
            scroll: UniformListScrollHandle::new(),
        }
    }

    pub fn show(&mut self, target: Address, cx: &mut Context<Self>) {
        let doc = self.document.read(cx);
        let len = doc
            .at(target)
            .map_or(0, |(_, instruction)| u64::from(instruction.size));
        let mut rows: Vec<_> = doc
            .program()
            .references
            .to_unit(target, len)
            .copied()
            .collect();
        rows.sort();
        let widest = rows
            .iter()
            .map(|reference| CodeFormatter::site_text(reference.from).chars().count())
            .fold(LOCATION_HEADING.chars().count(), usize::max);
        self.location_width = CHAR_WIDTH * (widest + 2) as f32;
        self.rows = rows;
        self.target = Some(target);
        self.scroll.scroll_to_item(0, ScrollStrategy::Top);
        cx.notify();
    }

    pub fn detail(&self, cx: &App) -> Option<SharedString> {
        let target = self.target?;
        Some(format!("to {}", self.document.read(cx).label(target)).into())
    }

    fn sync(&mut self, cx: &mut Context<Self>) {
        let doc = self.document.read(cx);
        let seen = (doc.address(), doc.edits());
        if seen != self.seen {
            self.seen = seen;
            cx.notify();
        }
    }

    fn pick(&mut self, from: Address, window: &mut Window, cx: &mut Context<Self>) {
        self.document.update(cx, |doc, cx| doc.go_to(from, cx));
        let focus = self.document.read(cx).focus_handle();
        window.focus(&focus, cx);
    }

    fn render_row(
        &self,
        ix: usize,
        reference: Reference,
        doc: &Document,
        colors: &ThemeColors,
        cx: &Context<Self>,
    ) -> AnyElement {
        let code = match reference.from {
            Site::Memory(from) => doc.at(from).map(|code| (from, code)),
            Site::EntryPoint => None,
        };
        let (function, mnemonic, operands) = match code {
            Some((_, (function, instruction))) => (
                function.name.as_str(),
                instruction.mnemonic.as_str(),
                doc.operands(instruction),
            ),
            None => ("", "", "".into()),
        };
        let location = CodeFormatter::site_text(reference.from);
        let row = h_flex()
            .id(ix)
            .w_full()
            .h(TABLE_ROW_HEIGHT)
            .px(GUTTER)
            .gap_4()
            .child(PaneChrome::cell(self.location_width, location, colors.fg_3))
            .child(PaneChrome::cell(
                FUNCTION_COL,
                function.to_owned(),
                colors.function_name(function),
            ))
            .child(
                h_flex()
                    .flex_none()
                    .w(CODE_UNIT_COL)
                    .gap_2()
                    .overflow_hidden()
                    .child(
                        div()
                            .flex_none()
                            .text_color(colors.mnemonic)
                            .child(mnemonic.to_owned()),
                    )
                    .child(div().min_w_0().truncate().child(operands.into_owned())),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .text_color(colors.fg_3)
                    .child(reference.kind.name()),
            );
        match code {
            Some((from, _)) => PaneChrome::pressable(row, from == self.seen.0, colors)
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, window, cx| this.pick(from, window, cx)),
                )
                .into_any_element(),
            None => row.into_any_element(),
        }
    }
}

impl Render for ReferencesPane {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let colors = ThemeColors::of(cx);
        let doc = self.document.read(cx);
        let Some(target) = self.target else {
            return PaneChrome::note(
                "No references shown. X lists the references to what the cursor points at.",
                cx,
            )
            .size_full()
            .into_any_element();
        };
        if self.rows.is_empty() {
            return PaneChrome::note(format!("No references to {}", doc.label(target)), cx)
                .size_full()
                .into_any_element();
        }
        let count = self.rows.len();
        let column = |width, label| div().flex_none().w(width).child(label);

        v_flex()
            .size_full()
            .child(
                h_flex()
                    .flex_none()
                    .h(px(24.))
                    .px(GUTTER)
                    .gap_4()
                    .border_b_1()
                    .border_color(colors.hairline)
                    .text_size(px(11.5))
                    .text_color(colors.fg_3)
                    .child(column(self.location_width, LOCATION_HEADING))
                    .child(column(FUNCTION_COL, "Function"))
                    .child(column(CODE_UNIT_COL, "Code Unit"))
                    .child(div().flex_1().child("Ref Type")),
            )
            .child(
                PaneChrome::monospace(cx)
                    .flex_1()
                    .min_h_0()
                    .text_color(colors.fg)
                    .child(
                        uniform_list(
                            "references",
                            count,
                            cx.processor(|this, range: Range<usize>, _, cx| {
                                let colors = ThemeColors::of(cx);
                                let doc = this.document.read(cx);
                                range
                                    .map(|ix| this.render_row(ix, this.rows[ix], doc, &colors, cx))
                                    .collect()
                            }),
                        )
                        .track_scroll(&self.scroll)
                        .size_full()
                        .pb_10(),
                    )
                    .vertical_scrollbar(&self.scroll),
            )
            .into_any_element()
    }
}
