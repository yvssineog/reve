use std::ops::Range;

use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::component::{h_flex, v_flex};
use gpui_kit::*;
use reve_model::{Address, Reference, Site};

use super::listing::{CHAR, GUTTER, Listing};
use super::{cell, monospace, note, pressable};
use crate::palette::Palette;

const ROW: Pixels = px(22.);
const FUNCTION: Pixels = px(220.);
const CODE_UNIT: Pixels = px(280.);
const LOCATION_HEADING: &str = "From Location";

pub struct References {
    listing: Entity<Listing>,
    to: Option<Address>,
    rows: Vec<Reference>,
    location_width: Pixels,
    seen: (Address, usize),
    scroll: UniformListScrollHandle,
    _sync: Subscription,
}

impl References {
    pub fn new(listing: Entity<Listing>, cx: &mut Context<Self>) -> Self {
        let seen = {
            let listing = listing.read(cx);
            (listing.address(), listing.edits())
        };
        Self {
            to: None,
            rows: Vec::new(),
            location_width: px(0.),
            seen,
            _sync: cx.observe(&listing, |this, _, cx| this.sync(cx)),
            listing,
            scroll: UniformListScrollHandle::new(),
        }
    }

    pub fn show(&mut self, to: Address, cx: &mut Context<Self>) {
        let listing = self.listing.read(cx);
        let len = listing
            .at(to)
            .map_or(0, |(_, instruction)| u64::from(instruction.size));
        let references = &listing.program().references;
        let mut rows: Vec<_> = references.to_unit(to, len).copied().collect();
        rows.sort();
        let widest = rows
            .iter()
            .map(|reference| listing.site_text(reference.from).chars().count())
            .fold(LOCATION_HEADING.chars().count(), usize::max);
        self.location_width = CHAR * (widest + 2) as f32;
        self.rows = rows;
        self.to = Some(to);
        self.scroll.scroll_to_item(0, ScrollStrategy::Top);
        cx.notify();
    }

    pub fn detail(&self, cx: &App) -> Option<SharedString> {
        let to = self.to?;
        Some(format!("to {}", self.listing.read(cx).label(to)).into())
    }

    fn sync(&mut self, cx: &mut Context<Self>) {
        let listing = self.listing.read(cx);
        let seen = (listing.address(), listing.edits());
        if seen != self.seen {
            self.seen = seen;
            cx.notify();
        }
    }

    fn pick(&mut self, from: Address, window: &mut Window, cx: &mut Context<Self>) {
        self.listing
            .update(cx, |listing, cx| listing.go_to(from, cx));
        window.focus(&self.listing.focus_handle(cx), cx);
    }

    fn row(
        &self,
        ix: usize,
        reference: Reference,
        listing: &Listing,
        palette: &Palette,
        cx: &Context<Self>,
    ) -> AnyElement {
        let code = match reference.from {
            Site::Memory(from) => listing.at(from).map(|code| (from, code)),
            Site::EntryPoint | Site::Named(..) => None,
        };
        let (function, mnemonic, operands) = match code {
            Some((_, (function, instruction))) => (
                function.name.as_str(),
                instruction.mnemonic.as_str(),
                listing.operands(instruction),
            ),
            None => ("", "", "".into()),
        };
        let location = listing.site_text(reference.from);
        let row = h_flex()
            .id(ix)
            .w_full()
            .h(ROW)
            .px(GUTTER)
            .gap_4()
            .child(cell(self.location_width, location, palette.fg_3))
            .child(cell(FUNCTION, function.to_owned(), palette.name(function)))
            .child(
                h_flex()
                    .flex_none()
                    .w(CODE_UNIT)
                    .gap_2()
                    .overflow_hidden()
                    .child(
                        div()
                            .flex_none()
                            .text_color(palette.mnemonic)
                            .child(mnemonic.to_owned()),
                    )
                    .child(div().min_w_0().truncate().child(operands.into_owned())),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .text_color(palette.fg_3)
                    .child(reference.kind.name()),
            );
        match code {
            Some((from, _)) => pressable(row, from == self.seen.0, palette)
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, window, cx| this.pick(from, window, cx)),
                )
                .into_any_element(),
            None => row.into_any_element(),
        }
    }
}

impl Render for References {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let palette = Palette::of(cx);
        let listing = self.listing.read(cx);
        let Some(to) = self.to else {
            return note(
                "No references shown. X lists the references to what the cursor points at.",
                cx,
            )
            .size_full()
            .into_any_element();
        };
        if self.rows.is_empty() {
            return note(format!("No references to {}", listing.label(to)), cx)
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
                    .border_color(palette.hairline)
                    .text_size(px(11.5))
                    .text_color(palette.fg_3)
                    .child(column(self.location_width, LOCATION_HEADING))
                    .child(column(FUNCTION, "Function"))
                    .child(column(CODE_UNIT, "Code Unit"))
                    .child(div().flex_1().child("Ref Type")),
            )
            .child(
                monospace(cx)
                    .flex_1()
                    .min_h_0()
                    .text_color(palette.fg)
                    .child(
                        uniform_list(
                            "references",
                            count,
                            cx.processor(|this, range: Range<usize>, _, cx| {
                                let palette = Palette::of(cx);
                                let listing = this.listing.read(cx);
                                range
                                    .map(|ix| this.row(ix, this.rows[ix], listing, &palette, cx))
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
