use std::ops::Range;

use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::component::{h_flex, v_flex};
use gpui_kit::*;
use reve_model::{Address, Decompilation, Function};

use crate::app::theme::ThemeColors;
use crate::panes::{GUTTER, PaneChrome};
use crate::state::Document;

const TABLE_ROW_HEIGHT: Pixels = px(22.);
const NAME_COL: Pixels = px(220.);
const SIZE_COL: Pixels = px(48.);

pub struct FunctionsPane {
    document: Entity<Document>,
    current: Address,
    edits: usize,
    filled: usize,
    scroll: UniformListScrollHandle,
    _sync: Subscription,
}

impl FunctionsPane {
    pub fn new(document: Entity<Document>, cx: &mut Context<Self>) -> Self {
        let (current, edits, filled) = {
            let doc = document.read(cx);
            (doc.function().entry, doc.edits(), doc.filled())
        };
        Self {
            current,
            edits,
            filled,
            _sync: cx.observe(&document, |this, _, cx| this.sync(cx)),
            document,
            scroll: UniformListScrollHandle::new(),
        }
    }

    fn sync(&mut self, cx: &mut Context<Self>) {
        let doc = self.document.read(cx);
        let (entry, edits, filled) = (doc.function().entry, doc.edits(), doc.filled());
        if entry == self.current && edits == self.edits && filled == self.filled {
            return;
        }
        if entry != self.current {
            let functions = &doc.program().functions;
            if let Ok(ix) = functions.binary_search_by_key(&entry, |function| function.entry) {
                self.scroll.scroll_to_item(ix, ScrollStrategy::Nearest);
            }
        }
        (self.current, self.edits, self.filled) = (entry, edits, filled);
        cx.notify();
    }

    fn share_view(&self, cx: &mut Context<Self>) {
        self.document.update(cx, |doc, _| {
            let functions = &doc.program().functions;
            let range = PaneChrome::visible_range(&self.scroll, TABLE_ROW_HEIGHT, functions.len());
            let entries = functions[range].iter().map(|function| function.entry);
            doc.set_functions_view(entries.collect());
        });
    }

    fn pick(&mut self, entry: Address, window: &mut Window, cx: &mut Context<Self>) {
        self.document.update(cx, |doc, cx| doc.go_to(entry, cx));
        let focus = self.document.read(cx).focus_handle();
        window.focus(&focus, cx);
    }

    fn render_row(
        &self,
        ix: usize,
        function: &Function,
        doc: &Document,
        colors: &ThemeColors,
        cx: &Context<Self>,
    ) -> AnyElement {
        let entry = function.entry;
        let signature = match &function.decompilation {
            Some(Decompilation::Succeeded { signature, .. }) => signature.clone(),
            Some(Decompilation::Failed(_)) | None => String::new(),
        };
        let row = h_flex()
            .id(ix)
            .w_full()
            .h(TABLE_ROW_HEIGHT)
            .px(GUTTER)
            .gap_4();
        PaneChrome::pressable(row, entry == self.current, colors)
            .child(PaneChrome::cell(
                NAME_COL,
                function.name.clone(),
                colors.function_name(&function.name),
            ))
            .child(PaneChrome::cell(
                doc.address_width(),
                doc.hex(entry),
                colors.fg_3,
            ))
            .child(div().flex_1().min_w_0().truncate().child(signature))
            .child(PaneChrome::cell(SIZE_COL, function.size.to_string(), colors.fg_3).text_right())
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, window, cx| this.pick(entry, window, cx)),
            )
            .into_any_element()
    }
}

impl Render for FunctionsPane {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.share_view(cx);
        let colors = ThemeColors::of(cx);
        let doc = self.document.read(cx);
        let (count, location) = (doc.program().functions.len(), doc.address_width());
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
                    .child(column(NAME_COL, "Name"))
                    .child(column(location, "Location"))
                    .child(div().flex_1().child("Signature"))
                    .child(column(SIZE_COL, "Size").text_right()),
            )
            .child(
                PaneChrome::monospace(cx)
                    .flex_1()
                    .min_h_0()
                    .text_color(colors.fg)
                    .child(
                        uniform_list(
                            "functions",
                            count,
                            cx.processor(|this, range: Range<usize>, _, cx| {
                                let colors = ThemeColors::of(cx);
                                let doc = this.document.read(cx);
                                let functions = &doc.program().functions;
                                range
                                    .map(|ix| this.render_row(ix, &functions[ix], doc, &colors, cx))
                                    .collect()
                            }),
                        )
                        .track_scroll(&self.scroll)
                        .size_full()
                        .pb_10(),
                    )
                    .vertical_scrollbar(&self.scroll),
            )
    }
}
