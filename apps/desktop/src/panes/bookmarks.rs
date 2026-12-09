use std::ops::Range;

use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::component::{h_flex, v_flex};
use gpui_kit::*;
use reve_model::Address;

use crate::app::theme::ThemeColors;
use crate::panes::{GUTTER, PaneChrome};
use crate::state::Document;

const TABLE_ROW_HEIGHT: Pixels = px(22.);
const FUNCTION_COL: Pixels = px(220.);
const INSTRUCTION_COL: Pixels = px(280.);

pub struct BookmarksPane {
    document: Entity<Document>,
    seen: (Address, usize),
    scroll: UniformListScrollHandle,
    _sync: Subscription,
}

impl BookmarksPane {
    pub fn new(document: Entity<Document>, cx: &mut Context<Self>) -> Self {
        let seen = {
            let doc = document.read(cx);
            (doc.address(), doc.edits())
        };
        Self {
            seen,
            _sync: cx.observe(&document, |this, _, cx| this.sync(cx)),
            document,
            scroll: UniformListScrollHandle::new(),
        }
    }

    fn sync(&mut self, cx: &mut Context<Self>) {
        let doc = self.document.read(cx);
        let seen = (doc.address(), doc.edits());
        if seen != self.seen {
            self.seen = seen;
            cx.notify();
        }
    }

    fn pick(&mut self, address: Address, window: &mut Window, cx: &mut Context<Self>) {
        self.document.update(cx, |doc, cx| doc.go_to(address, cx));
        let focus = self.document.read(cx).focus_handle();
        window.focus(&focus, cx);
    }

    fn render_row(
        &self,
        ix: usize,
        address: Address,
        doc: &Document,
        colors: &ThemeColors,
        cx: &Context<Self>,
    ) -> AnyElement {
        let (function, instruction, comment) = match doc.at(address) {
            Some((function, instruction)) => (
                function.name.as_str(),
                format!("{} {}", instruction.mnemonic, doc.operands(instruction)),
                instruction
                    .comment
                    .as_deref()
                    .map(|comment| comment.lines().next().unwrap_or_default()),
            ),
            None => ("", String::new(), None),
        };
        let row = h_flex()
            .id(ix)
            .w_full()
            .h(TABLE_ROW_HEIGHT)
            .px(GUTTER)
            .gap_4();
        PaneChrome::pressable(row, address == self.seen.0, colors)
            .child(PaneChrome::cell(
                doc.address_width(),
                doc.hex(address),
                colors.fg_3,
            ))
            .child(PaneChrome::cell(
                FUNCTION_COL,
                function.to_owned(),
                colors.function_name(function),
            ))
            .child(PaneChrome::cell(INSTRUCTION_COL, instruction, colors.fg))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .text_color(colors.comment)
                    .child(comment.unwrap_or_default().to_owned()),
            )
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, window, cx| this.pick(address, window, cx)),
            )
            .into_any_element()
    }
}

impl Render for BookmarksPane {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let colors = ThemeColors::of(cx);
        let doc = self.document.read(cx);
        let (count, location) = (doc.program().bookmarks.len(), doc.address_width());
        if count == 0 {
            let key = if cfg!(target_os = "macos") {
                "⌘D"
            } else {
                "Ctrl+D"
            };
            return PaneChrome::note(
                format!("No bookmarks. {key} bookmarks the cursor's instruction."),
                cx,
            )
            .size_full()
            .into_any_element();
        }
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
                    .child(column(location, "Location"))
                    .child(column(FUNCTION_COL, "Function"))
                    .child(column(INSTRUCTION_COL, "Instruction"))
                    .child(div().flex_1().child("Comment")),
            )
            .child(
                PaneChrome::monospace(cx)
                    .flex_1()
                    .min_h_0()
                    .text_color(colors.fg)
                    .child(
                        uniform_list(
                            "bookmarks",
                            count,
                            cx.processor(|this, range: Range<usize>, _, cx| {
                                let colors = ThemeColors::of(cx);
                                let doc = this.document.read(cx);
                                let bookmarks = &doc.program().bookmarks;
                                range
                                    .map(|ix| this.render_row(ix, bookmarks[ix], doc, &colors, cx))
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
