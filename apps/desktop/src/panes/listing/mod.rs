mod columns;
mod comment_editor;
mod layout;
mod xrefs;

use std::borrow::Cow;
use std::ops::Range;

use gpui_kit::base::actions::{
    Cancel, Confirm, SelectDown, SelectPageDown, SelectPageUp, SelectUp,
};
use gpui_kit::component::input::Input;
use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::component::{Sizable as _, StyledExt as _, h_flex};
use gpui_kit::*;
use reve_model::{Function, Instruction};

use crate::app::notice;
use crate::app::theme::ThemeColors;
use crate::panes::listing::columns::{CodeColumns, EOL_GAP};
use crate::panes::listing::comment_editor::CommentEditor;
use crate::panes::listing::layout::{ListingLayout, ListingRow};
use crate::panes::listing::xrefs::XrefSummary;
use crate::panes::{self, CHAR_WIDTH, GUTTER, ROW_HEIGHT};
use crate::state::{Document, DocumentEvent, EditOutcome, InView, format};

const CONTEXT: &str = "Code";
const KEYS_CONTEXT: &str = "Code && !Input";
const PAGE_STEPS: isize = 24;
const BYTES_COL: usize = 13;
const MNEMONIC_COL: usize = 7;
const OPERANDS_COL: usize = 30;
const STRINGS_BESIDE_FIELD: f32 = 0.45;

actions!(listing, [HalfPageDown, HalfPageUp, Comment]);

pub struct ListingPane {
    document: Entity<Document>,
    focus: FocusHandle,
    layout: ListingLayout,
    cursor_row: usize,
    comment: Option<CommentEditor>,
    scroll: UniformListScrollHandle,
    _events: Subscription,
}

impl ListingPane {
    pub fn init(cx: &mut App) {
        cx.bind_keys([
            KeyBinding::new("up", SelectUp, Some(KEYS_CONTEXT)),
            KeyBinding::new("k", SelectUp, Some(KEYS_CONTEXT)),
            KeyBinding::new("down", SelectDown, Some(KEYS_CONTEXT)),
            KeyBinding::new("j", SelectDown, Some(KEYS_CONTEXT)),
            KeyBinding::new("pageup", SelectPageUp, Some(KEYS_CONTEXT)),
            KeyBinding::new("pagedown", SelectPageDown, Some(KEYS_CONTEXT)),
            KeyBinding::new("ctrl-d", HalfPageDown, Some(KEYS_CONTEXT)),
            KeyBinding::new("ctrl-u", HalfPageUp, Some(KEYS_CONTEXT)),
            KeyBinding::new(";", Comment, Some(KEYS_CONTEXT)),
            KeyBinding::new("enter", Confirm { secondary: false }, Some(CONTEXT)),
            KeyBinding::new("escape", Cancel, Some(CONTEXT)),
        ]);
    }

    pub fn new(document: Entity<Document>, focus: FocusHandle, cx: &mut Context<Self>) -> Self {
        let (layout, cursor_row) = {
            let doc = document.read(cx);
            let layout = ListingLayout::build(doc.program());
            let cursor_row = layout.cursor_row(doc.address());
            (layout, cursor_row)
        };
        let scroll = UniformListScrollHandle::new();
        scroll.scroll_to_item(cursor_row, ScrollStrategy::Center);
        let events = cx.subscribe(&document, Self::on_document_event);
        Self {
            document,
            focus,
            layout,
            cursor_row,
            comment: None,
            scroll,
            _events: events,
        }
    }

    fn on_document_event(
        &mut self,
        document: Entity<Document>,
        event: &DocumentEvent,
        cx: &mut Context<Self>,
    ) {
        let doc = document.read(cx);
        match *event {
            DocumentEvent::CursorMoved(strategy) => {
                let (row, address) = (self.layout.cursor_row(doc.address()), doc.address());
                self.comment
                    .take_if(|editor| editor.row() != row || editor.address() != address);
                self.cursor_row = row;
                self.scroll.scroll_to_item(row, strategy);
            }
            DocumentEvent::FunctionsRenamed => {
                self.layout = ListingLayout::build(doc.program());
                self.cursor_row = self.layout.cursor_row(doc.address());
            }
            DocumentEvent::AnnotationsChanged => {}
            DocumentEvent::DecompilationsFilled => return,
        }
        cx.notify();
    }

    fn share_view(&self, cx: &mut Context<Self>) {
        let range = panes::visible_range(&self.scroll, ROW_HEIGHT, self.layout.rows().len());
        self.document.update(cx, |doc, _| {
            let entries = self.layout.visible_entries(doc.program(), range);
            doc.set_in_view(InView::AsCode, entries);
        });
    }

    fn step(&mut self, by: isize, cx: &mut Context<Self>) {
        let to_row = self.layout.step_from(self.cursor_row, by);
        self.move_cursor_to_row(to_row, cx);
    }

    fn half_page(&mut self, direction: isize, cx: &mut Context<Self>) {
        let view = self.scroll.0.borrow().base_handle.clone();
        let half = (view.bounds().size.height / ROW_HEIGHT / 2.).max(1.) as isize;
        let to_row = self.layout.step_from(self.cursor_row, direction * half);
        let mut offset = view.offset();
        offset.y -= ROW_HEIGHT * (to_row as f32 - self.cursor_row as f32);
        view.set_offset(offset);
        self.move_cursor_to_row(to_row, cx);
    }

    fn move_cursor_to_row(&mut self, row: usize, cx: &mut Context<Self>) {
        let address = self
            .layout
            .instruction_address(self.document.read(cx).program(), row);
        if let Some(address) = address {
            self.document.update(cx, |doc, cx| doc.move_to(address, cx));
        }
    }

    fn open_comment(&mut self, _: &Comment, window: &mut Window, cx: &mut Context<Self>) {
        let (address, existing) = {
            let doc = self.document.read(cx);
            if let Some(why) = doc.session().read(cx).unavailable() {
                notice::failure(why, window, cx);
                return;
            }
            let (_, insn) = doc.current_code();
            (insn.address, insn.comment.clone())
        };
        let editor = CommentEditor::open(
            self.cursor_row,
            address,
            existing.as_deref(),
            Self::on_comment_blur,
            window,
            cx,
        );
        self.comment = Some(editor);
        cx.notify();
    }

    fn confirm(&mut self, _: &Confirm, window: &mut Window, cx: &mut Context<Self>) {
        let Some(editor) = &mut self.comment else {
            self.document.update(cx, |doc, cx| doc.follow_cursor(cx));
            return;
        };
        if editor.is_saving() {
            return;
        }
        let Some(edit) = editor.edit(cx) else {
            return self.close_comment(window, cx);
        };
        let document = self.document.clone();
        let session = document.read(cx).session().clone();
        let saved = session.update(cx, |session, cx| session.edit(edit, document, cx));
        let saving = cx.spawn_in(window, async move |this, cx| {
            let outcome = saved.await;
            this.update_in(cx, |this, window, cx| {
                this.on_comment_saved(outcome, window, cx)
            })
            .ok();
        });
        editor.lock(saving, cx);
    }

    fn cancel(&mut self, _: &Cancel, window: &mut Window, cx: &mut Context<Self>) {
        match &self.comment {
            Some(editor) if editor.is_saving() => {}
            Some(_) => self.close_comment(window, cx),
            None => cx.propagate(),
        }
    }

    fn close_comment(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.comment = None;
        window.focus(&self.focus, cx);
        cx.notify();
    }

    fn on_comment_blur(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.cancel(&Cancel, window, cx);
    }

    fn on_comment_saved(
        &mut self,
        outcome: EditOutcome,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match outcome {
            Ok(()) => self.close_comment(window, cx),
            Err(why) => {
                notice::failure(why, window, cx);
                if let Some(editor) = &mut self.comment {
                    editor.unlock(cx);
                }
                cx.notify();
            }
        }
    }

    fn heading(&self, doc: &Document) -> Div {
        h_flex()
            .w_full()
            .h(ROW_HEIGHT)
            .pl(GUTTER + CHAR_WIDTH * (doc.digits() + 2 + BYTES_COL) as f32)
            .pr(panes::end_gutter())
            .truncate()
    }

    fn render_row(&self, ix: usize, colors: &ThemeColors, cx: &Context<Self>) -> AnyElement {
        let doc = self.document.read(cx);
        let program = doc.program();
        let line = |text: String| {
            self.heading(doc)
                .text_color(colors.fg_3)
                .child(div().min_w_0().truncate().child(text))
                .into_any_element()
        };
        match &self.layout.rows()[ix] {
            ListingRow::Gap => h_flex()
                .h(ROW_HEIGHT)
                .w_full()
                .child(div().flex_1().h_px().bg(colors.hairline))
                .into_any_element(),
            ListingRow::Plate(f_ix) => {
                let text = program.functions[*f_ix].plate.as_deref();
                line(text.map(format::plate).unwrap_or_default())
            }
            ListingRow::Signature(f_ix) => line(format::signature(&program.functions[*f_ix])),
            ListingRow::Label(f_ix) => {
                let function = &program.functions[*f_ix];
                let xrefs = XrefSummary::new(doc, function.entry);
                self.heading(doc)
                    .gap_4()
                    .child(
                        div()
                            .flex_none()
                            .font_semibold()
                            .text_color(function_hue(doc, function, colors))
                            .child(format::simplify_templates(&function.name)),
                    )
                    .children(xrefs.render(ix, self.document.downgrade(), colors))
                    .into_any_element()
            }
            ListingRow::Code(f_ix, i_ix) => {
                let insn = &program.functions[*f_ix].instructions[*i_ix];
                self.render_instruction(ix, insn, doc, colors, cx)
            }
        }
    }

    fn render_instruction(
        &self,
        ix: usize,
        instruction: &Instruction,
        doc: &Document,
        colors: &ThemeColors,
        cx: &Context<Self>,
    ) -> AnyElement {
        let (operands, hue) = match doc.callee(instruction) {
            Some(function) => (
                Cow::Owned(format::qualified_name(function)),
                function_hue(doc, function, colors),
            ),
            None => (Cow::Borrowed(instruction.operands.as_str()), colors.fg),
        };
        let bytes: Vec<String> = instruction
            .bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let mut columns = CodeColumns::default();
        columns.push(&doc.hex(instruction.address), doc.digits() + 2, colors.fg_3);
        columns.push(&bytes.join(" "), BYTES_COL, colors.fg_4);
        columns.push(&instruction.mnemonic, MNEMONIC_COL, colors.mnemonic);
        columns.push(&operands, OPERANDS_COL, hue);
        let field = self.comment.as_ref().filter(|c| c.row() == ix);
        let beside = columns.push_remarks(instruction, field.is_some(), colors);

        let row = h_flex().id(ix).relative().w_full().h(ROW_HEIGHT).px(GUTTER);
        panes::pressable(row, ix == self.cursor_row, colors)
            .whitespace_nowrap()
            .children(doc.is_bookmarked(instruction.address).then(|| {
                div()
                    .absolute()
                    .left(px(4.))
                    .top(px(3.))
                    .w(px(3.))
                    .h(ROW_HEIGHT - px(6.))
                    .rounded(px(1.5))
                    .bg(colors.comment)
            }))
            .child(columns.into_text())
            .children(field.map(|editor| {
                h_flex()
                    .flex_1()
                    .min_w_0()
                    .h(ROW_HEIGHT)
                    .gap(CHAR_WIDTH * EOL_GAP as f32)
                    .children(beside.map(|strings| {
                        div()
                            .flex_none()
                            .max_w(relative(STRINGS_BESIDE_FIELD))
                            .truncate()
                            .child(strings.into_text())
                    }))
                    .child(
                        h_flex()
                            .flex_1()
                            .min_w_0()
                            .h(ROW_HEIGHT)
                            .overflow_hidden()
                            .text_color(colors.comment)
                            .child("; ")
                            .child(
                                Input::new(editor.field())
                                    .appearance(false)
                                    .p_0()
                                    .xsmall()
                                    .text_size(px(12.)),
                            ),
                    )
            }))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, _, cx| this.move_cursor_to_row(ix, cx)),
            )
            .on_click(cx.listener(|this, event: &ClickEvent, _, cx| {
                if event.click_count() == 2 {
                    this.document.update(cx, |doc, cx| doc.follow_cursor(cx));
                }
            }))
            .into_any_element()
    }
}

impl Render for ListingPane {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.share_view(cx);
        panes::monospace(cx)
            .size_full()
            .key_context(CONTEXT)
            .track_focus(&self.focus)
            .on_action(cx.listener(|this, _: &SelectUp, _, cx| this.step(-1, cx)))
            .on_action(cx.listener(|this, _: &SelectDown, _, cx| this.step(1, cx)))
            .on_action(cx.listener(|this, _: &SelectPageUp, _, cx| this.step(-PAGE_STEPS, cx)))
            .on_action(cx.listener(|this, _: &SelectPageDown, _, cx| this.step(PAGE_STEPS, cx)))
            .on_action(cx.listener(|this, _: &HalfPageDown, _, cx| this.half_page(1, cx)))
            .on_action(cx.listener(|this, _: &HalfPageUp, _, cx| this.half_page(-1, cx)))
            .on_action(cx.listener(Self::confirm))
            .on_action(cx.listener(Self::cancel))
            .on_action(cx.listener(Self::open_comment))
            .child(
                uniform_list(
                    "listing",
                    self.layout.rows().len(),
                    cx.processor(|this, range: Range<usize>, _, cx| {
                        let colors = ThemeColors::of(cx);
                        range.map(|ix| this.render_row(ix, &colors, cx)).collect()
                    }),
                )
                .track_scroll(&self.scroll)
                .size_full()
                .pt_1()
                .pb_10(),
            )
            .vertical_scrollbar(&self.scroll)
    }
}

fn function_hue(doc: &Document, function: &Function, colors: &ThemeColors) -> Hsla {
    if doc.program().imports.is_import_thunk(function.entry) {
        colors.external
    } else {
        colors.symbol
    }
}

#[cfg(test)]
mod tests {
    use gpui_kit::base::actions::Confirm;
    use gpui_kit::{
        AnyWindowHandle, AppContext as _, Context, Entity, ScrollStrategy, TestAppContext, Window,
    };
    use reve_model::{
        Address, Changes, Edit, EditError, Function, FunctionChange, Import, Imports, Library,
        LibraryEntry,
    };

    use super::{Comment, ListingPane, function_hue};
    use crate::app::notice;
    use crate::app::theme::ThemeColors;
    use crate::state::Document;
    use crate::state::testing::{self, FakeSession};

    type Listing = (AnyWindowHandle, Entity<ListingPane>, Entity<Document>);

    fn show(cx: &mut TestAppContext, session: Box<FakeSession>) -> Listing {
        let document = testing::open_editable(cx, testing::demo_program(), session);
        let (window, pane) = cx
            .update(|cx| {
                gpui_kit::init(cx);
                ListingPane::init(cx);
                gpui_kit::open_window(gpui_kit::WindowOptions::default(), cx, |_, cx| {
                    cx.new(|cx| ListingPane::new(document.clone(), cx.focus_handle(), cx))
                })
            })
            .unwrap();
        (window, pane, document)
    }

    fn update<R>(
        cx: &mut TestAppContext,
        (window, pane, _): &Listing,
        f: impl FnOnce(&mut ListingPane, &mut Window, &mut Context<ListingPane>) -> R,
    ) -> R {
        cx.update_window(*window, |_, window, cx| {
            pane.update(cx, |pane, cx| f(pane, window, cx))
        })
        .unwrap()
    }

    fn type_comment(cx: &mut TestAppContext, listing: &Listing, text: &str) {
        update(cx, listing, |pane, window, cx| {
            pane.open_comment(&Comment, window, cx);
            let field = pane.comment.as_ref().expect("editor opens").field().clone();
            field.update(cx, |field, cx| field.set_value(text, window, cx));
            pane.confirm(&Confirm { secondary: false }, window, cx);
        });
    }

    fn editor(cx: &mut TestAppContext, listing: &Listing) -> Option<bool> {
        update(cx, listing, |pane, _, _| {
            pane.comment.as_ref().map(|editor| editor.is_saving())
        })
    }

    fn comment(cx: &TestAppContext, (_, _, document): &Listing) -> Option<String> {
        cx.read(|cx| document.read(cx).current_code().1.comment.clone())
    }

    #[gpui::test]
    fn a_saved_comment_closes_its_editor(cx: &mut TestAppContext) {
        let listing = show(cx, FakeSession::new(Vec::new()));

        type_comment(cx, &listing, "entry point");
        assert_eq!(editor(cx, &listing), Some(true), "locked while saving");
        cx.run_until_parked();

        assert_eq!(comment(cx, &listing).as_deref(), Some("entry point"));
        assert_eq!(editor(cx, &listing), None);
    }

    #[gpui::test]
    fn a_comment_saved_during_another_edit_says_so_and_keeps_its_text(cx: &mut TestAppContext) {
        let listing = show(cx, FakeSession::new(Vec::new()));
        let rename = Edit::Rename {
            entry: Address(0x1010),
            name: "parse".into(),
        };
        let renamed = update(cx, &listing, |pane, _, cx| {
            let document = pane.document.clone();
            let session = document.read(cx).session().clone();
            session.update(cx, |session, cx| session.edit(rename, document, cx))
        });

        type_comment(cx, &listing, "entry point");
        assert_eq!(
            notice::shown(cx, listing.0),
            1,
            "told that an edit is running"
        );
        assert_eq!(editor(cx, &listing), Some(false), "kept open with its text");
        assert_eq!(comment(cx, &listing), None);
        drop(renamed);

        update(cx, &listing, |pane, window, cx| {
            pane.confirm(&Confirm { secondary: false }, window, cx)
        });
        cx.run_until_parked();
        assert_eq!(comment(cx, &listing).as_deref(), Some("entry point"));
    }

    #[gpui::test]
    fn a_comment_on_a_closed_session_says_so_instead_of_opening(cx: &mut TestAppContext) {
        let listing = show(cx, FakeSession::new(Vec::new()));

        update(cx, &listing, |pane, window, cx| {
            let session = pane.document.read(cx).session().clone();
            session.update(cx, |session, _| session.close());
            pane.open_comment(&Comment, window, cx);
        });
        assert_eq!(editor(cx, &listing), None);
        assert_eq!(notice::shown(cx, listing.0), 1);
    }

    #[gpui::test]
    fn a_comment_that_fails_to_save_stays_open_for_another_try(cx: &mut TestAppContext) {
        let refusal = EditError::Refused("No instruction at 00001000.".into());
        let listing = show(cx, FakeSession::new(vec![Err(refusal)]));

        type_comment(cx, &listing, "entry point");
        assert_eq!(notice::shown(cx, listing.0), 1, "the refusal is shown");
        assert_eq!(comment(cx, &listing), None);
        assert_eq!(editor(cx, &listing), Some(false), "unlocked again");

        update(cx, &listing, |pane, window, cx| {
            pane.confirm(&Confirm { secondary: false }, window, cx)
        });
        cx.run_until_parked();
        assert_eq!(comment(cx, &listing).as_deref(), Some("entry point"));
        assert_eq!(editor(cx, &listing), None);
    }

    #[gpui::test]
    fn calls_to_imports_use_external_hue(cx: &mut TestAppContext) {
        let mut program = testing::calling_program();
        program.functions.push(Function {
            namespace: vec!["<EXTERNAL>".into()],
            ..testing::function("strlen", 0x2000, 1)
        });
        program.imports = Imports::new(vec![Library {
            name: "<EXTERNAL>".into(),
            entries: vec![LibraryEntry::Import(Import {
                name: "strlen".into(),
                original: None,
                thunks: vec![Address(0x2000), Address(0x3000)],
            })],
        }]);
        cx.update(gpui_kit::init);
        let doc = testing::open(cx, program);
        cx.read(|cx| {
            let colors = ThemeColors::of(cx);
            let doc = doc.read(cx);
            let functions = &doc.program().functions;
            let call = |n| {
                doc.callee(&functions[0].instructions[n])
                    .map(|f| function_hue(doc, f, &colors))
            };
            assert_eq!(call(1), Some(colors.external));
            assert_eq!(call(0), Some(colors.symbol));
            assert_eq!(call(2), None);
            assert_eq!(function_hue(doc, &functions[3], &colors), colors.external);
        });
    }

    #[gpui::test]
    fn only_a_rename_rebuilds_the_layout(cx: &mut TestAppContext) {
        let document = testing::open(cx, testing::demo_program());
        let pane =
            cx.update(|cx| cx.new(|cx| ListingPane::new(document.clone(), cx.focus_handle(), cx)));
        let rows = |cx: &TestAppContext| cx.read(|cx| pane.read(cx).layout.rows().as_ptr());
        let built = rows(cx);

        let annotations = Changes {
            comments: vec![(Address(0x1000), Some("entry".into()))],
            bookmarks: vec![(Address(0x1004), true)],
            ..Changes::default()
        };
        document.update(cx, |doc, cx| doc.apply(&annotations, cx));
        assert_eq!(rows(cx), built, "a comment or bookmark keeps the layout");

        let rename = Changes {
            functions: vec![FunctionChange {
                entry: Address(0x1010),
                name: "parse".into(),
                decompilation: None,
            }],
            ..Changes::default()
        };
        document.update(cx, |doc, cx| doc.apply(&rename, cx));
        assert_ne!(rows(cx), built);
    }

    #[gpui::test]
    fn the_cursor_row_follows_the_document_with_its_scroll_strategy(cx: &mut TestAppContext) {
        let document = testing::open(cx, testing::demo_program());
        let pane =
            cx.update(|cx| cx.new(|cx| ListingPane::new(document.clone(), cx.focus_handle(), cx)));
        let pending = |cx: &TestAppContext| {
            cx.read(|cx| {
                let pane = pane.read(cx);
                let to = pane.scroll.0.borrow().deferred_scroll_to_item;
                (pane.cursor_row, to.map(|to| (to.item_index, to.strategy)))
            })
        };

        document.update(cx, |doc, cx| doc.go_to(Address(0x1014), cx));
        assert_eq!(pending(cx), (6, Some((6, ScrollStrategy::Center))));

        document.update(cx, |doc, cx| doc.move_to(Address(0x1004), cx));
        assert_eq!(pending(cx), (2, Some((2, ScrollStrategy::Nearest))));
    }
}
