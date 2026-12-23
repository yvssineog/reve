use gpui_kit::base::actions::{SelectLeft, SelectRight};
use gpui_kit::component::input::Copy;
use gpui_kit::component::resizable::{h_resizable, resizable_panel, v_resizable};
use gpui_kit::component::{ActiveTheme as _, v_flex};
use gpui_kit::*;
use reve_model::{Address, EngineSession, Program};

use crate::app::actions::{
    Comment, CopyAddress, CopyDecompilation, GoBack, GoForward, GoTo, GoToListing, NextPane,
    PreviousPane, RenameFunction, SetVariableType, ShowReferences, ShowReferencesTo,
    ToggleBookmark, ToggleBottom, ToggleSidebar, UndoChange, WORKSPACE_CONTEXT,
};
use crate::app::notice;
use crate::app::theme::ThemeColors;
use crate::dialogs::{RenameDialog, go_to};
use crate::panes;
use crate::panes::bookmarks::BookmarksPane;
use crate::panes::changes::ChangesPane;
use crate::panes::decompile::DecompilePane;
use crate::panes::functions::FunctionsPane;
use crate::panes::listing::ListingPane;
use crate::panes::references::ReferencesPane;
use crate::panes::strings::StringsPane;
use crate::panes::symbols::SymbolsPane;
use crate::state::{Document, DocumentEvent, EditOutcome, SessionController, SessionLost};
use crate::workspace::{footer, header};

#[derive(Clone, Copy, PartialEq)]
enum BottomTab {
    Functions,
    References,
    Strings,
    Bookmarks,
    Changes,
}

const TABS: [(BottomTab, &str, &str); 5] = [
    (BottomTab::Functions, "function-duotone", "Functions"),
    (
        BottomTab::References,
        "arrows-left-right-duotone",
        "References",
    ),
    (BottomTab::Strings, "quotes-duotone", "Strings"),
    (BottomTab::Bookmarks, "bookmark-simple-duotone", "Bookmarks"),
    (
        BottomTab::Changes,
        "clock-counter-clockwise-duotone",
        "Changes",
    ),
];

/// Which panels show, and which tab the bottom one is on; every binary starts from the default.
#[derive(Clone, Copy)]
pub struct Layout {
    sidebar_open: bool,
    bottom_open: bool,
    bottom_tab: BottomTab,
}

impl Layout {
    pub fn sidebar_open(self) -> bool {
        self.sidebar_open
    }

    pub fn bottom_open(self) -> bool {
        self.bottom_open
    }
}

impl Default for Layout {
    fn default() -> Self {
        Self {
            sidebar_open: true,
            bottom_open: true,
            bottom_tab: BottomTab::Functions,
        }
    }
}

/// An analysed binary: its document, the panes laid out around it, and the actions that work on it.
pub struct BinaryView {
    name: SharedString,
    document: Entity<Document>,
    focus: FocusHandle,
    layout: Layout,
    symbols: Entity<SymbolsPane>,
    listing: Entity<ListingPane>,
    decompile: Entity<DecompilePane>,
    functions: Entity<FunctionsPane>,
    references: Entity<ReferencesPane>,
    strings: Entity<StringsPane>,
    bookmarks: Entity<BookmarksPane>,
    changes: Entity<ChangesPane>,
    _subscriptions: [Subscription; 3],
}

impl BinaryView {
    pub fn new(
        name: SharedString,
        program: Program,
        mut session: Box<dyn EngineSession>,
        focus: FocusHandle,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let updates = session.updates();
        let session = cx.new(|_| SessionController::new(Some(session)));
        let document = cx.new(|cx| Document::new(program, session.clone(), updates, cx));
        let subscriptions = [
            cx.subscribe(&document, |_, _, event, cx| {
                if let DocumentEvent::CursorMoved(_) = event {
                    cx.notify();
                }
            }),
            cx.observe(&session, |_, _, cx| cx.notify()),
            cx.subscribe_in(&session, window, |_, _, SessionLost(why), window, cx| {
                notice::failure(why.clone(), window, cx);
            }),
        ];
        Self {
            name,
            layout: Layout::default(),
            listing: cx.new(|cx| ListingPane::new(document.clone(), focus.clone(), cx)),
            symbols: cx.new(|cx| SymbolsPane::new(document.clone(), cx)),
            decompile: cx.new(|cx| DecompilePane::new(document.clone(), cx)),
            functions: cx.new(|cx| FunctionsPane::new(document.clone(), cx)),
            references: cx.new(|cx| ReferencesPane::new(document.clone(), cx)),
            strings: cx.new(|cx| StringsPane::new(document.clone(), cx)),
            bookmarks: cx.new(|cx| BookmarksPane::new(document.clone(), cx)),
            changes: cx.new(|cx| ChangesPane::new(document.clone(), cx)),
            document,
            focus,
            _subscriptions: subscriptions,
        }
    }

    pub fn document(&self) -> &Entity<Document> {
        &self.document
    }

    pub fn layout(&self) -> Layout {
        self.layout
    }

    /// Releases the engine session now instead of when GPUI drops the old view tree.
    pub fn close(&mut self, cx: &mut Context<Self>) {
        let session = self.document.read(cx).session().clone();
        session.update(cx, |session, _| session.close());
    }

    fn show_references_to(&mut self, target: Address, window: &mut Window, cx: &mut Context<Self>) {
        self.references
            .update(cx, |references, cx| references.show(target, cx));
        self.show_tab(BottomTab::References, window, cx);
    }

    /// Shows a tab of the bottom panel and gives it the keys.
    fn show_tab(&mut self, tab: BottomTab, window: &mut Window, cx: &mut Context<Self>) {
        self.layout.bottom_tab = tab;
        self.layout.bottom_open = true;
        window.focus(&self.bottom_pane(cx).1, cx);
        cx.notify();
    }

    fn step_tab(&mut self, by: isize, window: &mut Window, cx: &mut Context<Self>) {
        let ix = (self.layout.bottom_tab as usize).saturating_add_signed(by);
        if let Some(&(tab, ..)) = TABS.get(ix) {
            self.show_tab(tab, window, cx);
        }
    }

    fn bottom_pane(&self, cx: &App) -> (AnyView, FocusHandle) {
        match self.layout.bottom_tab {
            BottomTab::Functions => {
                let pane = &self.functions;
                (pane.clone().into(), pane.focus_handle(cx))
            }
            BottomTab::References => {
                let pane = &self.references;
                (pane.clone().into(), pane.focus_handle(cx))
            }
            BottomTab::Strings => {
                let pane = &self.strings;
                (pane.clone().into(), pane.focus_handle(cx))
            }
            BottomTab::Changes => {
                let pane = &self.changes;
                (pane.clone().into(), pane.focus_handle(cx))
            }
            BottomTab::Bookmarks => {
                let pane = &self.bookmarks;
                (pane.clone().into(), pane.focus_handle(cx))
            }
        }
    }

    /// Gives the keys to the pane `by` places after the one that has them.
    fn step_pane(&mut self, by: isize, window: &mut Window, cx: &mut Context<Self>) {
        let Layout {
            sidebar_open,
            bottom_open,
            ..
        } = self.layout;
        let visible: Vec<_> = [
            sidebar_open.then(|| self.symbols.focus_handle(cx)),
            Some(self.focus.clone()),
            Some(self.decompile.focus_handle(cx)),
            bottom_open.then(|| self.bottom_pane(cx).1),
        ]
        .into_iter()
        .flatten()
        .collect();
        let at = visible
            .iter()
            .position(|pane| pane.contains_focused(window, cx));
        let to = at.map_or(&self.focus, |at| {
            let count = visible.len() as isize;
            &visible[(at as isize + by).rem_euclid(count) as usize]
        });
        window.focus(to, cx);
    }

    fn toggle_bookmark(&mut self, _: &ToggleBookmark, window: &mut Window, cx: &mut Context<Self>) {
        let saved = self.document.update(cx, Document::toggle_bookmark);
        Self::report(saved, window, cx);
    }

    fn undo_change(&mut self, _: &UndoChange, window: &mut Window, cx: &mut Context<Self>) {
        let changes = self.changes.read(cx);
        let has_keys = changes.focus_handle(cx).contains_focused(window, cx);
        let picked = changes.picked(cx).filter(|_| has_keys);
        let undone = self.document.update(cx, |doc, cx| doc.undo(picked, cx));
        Self::report(undone, window, cx);
    }

    /// The variable picked in the Decompile pane, while that has the keys.
    fn picked_variable(&self, window: &Window, cx: &App) -> Option<(Address, String, String)> {
        let decompile = self.decompile.read(cx);
        let has_keys = decompile.focus_handle(cx).contains_focused(window, cx);
        decompile.variable().filter(|_| has_keys)
    }

    fn rename(&mut self, _: &RenameFunction, window: &mut Window, cx: &mut Context<Self>) {
        let document = self.document.clone();
        match self.picked_variable(window, cx) {
            Some((function, name, _)) => {
                RenameDialog::open_name((function, name), document, window, cx)
            }
            None => RenameDialog::open(document, window, cx),
        }
    }

    fn set_type(&mut self, _: &SetVariableType, window: &mut Window, cx: &mut Context<Self>) {
        match self.picked_variable(window, cx) {
            Some((function, name, ty)) => {
                RenameDialog::open_type((function, name), ty, self.document.clone(), window, cx)
            }
            None => notice::failure("Pick a variable in Decompile first.", window, cx),
        }
    }

    /// Says why an edit failed that no dialog waits for.
    fn report(edit: Task<EditOutcome>, window: &mut Window, cx: &mut Context<Self>) {
        cx.spawn_in(window, async move |_, cx| {
            if let Err(why) = edit.await {
                cx.update(|window, cx| notice::failure(why, window, cx))
                    .ok();
            }
        })
        .detach();
    }

    /// Copies the cursor's instruction, unless the pane with the keys has its own to copy.
    fn copy(&mut self, _: &Copy, _: &mut Window, cx: &mut Context<Self>) {
        let doc = self.document.read(cx);
        let (_, instruction) = doc.current_code();
        let address = doc.hex(instruction.address);
        let text = format!("{address}  {}", doc.code_text(instruction));
        cx.write_to_clipboard(ClipboardItem::new_string(text));
    }

    fn copy_address(&mut self, _: &CopyAddress, _: &mut Window, cx: &mut Context<Self>) {
        let doc = self.document.read(cx);
        let address = doc.hex(doc.address());
        cx.write_to_clipboard(ClipboardItem::new_string(address));
    }

    fn copy_decompilation(
        &mut self,
        _: &CopyDecompilation,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match self.decompile.read(cx).text() {
            Ok(code) => cx.write_to_clipboard(ClipboardItem::new_string(code)),
            Err(why) => notice::failure(why, window, cx),
        }
    }

    fn render_body(&self, window: &Window, cx: &mut Context<Self>) -> Div {
        let Layout {
            sidebar_open,
            bottom_open,
            bottom_tab,
        } = self.layout;
        let colors = ThemeColors::of(cx);
        let has_keys = |pane: FocusHandle| pane.contains_focused(window, cx);
        let body = |view: AnyView| {
            let view = view.cached(StyleRefinement::default().size_full());
            div().flex_1().min_h_0().w_full().child(view)
        };

        let sidebar = resizable_panel()
            .visible(sidebar_open)
            .size(px(264.))
            .size_range(px(200.)..px(480.))
            .fixed()
            .child(
                v_resizable("sidebar").child(
                    panes::pane(
                        "tree-structure-duotone",
                        colors.symbol,
                        "Symbol Tree",
                        Some(self.name.clone()),
                        has_keys(self.symbols.focus_handle(cx)),
                        cx,
                    )
                    .child(body(self.symbols.clone().into())),
                ),
            );

        let code = h_resizable("code")
            .child(
                panes::pane(
                    "cpu-duotone",
                    colors.mnemonic,
                    "Listing",
                    None,
                    has_keys(self.focus.clone()),
                    cx,
                )
                .child(body(self.listing.clone().into())),
            )
            .child(
                panes::pane(
                    "brackets-curly-duotone",
                    colors.string,
                    "Decompile",
                    Some(self.decompile.read(cx).name()),
                    has_keys(self.decompile.focus_handle(cx)),
                    cx,
                )
                .child(body(self.decompile.clone().into())),
            );

        let (pane, focus) = self.bottom_pane(cx);
        let tabs = TABS.map(|(tab, glyph, title)| {
            let detail = match tab {
                BottomTab::References => self.references.read(cx).detail(cx),
                _ => None,
            };
            let picked = bottom_tab == tab;
            panes::tab(glyph, colors.symbol, title, detail, picked, cx)
                .on_click(cx.listener(move |this, _, window, cx| this.show_tab(tab, window, cx)))
        });
        let bottom =
            panes::tabbed(tabs, has_keys(focus), cx)
                .visible(bottom_open)
                .size(px(210.))
                .size_range(px(120.)..px(480.))
                .fixed()
                .child(
                    body(pane)
                        .on_action(cx.listener(|this, _: &SelectLeft, window, cx| {
                            this.step_tab(-1, window, cx)
                        }))
                        .on_action(cx.listener(|this, _: &SelectRight, window, cx| {
                            this.step_tab(1, window, cx)
                        })),
                );

        let main = resizable_panel().bg(cx.theme().background).child(
            v_resizable("main")
                .child(resizable_panel().child(code))
                .child(bottom),
        );
        div()
            .flex_1()
            .min_h_0()
            .child(h_resizable("body").child(sidebar).child(main))
    }
}

impl Render for BinaryView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        v_flex()
            .size_full()
            .bg(cx.theme().title_bar)
            .key_context(WORKSPACE_CONTEXT)
            .on_action(cx.listener(|this, _: &GoTo, window, cx| {
                go_to::open(this.document.clone(), this.focus.clone(), window, cx);
            }))
            .on_action(cx.listener(|this, _: &GoBack, _, cx| {
                this.document.update(cx, Document::back);
            }))
            .on_action(cx.listener(|this, _: &GoForward, _, cx| {
                this.document.update(cx, Document::forward);
            }))
            .on_action(cx.listener(Self::toggle_bookmark))
            .on_action(cx.listener(Self::copy))
            .on_action(cx.listener(Self::copy_address))
            .on_action(cx.listener(Self::copy_decompilation))
            .on_action(cx.listener(|this, _: &ShowReferences, window, cx| {
                let target = this.document.read(cx).subject();
                this.show_references_to(target, window, cx);
            }))
            .on_action(cx.listener(|this, action: &ShowReferencesTo, window, cx| {
                this.show_references_to(action.to, window, cx);
            }))
            .on_action(cx.listener(|this, _: &GoToListing, window, cx| {
                window.focus(&this.focus, cx);
            }))
            .on_action(cx.listener(|this, _: &NextPane, window, cx| {
                this.step_pane(1, window, cx);
            }))
            .on_action(cx.listener(|this, _: &PreviousPane, window, cx| {
                this.step_pane(-1, window, cx);
            }))
            .on_action(cx.listener(Self::rename))
            .on_action(cx.listener(Self::set_type))
            .on_action(cx.listener(Self::undo_change))
            .on_action(cx.listener(|this, _: &Comment, window, cx| {
                this.listing
                    .update(cx, |listing, cx| listing.open_comment(window, cx));
            }))
            .on_action(cx.listener(|this, _: &ToggleSidebar, _, cx| {
                this.layout.sidebar_open = !this.layout.sidebar_open;
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &ToggleBottom, _, cx| {
                this.layout.bottom_open = !this.layout.bottom_open;
                cx.notify();
            }))
            .child(header::render(
                self.layout,
                self.document.read(cx),
                window,
                cx,
            ))
            .child(self.render_body(window, cx))
            .child(footer::render(&self.name, &self.document, cx))
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::time::Duration;

    use gpui_kit::component::input::Copy;
    use gpui_kit::{
        Action, AnyWindowHandle, App, AppContext as _, ClipboardItem, Entity, FocusHandle,
        Focusable as _, TestAppContext, VisualTestContext, WindowOptions,
    };
    use reve_model::{
        Address, Decompilation, Edit, EditError, Line, Program, ProgramString, ReferenceKind,
        References, Token, TokenKind, VariableChange,
    };

    use super::{BinaryView, BottomTab};
    use crate::app::actions::{CopyAddress, CopyDecompilation, ShowReferencesTo, ToggleBookmark};
    use crate::app::commands::bind_keys;
    use crate::app::notice;
    use crate::panes;
    use crate::state::Document;
    use crate::state::testing::{self, FakeSession};

    type Shown = (AnyWindowHandle, Entity<BinaryView>);

    fn show(cx: &mut TestAppContext, program: Program, session: Box<FakeSession>) -> Shown {
        cx.update(|cx| {
            gpui_kit::init(cx);
            panes::init(cx);
            bind_keys(cx);
            gpui_kit::open_window(WindowOptions::default(), cx, |window, cx| {
                let focus = cx.focus_handle();
                window.focus(&focus, cx);
                cx.new(|cx| BinaryView::new("demo".into(), program, session, focus, window, cx))
            })
        })
        .unwrap()
    }

    fn document(cx: &TestAppContext, (_, view): &Shown) -> Entity<Document> {
        cx.read(|cx| view.read(cx).document.clone())
    }

    fn references(cx: &TestAppContext, (_, view): &Shown) -> Option<String> {
        cx.read(|cx| {
            let view = view.read(cx);
            assert!(view.layout.bottom_tab == BottomTab::References);
            assert!(view.layout.bottom_open);
            view.references.read(cx).detail(cx).map(Into::into)
        })
    }

    fn has_keys(cx: &mut TestAppContext, (window, view): &Shown) -> &'static str {
        cx.run_until_parked();
        cx.update_window(*window, |_, window, cx| {
            let view = view.read(cx);
            [
                ("Symbol Tree", view.symbols.focus_handle(cx)),
                ("Listing", view.focus.clone()),
                ("Decompile", view.decompile.focus_handle(cx)),
                ("Functions", view.functions.focus_handle(cx)),
                ("References", view.references.focus_handle(cx)),
                ("Strings", view.strings.focus_handle(cx)),
                ("Bookmarks", view.bookmarks.focus_handle(cx)),
                ("Changes", view.changes.focus_handle(cx)),
            ]
            .into_iter()
            .find(|(_, pane)| pane.contains_focused(window, cx))
            .map_or("nothing", |(name, _)| name)
        })
        .unwrap()
    }

    #[gpui::test]
    fn keys_walk_the_panes_that_show(cx: &mut TestAppContext) {
        let shown = show(cx, testing::demo_program(), FakeSession::new(Vec::new()));
        let mut after = |keys: &str| {
            cx.simulate_keystrokes(shown.0, keys);
            has_keys(cx, &shown)
        };
        let around = ["tab"; 4].map(&mut after);
        assert_eq!(around, ["Decompile", "Functions", "Symbol Tree", "Listing"]);
        assert_eq!(after("shift-tab"), "Symbol Tree");
        assert_eq!(after("escape"), "Listing");
        assert_eq!(after("secondary-b shift-tab"), "Functions", "no tree");

        assert_eq!(
            ["right"; 5].map(&mut after),
            ["References", "Strings", "Bookmarks", "Changes", "Changes"]
        );
        assert_eq!(after("left"), "Bookmarks");
        assert_eq!(
            after("escape secondary-j shift-tab"),
            "Decompile",
            "no tabs"
        );
        assert_eq!(after("x"), "References", "opened and given the keys");
    }

    #[gpui::test]
    fn keys_pick_a_row_and_enter_goes_there(cx: &mut TestAppContext) {
        let shown = show(cx, testing::calling_program(), FakeSession::new(Vec::new()));
        let doc = document(cx, &shown);
        let mut cursor_after = |keys: &str| {
            cx.simulate_keystrokes(shown.0, keys);
            let cursor = cx.read(|cx| doc.read(cx).address().0);
            (has_keys(cx, &shown), cursor)
        };

        assert_eq!(cursor_after("j"), ("Listing", 0x1004));
        assert_eq!(cursor_after("pagedown"), ("Listing", 0x1020));
        assert_eq!(cursor_after("pageup"), ("Listing", 0x1000));

        assert_eq!(cursor_after("tab tab down"), ("Functions", 0x1000));
        assert_eq!(cursor_after("enter"), ("Listing", 0x1010), "helper");
        assert_eq!(cursor_after("tab tab k enter"), ("Listing", 0x1000));
        assert_eq!(
            cursor_after("tab tab pagedown j enter"),
            ("Listing", 0x1020)
        );
        assert_eq!(
            cursor_after("tab tab k k escape tab tab"),
            ("Functions", 0x1020)
        );
        assert_eq!(cursor_after("escape up"), ("Listing", 0x1014));
        let without_the_old_pick = cursor_after("tab tab enter");
        assert_eq!(without_the_old_pick, ("Listing", 0x1010));
        assert_eq!(cursor_after("pageup"), ("Listing", 0x1000));

        assert_eq!(
            cursor_after("x j enter"),
            ("Listing", 0x1014),
            "the next call"
        );
        assert_eq!(cursor_after("up"), ("Listing", 0x1010));
        let past_the_entry_point = cursor_after("x enter");
        assert_eq!(past_the_entry_point, ("Listing", 0x1000));
        assert_eq!(cursor_after("pagedown k"), ("Listing", 0x1014));
        assert_eq!(
            cursor_after("j x"),
            ("References", 0x1020),
            "a call to a register"
        );
    }

    #[gpui::test]
    fn commands_act_on_the_row_the_keys_picked(cx: &mut TestAppContext) {
        let shown = show(cx, testing::calling_program(), FakeSession::new(Vec::new()));
        let doc = document(cx, &shown);
        let mut cursor_after = |keys: &str| {
            cx.simulate_keystrokes(shown.0, keys);
            cx.read(|cx| doc.read(cx).address().0)
        };

        assert_eq!(cursor_after("j tab tab x"), 0x1004, "nothing was picked");
        assert_eq!(cursor_after("escape k tab tab left down x"), 0x1010);
        assert_eq!(cursor_after("escape"), 0x1010);
        assert_eq!(references(cx, &shown).as_deref(), Some("to helper"));

        cx.executor().advance_clock(Duration::from_millis(50));
        cx.simulate_keystrokes(shown.0, "shift-tab up x");
        let cursor = cx.read(|cx| doc.read(cx).address().0);
        assert_eq!(cursor, 0x1020, "dispatch, above helper in the tree");
    }

    #[gpui::test]
    fn copy_takes_what_has_the_keys(cx: &mut TestAppContext) {
        let mut program = testing::calling_program();
        let line = |text: &str, addresses| Line {
            tokens: vec![Token {
                text: text.into(),
                kind: TokenKind::Plain,
            }],
            addresses,
        };
        program.functions[1].decompilation = Some(Decompilation::Succeeded {
            signature: String::new(),
            lines: vec![
                line("int helper(void)", Vec::new()),
                line("  return 1;", vec![Address(0x1010)]),
            ],
        });
        let shown = show(cx, program, FakeSession::new(Vec::new()));
        let copied = |cx: &mut TestAppContext, action: &dyn Action| {
            cx.write_to_clipboard(ClipboardItem::new_string("nothing".into()));
            cx.update_window(shown.0, |_, window, cx| {
                window.dispatch_action(action.boxed_clone(), cx);
            })
            .unwrap();
            cx.run_until_parked();
            cx.read_from_clipboard()
                .and_then(|item| item.text())
                .unwrap()
        };
        let focus = |cx: &mut TestAppContext, pane: fn(&BinaryView, &App) -> FocusHandle| {
            let handle = cx.read(|cx| pane(shown.1.read(cx), cx));
            cx.update_window(shown.0, |_, window, cx| window.focus(&handle, cx))
                .unwrap();
            cx.run_until_parked();
        };
        let move_to = |cx: &mut TestAppContext, address| {
            document(cx, &shown).update(cx, |doc, cx| doc.move_to(Address(address), cx));
            cx.run_until_parked();
        };

        cx.simulate_keystrokes(shown.0, "secondary-c");
        let text = cx.read_from_clipboard().and_then(|item| item.text());
        assert_eq!(text.as_deref(), Some("00001000  bl helper"));
        assert_eq!(copied(cx, &CopyAddress), "00001000");
        assert_eq!(copied(cx, &CopyDecompilation), "nothing");
        assert_eq!(notice::shown(cx, shown.0), 1, "told why");

        focus(cx, |view, cx| view.symbols.focus_handle(cx));
        assert_eq!(copied(cx, &Copy), "main");
        assert_eq!(copied(cx, &CopyAddress), "00001000");

        move_to(cx, 0x1004);
        focus(cx, |view, cx| view.functions.focus_handle(cx));
        assert_eq!(copied(cx, &Copy), "main\t00001000\t\t12");
        assert_eq!(copied(cx, &CopyAddress), "00001000", "the function's");
        cx.simulate_keystrokes(shown.0, "down");
        assert_eq!(
            copied(cx, &CopyAddress),
            "00001010",
            "the picked function's"
        );
        move_to(cx, 0x1000);

        cx.simulate_keystrokes(shown.0, "x");
        focus(cx, |view, cx| view.references.focus_handle(cx));
        let row = "00001000\tmain\tbl helper\tUNCONDITIONAL_CALL";
        assert_eq!(copied(cx, &Copy), row);
        move_to(cx, 0x1004);
        assert_eq!(copied(cx, &Copy), "nothing", "no row is selected");
        assert_eq!(copied(cx, &CopyAddress), "00001004", "the cursor's");

        focus(cx, |view, cx| view.decompile.focus_handle(cx));
        move_to(cx, 0x1010);
        assert_eq!(copied(cx, &Copy), "return 1;");
        let code = "int helper(void)\n  return 1;";
        assert_eq!(copied(cx, &CopyDecompilation), code);
    }

    #[gpui::test]
    fn keys_pick_a_variable_in_the_code_to_rename_and_type(cx: &mut TestAppContext) {
        use TokenKind::{Parameter, Plain, Type, Variable};
        let line = |tokens: &[(&str, TokenKind)]| Line {
            tokens: tokens
                .iter()
                .map(|&(text, kind)| Token {
                    text: text.into(),
                    kind,
                })
                .collect(),
            addresses: Vec::new(),
        };
        let mut program = testing::demo_program();
        program.functions[0].decompilation = Some(Decompilation::Succeeded {
            signature: String::new(),
            lines: vec![
                line(&[
                    ("int main(", Plain),
                    ("char", Type),
                    (" *", Plain),
                    ("param_1", Parameter),
                    (")", Plain),
                ]),
                line(&[
                    ("  ", Plain),
                    ("uint", Type),
                    (" ", Plain),
                    ("uVar1", Variable),
                    (" [4];", Plain),
                ]),
                line(&[
                    ("  ", Plain),
                    ("uVar1", Variable),
                    (" = ", Plain),
                    ("param_1", Parameter),
                    (";", Plain),
                ]),
            ],
        });
        let session = FakeSession::new(Vec::new());
        let asked = session.asked();
        let shown = show(cx, program, session);
        let picked = |cx: &TestAppContext| {
            let variable = cx.read(|cx| shown.1.read(cx).decompile.read(cx).variable());
            variable.map(|(_, name, ty)| (name, ty))
        };
        let named = |name: &str, ty: &str| Some((name.to_owned(), ty.to_owned()));

        cx.simulate_keystrokes(shown.0, "tab");
        assert_eq!(picked(cx), None);
        cx.simulate_keystrokes(shown.0, "down down right");
        assert_eq!(picked(cx), named("uVar1", "uint[4]"));
        cx.simulate_keystrokes(shown.0, "right right");
        assert_eq!(picked(cx), named("param_1", "char *"));

        for (key, text) in [("l", "path"), ("y", "void *")] {
            cx.simulate_keystrokes(shown.0, key);
            cx.run_until_parked();
            cx.simulate_input(shown.0, text);
            cx.simulate_keystrokes(shown.0, "enter");
            cx.run_until_parked();
        }
        let change = |name: Option<&str>, ty: Option<&str>| Edit::Variables {
            function: Address(0x1000),
            changes: vec![VariableChange {
                variable: "param_1".into(),
                name: name.map(Into::into),
                ty: ty.map(Into::into),
            }],
        };
        let expected = [change(Some("path"), None), change(None, Some("void *"))];
        assert_eq!(*asked.lock().unwrap(), expected);
    }

    #[gpui::test]
    fn changes_are_listed_and_undone(cx: &mut TestAppContext) {
        let shown = show(cx, testing::demo_program(), FakeSession::new(Vec::new()));
        let doc = document(cx, &shown);
        let ids = |cx: &TestAppContext| -> Vec<u64> {
            let history = cx.read(|cx| doc.read(cx).program().history.clone());
            history.iter().map(|entry| entry.id).collect()
        };
        for address in [0x1000, 0x1004, 0x1010, 0x1014] {
            let bookmark = Edit::Bookmark {
                address: Address(address),
                on: true,
            };
            let session = cx.read(|cx| doc.read(cx).session().clone());
            let doc = doc.clone();
            drop(session.update(cx, |session, cx| session.edit(bookmark, doc, cx)));
            cx.run_until_parked();
        }
        assert_eq!(ids(cx), [1, 2, 3, 4]);

        cx.simulate_keystrokes(shown.0, "secondary-z");
        cx.run_until_parked();
        assert_eq!(ids(cx), [1, 2, 3], "the last one");

        cx.simulate_keystrokes(shown.0, "tab tab right right right right");
        assert_eq!(has_keys(cx, &shown), "Changes");
        cx.simulate_keystrokes(shown.0, "down down down secondary-z");
        cx.run_until_parked();
        assert_eq!(ids(cx), [2, 3], "the picked one");
    }

    #[gpui::test]
    fn a_string_leads_to_its_first_use(cx: &mut TestAppContext) {
        let string = |address, text: &str| ProgramString {
            address: Address(address),
            text: text.into(),
        };
        let program = Program {
            strings: vec![string(0x3000, "usage: %s"), string(0x3010, "unused")],
            references: References::new(vec![
                testing::reference(0x1014, 0x3000, ReferenceKind::Data),
                testing::reference(0x1010, 0x3006, ReferenceKind::Data),
            ]),
            ..testing::demo_program()
        };
        let shown = show(cx, program, FakeSession::new(Vec::new()));
        let doc = document(cx, &shown);
        cx.simulate_keystrokes(shown.0, "tab tab right right down");
        assert_eq!(has_keys(cx, &shown), "Strings");
        cx.simulate_keystrokes(shown.0, "x");
        assert_eq!(cx.read(|cx| doc.read(cx).address()), Address(0x1014));
        let to = references(cx, &shown);
        assert_eq!(to.as_deref(), Some(r#"to "usage: %s""#));
        let rows = cx.read(|cx| shown.1.read(cx).references.read(cx).count());
        assert_eq!(rows, 2, "one of them into the middle of the string");
    }

    #[gpui::test]
    fn x_opens_references_to_cursors_function(cx: &mut TestAppContext) {
        let shown = show(cx, testing::demo_program(), FakeSession::new(Vec::new()));
        cx.simulate_keystrokes(shown.0, "secondary-j");
        cx.simulate_keystrokes(shown.0, "x");
        assert_eq!(references(cx, &shown).as_deref(), Some("to main"));

        let mut window = VisualTestContext::from_window(shown.0, cx);
        window.run_until_parked();
        let tab = window.debug_bounds("References").unwrap();
        let target = window.debug_bounds("to main").unwrap();
        assert!(tab.left() < target.left() && target.right() <= tab.right());
    }

    #[gpui::test]
    fn showing_references_to_an_address_opens_its_list(cx: &mut TestAppContext) {
        let mut program = testing::demo_program();
        program.functions.push(reve_model::Function {
            namespace: vec!["<EXTERNAL>".into()],
            ..testing::function("strlen", 0x2000, 1)
        });
        let shown = show(cx, program, FakeSession::new(Vec::new()));
        cx.simulate_keystrokes(shown.0, "secondary-j");

        let to = Address(0x2000);
        cx.dispatch_action(shown.0, ShowReferencesTo { to });
        assert_eq!(references(cx, &shown).as_deref(), Some("to strlen"));
    }

    #[gpui::test]
    fn a_bookmark_requested_during_another_edit_says_so(cx: &mut TestAppContext) {
        let shown = show(cx, testing::demo_program(), FakeSession::new(Vec::new()));
        let doc = document(cx, &shown);
        let rename = Edit::Rename {
            entry: Address(0x1000),
            name: "start".into(),
        };
        let renamed = cx.update(|cx| {
            let session = doc.read(cx).session().clone();
            session.update(cx, |session, cx| session.edit(rename, doc.clone(), cx))
        });

        cx.dispatch_action(shown.0, ToggleBookmark);
        assert_eq!(notice::shown(cx, shown.0), 1);
        cx.read(|cx| {
            let doc = doc.read(cx);
            assert_eq!(
                doc.label(Address(0x1000)),
                "start",
                "the rename went through"
            );
            assert!(!doc.is_bookmarked(Address(0x1000)));
        });
        drop(renamed);
    }

    #[gpui::test]
    fn a_session_lost_by_an_edit_nobody_waits_for_is_still_reported(cx: &mut TestAppContext) {
        let broken = EditError::Lost(io::Error::other("worker exited"));
        let shown = show(
            cx,
            testing::demo_program(),
            FakeSession::new(vec![Err(broken)]),
        );
        assert_eq!(notice::shown(cx, shown.0), 0);

        let doc = document(cx, &shown);
        cx.update(|cx| {
            let session = doc.read(cx).session().clone();
            let bookmark = Edit::Bookmark {
                address: Address(0x1000),
                on: true,
            };
            drop(session.update(cx, |session, cx| session.edit(bookmark, doc.clone(), cx)));
        });
        assert_eq!(notice::shown(cx, shown.0), 1);
    }
}
