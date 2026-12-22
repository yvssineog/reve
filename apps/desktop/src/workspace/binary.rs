use gpui_kit::component::input::Copy;
use gpui_kit::component::resizable::{h_resizable, resizable_panel, v_resizable};
use gpui_kit::component::{ActiveTheme as _, v_flex};
use gpui_kit::*;
use reve_model::{Address, EngineSession, Program};

use crate::app::actions::{
    Comment, CopyAddress, CopyDecompilation, GoBack, GoForward, GoTo, RenameFunction,
    ShowReferences, ShowReferencesTo, ToggleBookmark, ToggleBottom, ToggleSidebar,
    WORKSPACE_CONTEXT,
};
use crate::app::notice;
use crate::app::theme::ThemeColors;
use crate::dialogs::{RenameDialog, go_to};
use crate::panes;
use crate::panes::bookmarks::BookmarksPane;
use crate::panes::decompile::DecompilePane;
use crate::panes::functions::FunctionsPane;
use crate::panes::listing::ListingPane;
use crate::panes::references::ReferencesPane;
use crate::panes::symbols::SymbolsPane;
use crate::state::{Document, DocumentEvent, SessionController, SessionLost};
use crate::workspace::{footer, header};

#[derive(Clone, Copy, PartialEq)]
enum BottomTab {
    Functions,
    References,
    Bookmarks,
}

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
    bookmarks: Entity<BookmarksPane>,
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
            bookmarks: cx.new(|cx| BookmarksPane::new(document.clone(), cx)),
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

    fn show_references_to(&mut self, target: Address, cx: &mut Context<Self>) {
        self.references
            .update(cx, |references, cx| references.show(target, cx));
        self.layout.bottom_tab = BottomTab::References;
        self.layout.bottom_open = true;
        cx.notify();
    }

    fn toggle_bookmark(&mut self, _: &ToggleBookmark, window: &mut Window, cx: &mut Context<Self>) {
        let saved = self.document.update(cx, Document::toggle_bookmark);
        cx.spawn_in(window, async move |_, cx| {
            if let Err(why) = saved.await {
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

    fn focus_listing(&mut self, _: &MouseDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        window.focus(&self.focus, cx);
    }

    fn render_body(&self, cx: &mut Context<Self>) -> Div {
        let Layout {
            sidebar_open,
            bottom_open,
            bottom_tab,
        } = self.layout;
        let colors = ThemeColors::of(cx);
        let theme = cx.theme();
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
                        theme,
                        "tree-structure-duotone",
                        colors.symbol,
                        "Symbol Tree",
                        Some(self.name.clone()),
                    )
                    .child(body(self.symbols.clone().into())),
                ),
            );

        let code = h_resizable("code")
            .child(
                panes::pane(theme, "cpu-duotone", colors.mnemonic, "Listing", None)
                    .child(body(self.listing.clone().into())),
            )
            .child(
                panes::pane(
                    theme,
                    "brackets-curly-duotone",
                    colors.string,
                    "Decompile",
                    Some(self.decompile.read(cx).name()),
                )
                .child(
                    body(self.decompile.clone().into())
                        .on_mouse_down(MouseButton::Left, cx.listener(Self::focus_listing)),
                ),
            );

        let tabs = [
            (BottomTab::Functions, "function-duotone", "Functions"),
            (
                BottomTab::References,
                "arrows-left-right-duotone",
                "References",
            ),
            (BottomTab::Bookmarks, "bookmark-simple-duotone", "Bookmarks"),
        ]
        .map(|(tab, glyph, title)| {
            let detail = match tab {
                BottomTab::References => self.references.read(cx).detail(cx),
                BottomTab::Functions | BottomTab::Bookmarks => None,
            };
            let picked = bottom_tab == tab;
            panes::tab(theme, glyph, colors.symbol, title, detail, picked).on_click(cx.listener(
                move |this, _, _, cx| {
                    this.layout.bottom_tab = tab;
                    cx.notify();
                },
            ))
        });
        let bottom = panes::tabbed(theme, tabs)
            .visible(bottom_open)
            .size(px(210.))
            .size_range(px(120.)..px(480.))
            .fixed()
            .child(
                body(match bottom_tab {
                    BottomTab::Functions => self.functions.clone().into(),
                    BottomTab::References => self.references.clone().into(),
                    BottomTab::Bookmarks => self.bookmarks.clone().into(),
                })
                .on_mouse_down(MouseButton::Left, cx.listener(Self::focus_listing)),
            );

        let main = resizable_panel().bg(theme.background).child(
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
            .on_action(cx.listener(|this, _: &ShowReferences, _, cx| {
                let target = this.document.read(cx).subject();
                this.show_references_to(target, cx);
            }))
            .on_action(cx.listener(|this, action: &ShowReferencesTo, _, cx| {
                this.show_references_to(action.to, cx);
            }))
            .on_action(cx.listener(|this, _: &RenameFunction, window, cx| {
                let session = this.document.read(cx).session().clone();
                RenameDialog::open(this.document.clone(), session, window, cx);
            }))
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
            .child(self.render_body(cx))
            .child(footer::render(&self.name, &self.document, cx))
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use gpui_kit::component::input::Copy;
    use gpui_kit::{
        Action, AnyWindowHandle, App, AppContext as _, ClipboardItem, Entity, FocusHandle,
        Focusable as _, TestAppContext, VisualTestContext, WindowOptions,
    };
    use reve_model::{Address, Decompilation, Edit, EditError, Line, Program, Token, TokenKind};

    use super::{BinaryView, BottomTab};
    use crate::app::actions::{CopyAddress, CopyDecompilation, ShowReferencesTo, ToggleBookmark};
    use crate::app::commands::bind_keys;
    use crate::app::notice;
    use crate::panes::listing::ListingPane;
    use crate::state::Document;
    use crate::state::testing::{self, FakeSession};

    type Shown = (AnyWindowHandle, Entity<BinaryView>);

    fn show(cx: &mut TestAppContext, program: Program, session: Box<FakeSession>) -> Shown {
        cx.update(|cx| {
            gpui_kit::init(cx);
            ListingPane::init(cx);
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
