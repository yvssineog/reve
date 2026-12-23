use std::collections::HashMap;
use std::rc::Rc;
use std::time::Duration;

use gpui_kit::base::actions::Confirm;
use gpui_kit::base::{ScrollBounce, Tree, TreeEntry, TreeItem, TreeState};
use gpui_kit::component::input::Copy;
use gpui_kit::component::scroll::{ScrollableElement as _, Scrollbar};
use gpui_kit::component::{ActiveTheme as _, h_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use reve_model::{Address, Function, Library, LibraryEntry, Program};

use crate::app::actions::{CopyAddress, GoToListing, ShowReferencesTo};
use crate::app::assets::AppAssets;
use crate::app::theme::ThemeColors;
use crate::panes::{self, Step};
use crate::state::{Document, DocumentEvent};

const ROW_HEIGHT: Pixels = px(24.);
const SETTLE_DELAY: Duration = Duration::from_millis(50);

#[derive(Clone, Debug, PartialEq)]
enum SymbolLeaf {
    Function(Address),
    Import {
        original: Option<SharedString>,
        target: Option<Address>,
    },
}

impl SymbolLeaf {
    fn address(&self) -> Option<Address> {
        match self {
            Self::Function(entry) => Some(*entry),
            Self::Import { target, .. } => *target,
        }
    }

    fn open(&self, document: &Entity<Document>, window: &mut Window, cx: &mut App) {
        match (self, self.address()) {
            (Self::Function(_), Some(to)) => document.update(cx, |doc, cx| doc.go_to(to, cx)),
            (_, Some(to)) => window.dispatch_action(Box::new(ShowReferencesTo { to }), cx),
            (_, None) => {}
        }
    }
}

pub struct SymbolsPane {
    document: Entity<Document>,
    tree: Entity<TreeState>,
    leaves: Rc<HashMap<SharedString, SymbolLeaf>>,
    current: Address,
    pending_mark: Option<Task<()>>,
    _events: Subscription,
}

impl SymbolsPane {
    pub fn new(document: Entity<Document>, cx: &mut Context<Self>) -> Self {
        let doc = document.read(cx);
        let entry = doc.function().entry;
        let (items, leaves) = SymbolTreeBuilder::build(doc.program(), &HashMap::new());
        let tree = cx.new(|cx| {
            let mut tree = TreeState::new(cx).items(items);
            SymbolTreeBuilder::select_entry(&mut tree, &leaves, entry, cx);
            if let Some(ix) = tree.selected_index() {
                tree.scroll_to_item(ix, ScrollStrategy::Center);
            }
            tree
        });
        let events = cx.subscribe(&document, Self::on_document_event);
        Self {
            document,
            tree,
            leaves: leaves.into(),
            current: entry,
            pending_mark: None,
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
        match event {
            DocumentEvent::CursorMoved(_) => {
                let entry = doc.function().entry;
                if entry != self.current {
                    self.current = entry;
                    self.pending_mark = Some(cx.spawn(async move |this, cx| {
                        cx.background_executor().timer(SETTLE_DELAY).await;
                        this.update(cx, |this, cx| this.select_current(cx)).ok();
                    }));
                }
            }
            DocumentEvent::FunctionsRenamed => {
                let open = SymbolTreeBuilder::expanded_folders(self.tree.read(cx));
                let (items, leaves) = SymbolTreeBuilder::build(doc.program(), &open);
                self.leaves = leaves.into();
                self.tree.update(cx, |tree, cx| tree.set_items(items, cx));
                self.select_current(cx);
            }
            DocumentEvent::AnnotationsChanged
            | DocumentEvent::DecompilationsFilled
            | DocumentEvent::HistoryChanged => {}
        }
    }

    fn select_current(&mut self, cx: &mut Context<Self>) {
        let entry = self.current;
        let leaves = &self.leaves;
        self.tree.update(cx, |tree, cx| {
            SymbolTreeBuilder::select_entry(tree, leaves, entry, cx)
        });
    }

    fn step(&mut self, step: &Step, _: &mut Window, cx: &mut Context<Self>) {
        self.tree.update(cx, |tree, cx| {
            let count = (0..).map_while(|ix| tree.entry(ix)).count();
            let (selected, scroll) = (tree.selected_index(), tree.scroll_handle());
            if let Some(ix) = step.target(selected, count, scroll, ROW_HEIGHT) {
                tree.scroll_to_item(ix, ScrollStrategy::Nearest);
                tree.set_selected_index(Some(ix), cx);
            }
        });
    }

    /// Runs before the tree's own handler, which then opens and closes the folders.
    fn confirm(&mut self, _: &Confirm, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(leaf) = self.selected_leaf(cx).cloned() {
            window.dispatch_action(GoToListing.boxed_clone(), cx);
            leaf.open(&self.document, window, cx);
            cx.stop_propagation();
        }
    }

    /// The selected symbol, if it leads to an address.
    fn selected_leaf(&self, cx: &App) -> Option<&SymbolLeaf> {
        let item = self.tree.read(cx).selected_item()?;
        let leaf = self.leaves.get(&item.id);
        leaf.filter(|leaf| leaf.address().is_some())
    }

    fn go_to_pick(&mut self, cx: &mut Context<Self>) {
        let picked = self.selected_leaf(cx).and_then(SymbolLeaf::address);
        if let Some(to) = picked.filter(|&to| to != self.current) {
            self.document.update(cx, |doc, cx| doc.go_to(to, cx));
        }
    }

    fn copy(&mut self, _: &Copy, _: &mut Window, cx: &mut Context<Self>) {
        if let Some(item) = self.tree.read(cx).selected_item() {
            cx.write_to_clipboard(ClipboardItem::new_string(item.label.to_string()));
        }
    }

    fn copy_address(&mut self, _: &CopyAddress, _: &mut Window, cx: &mut Context<Self>) {
        let Some(address) = self.selected_leaf(cx).and_then(SymbolLeaf::address) else {
            return cx.propagate();
        };
        let address = self.document.read(cx).hex(address);
        cx.write_to_clipboard(ClipboardItem::new_string(address));
    }

    fn render_row(
        ix: usize,
        entry: &TreeEntry,
        selected: bool,
        document: &Entity<Document>,
        leaves: &HashMap<SharedString, SymbolLeaf>,
        cx: &App,
    ) -> AnyElement {
        let theme = cx.theme();
        let colors = ThemeColors::of(cx);
        let item = entry.item();
        let leaf = leaves.get(&item.id);
        let caret = match (entry.is_folder(), entry.is_expanded()) {
            (false, _) => None,
            (true, false) => Some("caret-right"),
            (true, true) => Some("caret-down"),
        };
        let faint = || {
            div()
                .ml_auto()
                .pl_2()
                .font_family(theme.mono_font_family.clone())
                .text_color(theme.muted_foreground.opacity(0.7))
        };
        let (glyph, hue, note) = match leaf {
            None => ("folder-simple-duotone", theme.muted_foreground, None),
            Some(SymbolLeaf::Function(entry)) => (
                "function-duotone",
                colors.function_name(&item.label),
                Some(
                    faint()
                        .flex_none()
                        .whitespace_nowrap()
                        .child(format!("{:x}", entry.0)),
                ),
            ),
            Some(SymbolLeaf::Import { original, .. }) => (
                "sign-in-duotone",
                colors.external,
                original
                    .clone()
                    .map(|original| faint().min_w_0().truncate().child(original)),
            ),
        };

        let row = h_flex()
            .id(ix)
            .h(ROW_HEIGHT)
            .px(px(6.))
            .rounded(px(6.))
            .text_size(px(13.))
            .text_color(theme.foreground);
        panes::pressable(row, selected, &colors)
            .child(
                h_flex()
                    .w_full()
                    .gap_1()
                    .pl(px(16.) * entry.depth() as f32)
                    .child(div().flex_none().size(px(12.)).children(caret.map(|caret| {
                        AppAssets::icon(caret, px(12.)).text_color(theme.muted_foreground)
                    })))
                    .child(AppAssets::icon(glyph, px(14.)).text_color(hue))
                    .child(div().min_w_0().truncate().child(item.label.clone()))
                    .children(note),
            )
            .when_some(leaf.cloned(), |row, leaf| {
                let document = document.clone();
                row.on_click(move |_, window, cx| leaf.open(&document, window, cx))
            })
            .into_any_element()
    }
}

impl Focusable for SymbolsPane {
    fn focus_handle(&self, cx: &App) -> FocusHandle {
        self.tree.focus_handle(cx)
    }
}

impl Render for SymbolsPane {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let scroll = self.tree.read(cx).scroll_handle().clone();
        let document = self.document.clone();
        let leaves = self.leaves.clone();
        let (focus, current) = (self.focus_handle(cx), SymbolLeaf::Function(self.current));
        let tree = Tree::new(&self.tree)
            .item(move |ix, entry, state, window, cx| {
                let marked = if focus.is_focused(window) {
                    state.is_selected()
                } else {
                    leaves.get(&entry.item().id) == Some(&current)
                };
                Self::render_row(ix, entry, marked, &document, &leaves, cx)
            })
            .list_style(StyleRefinement::default().flex_grow_1().size_full())
            .relative()
            .size_full();
        panes::act_on_pick(div(), Self::go_to_pick, cx)
            .id("symbols")
            .size_full()
            .key_context(panes::CONTEXT)
            .on_action(cx.listener(Self::step))
            .capture_action(cx.listener(Self::confirm))
            .on_action(cx.listener(Self::copy))
            .on_action(cx.listener(Self::copy_address))
            .pl(px(6.))
            .pr(Scrollbar::width())
            .child(ScrollBounce::new("symbols-bounce", &scroll, tree))
            .vertical_scrollbar(&scroll)
    }
}

struct SymbolTreeBuilder;

impl SymbolTreeBuilder {
    fn build(
        program: &Program,
        open: &HashMap<SharedString, bool>,
    ) -> (Vec<TreeItem>, HashMap<SharedString, SymbolLeaf>) {
        let mut leaves = HashMap::new();
        let libraries: Vec<_> = program
            .imports
            .libraries()
            .iter()
            .map(|library| {
                let id = format!("Imports/{}", library.name);
                Self::library_folder(id, library, program, open, &mut leaves)
            })
            .collect();
        let imports = TreeItem::new("Imports/", "Imports")
            .expanded(open.get("Imports/").copied().unwrap_or(false))
            .children(libraries);
        let mut functions: Vec<_> = program.functions.iter().collect();
        functions.sort_by(|a, b| (&a.namespace, &a.name).cmp(&(&b.namespace, &b.name)));
        let functions = Self::function_folder(&[], "Functions", &functions, open, &mut leaves);
        (vec![imports, functions], leaves)
    }

    fn select_entry(
        tree: &mut TreeState,
        leaves: &HashMap<SharedString, SymbolLeaf>,
        entry: Address,
        cx: &mut Context<TreeState>,
    ) {
        let selected = tree.selected_item().and_then(|item| leaves.get(&item.id));
        if selected == Some(&SymbolLeaf::Function(entry)) {
            return;
        }
        let id = SharedString::from(Self::entry_id(entry));
        tree.reveal_item(&id, ScrollStrategy::Nearest, cx);
        let ix = tree.index_of(&id);
        tree.set_selected_index(ix, cx);
    }

    fn expanded_folders(tree: &TreeState) -> HashMap<SharedString, bool> {
        let mut open = HashMap::new();
        let mut items: Vec<_> = (0..)
            .map_while(|ix| tree.entry(ix))
            .filter(|entry| entry.is_root())
            .map(TreeEntry::item)
            .collect();
        while let Some(item) = items.pop() {
            if item.is_folder() {
                open.insert(item.id.clone(), item.is_expanded());
            }
            items.extend(&item.children);
        }
        open
    }

    fn library_folder(
        id: String,
        library: &Library,
        program: &Program,
        open: &HashMap<SharedString, bool>,
        leaves: &mut HashMap<SharedString, SymbolLeaf>,
    ) -> TreeItem {
        let children: Vec<_> = library
            .entries
            .iter()
            .enumerate()
            .map(|(ix, entry)| {
                let (label, leaf) = match entry {
                    LibraryEntry::Namespace(inner) => {
                        let id = format!("{id}::{}", inner.name);
                        return Self::library_folder(id, inner, program, open, leaves);
                    }
                    LibraryEntry::Import(import) => (
                        &import.name,
                        SymbolLeaf::Import {
                            original: import.original.clone().map(SharedString::from),
                            target: program.import_target(import),
                        },
                    ),
                };
                let id = SharedString::from(format!("{id}#{ix}"));
                leaves.insert(id.clone(), leaf);
                TreeItem::new(id, label.clone())
            })
            .collect();
        let expanded = open.get(id.as_str()).copied().unwrap_or(false);
        TreeItem::new(id, library.name.clone())
            .expanded(expanded)
            .children(children)
    }

    fn function_folder(
        path: &[String],
        label: &str,
        functions: &[&Function],
        open: &HashMap<SharedString, bool>,
        leaves: &mut HashMap<SharedString, SymbolLeaf>,
    ) -> TreeItem {
        let depth = path.len();
        let (here, below) =
            functions.split_at(functions.partition_point(|f| f.namespace.len() == depth));
        let folders: Vec<_> = below
            .chunk_by(|a, b| a.namespace[depth] == b.namespace[depth])
            .map(|run| {
                let path = &run[0].namespace[..=depth];
                Self::function_folder(path, &path[depth], run, open, leaves)
            })
            .collect();
        let here = here.iter().map(|function| {
            let id = SharedString::from(Self::entry_id(function.entry));
            leaves.insert(id.clone(), SymbolLeaf::Function(function.entry));
            TreeItem::new(id, function.name.clone())
        });
        let id = format!("Functions/{}", path.join("::"));
        let expanded = open.get(id.as_str()).copied().unwrap_or(true);
        TreeItem::new(id, label.to_owned())
            .expanded(expanded)
            .children(folders.into_iter().chain(here))
    }

    fn entry_id(entry: Address) -> String {
        format!("{:08x}", entry.0)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::rc::Rc;

    use gpui_kit::base::TreeState;
    use gpui_kit::{
        AppContext as _, Entity, Focusable as _, ScrollStrategy, SharedString, TestAppContext,
        WindowOptions,
    };
    use reve_model::{
        Address, Changes, Function, FunctionChange, Import, Imports, Instruction, Library,
        LibraryEntry, Program, References,
    };

    use super::{SymbolLeaf, SymbolTreeBuilder, SymbolsPane};
    use crate::panes;
    use crate::state::testing;

    fn function(name: &str, namespace: &[&str], entry: u64) -> Function {
        Function {
            name: name.into(),
            namespace: namespace.iter().map(|&name| name.into()).collect(),
            entry: Address(entry),
            size: 0,
            instructions: Vec::new(),
            plate: None,
            signature: None,
            decompilation: None,
        }
    }

    fn program(functions: Vec<Function>, imports: Imports) -> Program {
        Program {
            name: "demo".into(),
            architecture: "x86:LE:64:default".into(),
            functions,
            bookmarks: Vec::new(),
            references: References::default(),
            imports,
            sha256: [0; 32],
            start: None,
            history: Vec::new(),
            strings: Vec::new(),
            call_returns: Vec::new(),
            unbounded_switches: Vec::new(),
        }
    }

    fn open(folders: &[(&str, bool)]) -> HashMap<SharedString, bool> {
        folders
            .iter()
            .map(|&(id, open)| (SharedString::from(id), open))
            .collect()
    }

    fn shown(cx: &TestAppContext, tree: &Entity<TreeState>) -> Vec<String> {
        cx.read(|cx| {
            let tree = tree.read(cx);
            (0..)
                .map_while(|ix| tree.entry(ix))
                .map(|entry| {
                    let item = entry.item();
                    format!("{}{} {}", "  ".repeat(entry.depth()), item.label, item.id)
                })
                .collect()
        })
    }

    #[gpui::test]
    fn functions_nest_in_their_namespaces(cx: &mut TestAppContext) {
        let program = program(
            vec![
                function("main", &[], 0x1000),
                function("compare", &["<EXTERNAL>", "std"], 0x2000),
                function("reset", &["app", "Sleigh"], 0x3000),
                function("compare", &["<EXTERNAL>", "std"], 0x4000),
                function("_start", &[], 0x5000),
                function("init", &["app"], 0x6000),
            ],
            Imports::default(),
        );
        let closed = open(&[("Functions/app::Sleigh", false)]);

        let (tree_items, leaves) = SymbolTreeBuilder::build(&program, &closed);
        let tree = cx.update(|cx| cx.new(|cx| TreeState::new(cx).items(tree_items)));

        assert_eq!(
            shown(cx, &tree),
            [
                "Imports Imports/",
                "Functions Functions/",
                "  <EXTERNAL> Functions/<EXTERNAL>",
                "    std Functions/<EXTERNAL>::std",
                "      compare 00002000",
                "      compare 00004000",
                "  app Functions/app",
                "    Sleigh Functions/app::Sleigh",
                "    init 00006000",
                "  _start 00005000",
                "  main 00001000",
            ],
        );
        assert_eq!(
            cx.read(|cx| SymbolTreeBuilder::expanded_folders(tree.read(cx))),
            open(&[
                ("Functions/", true),
                ("Functions/<EXTERNAL>", true),
                ("Functions/<EXTERNAL>::std", true),
                ("Functions/app", true),
                ("Functions/app::Sleigh", false),
            ]),
        );

        tree.update(cx, |tree, cx| {
            SymbolTreeBuilder::select_entry(tree, &leaves, Address(0x3000), cx)
        });
        let (marked, folders) = cx.read(|cx| {
            let tree = tree.read(cx);
            (
                tree.selected_item().map(|item| item.id.clone()),
                SymbolTreeBuilder::expanded_folders(tree),
            )
        });
        assert_eq!(marked.as_deref(), Some("00003000"));
        assert!(folders.values().all(|&open| open));
    }

    #[gpui::test]
    fn imports_nest_by_library_and_namespace(cx: &mut TestAppContext) {
        let import = |name: &str, original: Option<&str>, thunks: &[u64]| {
            LibraryEntry::Import(Import {
                name: name.into(),
                original: original.map(str::to_owned),
                thunks: thunks.iter().copied().map(Address).collect(),
            })
        };
        let plt = Function {
            instructions: vec![Instruction {
                address: Address(0x1000),
                size: 6,
                mnemonic: "JMP".into(),
                operands: "qword ptr [0x6b9018]".into(),
                bytes: vec![0; 6],
                comment: None,
                strings: Vec::new(),
            }],
            ..function("probe_name", &["<EXTERNAL>"], 0x1000)
        };
        let program = program(
            vec![plt, function("main", &[], 0x2000)],
            Imports::new(vec![
                Library {
                    name: "<EXTERNAL>".into(),
                    entries: vec![
                        import("sqrt", None, &[]),
                        LibraryEntry::Namespace(Library {
                            name: "std".into(),
                            entries: vec![import("compare", Some("_ZNKSs7compareEPKc"), &[])],
                        }),
                        import("strlen", None, &[0x1000]),
                    ],
                },
                Library {
                    name: "libc.so.6".into(),
                    entries: Vec::new(),
                },
            ]),
        );

        let tree = cx.update(|cx| {
            cx.new(|cx| {
                TreeState::new(cx).items(SymbolTreeBuilder::build(&program, &HashMap::new()).0)
            })
        });
        assert_eq!(
            shown(cx, &tree),
            [
                "Imports Imports/",
                "Functions Functions/",
                "  <EXTERNAL> Functions/<EXTERNAL>",
                "    probe_name 00001000",
                "  main 00002000",
            ],
        );

        let opened = open(&[
            ("Imports/", true),
            ("Imports/<EXTERNAL>", true),
            ("Imports/<EXTERNAL>::std", true),
            ("Functions/", false),
        ]);
        let (names, leaves) = SymbolTreeBuilder::build(&program, &opened);
        tree.update(cx, |tree, cx| tree.set_items(names, cx));
        assert_eq!(
            shown(cx, &tree),
            [
                "Imports Imports/",
                "  <EXTERNAL> Imports/<EXTERNAL>",
                "    sqrt Imports/<EXTERNAL>#0",
                "    std Imports/<EXTERNAL>::std",
                "      compare Imports/<EXTERNAL>::std#0",
                "    strlen Imports/<EXTERNAL>#2",
                "  libc.so.6 Imports/libc.so.6",
                "Functions Functions/",
            ],
        );
        assert!(cx.read(|cx| !tree.read(cx).entry(6).unwrap().is_folder()));
        let import = |original: Option<&str>, target: Option<u64>| SymbolLeaf::Import {
            original: original.map(SharedString::from),
            target: target.map(Address),
        };
        let expected = HashMap::from([
            ("Imports/<EXTERNAL>#0".into(), import(None, None)),
            (
                "Imports/<EXTERNAL>::std#0".into(),
                import(Some("_ZNKSs7compareEPKc"), None),
            ),
            ("Imports/<EXTERNAL>#2".into(), import(None, Some(0x1000))),
            ("00001000".into(), SymbolLeaf::Function(Address(0x1000))),
            ("00002000".into(), SymbolLeaf::Function(Address(0x2000))),
        ]);
        assert_eq!(leaves, expected);

        let mut kept = opened.clone();
        kept.insert("Functions/<EXTERNAL>".into(), true);
        assert_eq!(
            cx.read(|cx| SymbolTreeBuilder::expanded_folders(tree.read(cx))),
            kept,
        );

        tree.update(cx, |tree, cx| {
            SymbolTreeBuilder::select_entry(tree, &leaves, Address(0x1000), cx)
        });
        assert_eq!(
            cx.read(|cx| tree.read(cx).selected_item().map(|item| item.id.clone())),
            Some("00001000".into()),
        );
    }

    #[gpui::test]
    fn the_tree_opens_around_the_cursors_function(cx: &mut TestAppContext) {
        let document = testing::open(cx, testing::demo_program());
        let pane = cx.update(|cx| cx.new(|cx| SymbolsPane::new(document, cx)));
        let shown = cx.read(|cx| {
            let tree = pane.read(cx).tree.read(cx);
            let to = tree.scroll_handle().0.borrow().deferred_scroll_to_item;
            to.map(|to| (to.item_index, to.strategy))
        });
        assert_eq!(shown, Some((3, ScrollStrategy::Center)), "main");
    }

    #[gpui::test]
    fn keys_pick_a_symbol_and_enter_goes_there_or_folds(cx: &mut TestAppContext) {
        let document = testing::open(cx, testing::demo_program());
        let (window, pane) = cx
            .update(|cx| {
                gpui_kit::init(cx);
                panes::init(cx);
                gpui_kit::open_window(WindowOptions::default(), cx, |window, cx| {
                    let pane = cx.new(|cx| SymbolsPane::new(document.clone(), cx));
                    window.focus(&pane.focus_handle(cx), cx);
                    pane
                })
            })
            .unwrap();
        let after = |cx: &mut TestAppContext, keys: &str| {
            cx.simulate_keystrokes(window, keys);
            cx.read(|cx| {
                let tree = pane.read(cx).tree.read(cx);
                let picked = tree.selected_item().map(|item| item.label.to_string());
                (picked.unwrap(), document.read(cx).address().0)
            })
        };

        assert_eq!(after(cx, "down j"), ("main".into(), 0x1000), "the last");
        assert_eq!(after(cx, "up"), ("helper".into(), 0x1000));
        assert_eq!(after(cx, "enter"), ("helper".into(), 0x1010));
        assert_eq!(after(cx, "pageup k"), ("Imports".into(), 0x1010));
        assert_eq!(after(cx, "j enter"), ("Functions".into(), 0x1010));
        let tree = cx.read(|cx| pane.read(cx).tree.clone());
        let folded = ["Imports Imports/", "Functions Functions/"];
        assert_eq!(shown(cx, &tree), folded);
    }

    #[gpui::test]
    fn only_a_rename_rebuilds_the_tree(cx: &mut TestAppContext) {
        let document = testing::open(cx, testing::demo_program());
        let pane = cx.update(|cx| cx.new(|cx| SymbolsPane::new(document.clone(), cx)));
        let leaves = |cx: &TestAppContext| cx.read(|cx| pane.read(cx).leaves.clone());
        let built = leaves(cx);

        let annotations = Changes {
            comments: vec![(Address(0x1000), Some("entry".into()))],
            bookmarks: vec![(Address(0x1004), true)],
            ..Changes::default()
        };
        document.update(cx, |doc, cx| doc.apply(&annotations, cx));
        assert!(
            Rc::ptr_eq(&built, &leaves(cx)),
            "a comment or bookmark leaves the tree as built"
        );

        let rename = Changes {
            functions: vec![FunctionChange {
                entry: Address(0x1010),
                name: "parse".into(),
                signature: None,
                decompilation: None,
            }],
            ..Changes::default()
        };
        document.update(cx, |doc, cx| doc.apply(&rename, cx));
        assert!(!Rc::ptr_eq(&built, &leaves(cx)));
        let tree = cx.read(|cx| pane.read(cx).tree.clone());
        assert_eq!(
            shown(cx, &tree),
            [
                "Imports Imports/",
                "Functions Functions/",
                "  main 00001000",
                "  parse 00001010",
            ],
        );
    }
}
