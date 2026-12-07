use std::collections::HashMap;
use std::rc::Rc;
use std::time::Duration;

use gpui_kit::base::{ScrollBounce, Tree, TreeEntry, TreeItem, TreeState};
use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::component::{ActiveTheme as _, h_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use reve_model::{Address, Function, Library, LibraryEntry, Program};

use super::listing::Listing;
use crate::palette::Palette;
use crate::{ShowReferencesTo, icon};

// How long the cursor rests in a function before the tree marks it.
const SETTLE: Duration = Duration::from_millis(50);

pub struct Symbols {
    listing: Entity<Listing>,
    tree: Entity<TreeState>,
    leaves: Rc<HashMap<SharedString, Leaf>>,
    // The listing cursor's function, marked or about to be.
    current: Address,
    // The listing's edits the names are from.
    edits: usize,
    marking: Option<Task<()>>,
    _sync: Subscription,
}

#[derive(Debug, PartialEq)]
enum Leaf {
    At(Address),
    Import {
        original: Option<SharedString>,
        target: Option<Address>,
    },
}

impl Symbols {
    // Opens with the functions shown and the listing cursor's marked, then follows the cursor.
    pub fn new(listing: Entity<Listing>, cx: &mut Context<Self>) -> Self {
        let (names, leaves, entry, edits) = {
            let listing = listing.read(cx);
            let (names, leaves) = items(listing.program(), &HashMap::new());
            (names, leaves, listing.function().entry, listing.edits())
        };
        let tree = cx.new(|cx| {
            let mut tree = TreeState::new(cx).items(names);
            mark(&mut tree, &leaves, entry, cx);
            tree
        });
        let sync = cx.observe(&listing, |this, listing, cx| {
            let listing = listing.read(cx);
            let entry = listing.function().entry;
            // An edit can rename a function, which moves it among the names.
            if listing.edits() != this.edits {
                this.edits = listing.edits();
                let (names, leaves) = items(listing.program(), &folders(this.tree.read(cx)));
                this.leaves = leaves.into();
                let marked = this.current;
                let leaves = &this.leaves;
                this.tree.update(cx, |tree, cx| {
                    tree.set_items(names, cx);
                    mark(tree, leaves, marked, cx);
                });
            }
            if entry != this.current {
                this.current = entry;
                this.marking = Some(cx.spawn(async move |this, cx| {
                    cx.background_executor().timer(SETTLE).await;
                    this.update(cx, |this, cx| this.mark(cx)).ok();
                }));
            }
        });
        Self {
            listing,
            tree,
            leaves: leaves.into(),
            current: entry,
            edits,
            marking: None,
            _sync: sync,
        }
    }

    // Marks the cursor's function once the cursor rests there. Marking jumps the tree to
    // another run of names, all new text to lay out; held arrows would pay for it every step
    // and the tree would flicker through names nobody can read.
    fn mark(&mut self, cx: &mut Context<Self>) {
        let entry = self.current;
        let leaves = &self.leaves;
        self.tree
            .update(cx, |tree, cx| mark(tree, leaves, entry, cx));
    }
}

impl Render for Symbols {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let scroll = self.tree.read(cx).scroll_handle().clone();
        let listing = self.listing.clone();
        let leaves = self.leaves.clone();
        let tree = Tree::new(&self.tree)
            .item(move |ix, entry, state, _, cx| {
                row(ix, entry, state.is_selected(), &listing, &leaves, cx)
            })
            .list_style(StyleRefinement::default().flex_grow_1().size_full())
            .relative()
            .size_full();
        // Inset so the selected row's rounded fill clears the pane edges.
        div()
            .id("symbols")
            .size_full()
            .px(px(6.))
            .child(ScrollBounce::new("symbols-bounce", &scroll, tree))
            .vertical_scrollbar(&scroll)
    }
}

fn mark(
    tree: &mut TreeState,
    leaves: &HashMap<SharedString, Leaf>,
    entry: Address,
    cx: &mut Context<TreeState>,
) {
    let selected = tree.selected_item().and_then(|item| leaves.get(&item.id));
    if selected == Some(&Leaf::At(entry)) {
        return;
    }
    let id = SharedString::from(id(entry));
    tree.reveal_item(&id, ScrollStrategy::Nearest, cx);
    let ix = tree.index_of(&id);
    tree.set_selected_index(ix, cx);
}

fn items(
    program: &Program,
    open: &HashMap<SharedString, bool>,
) -> (Vec<TreeItem>, HashMap<SharedString, Leaf>) {
    let mut leaves = HashMap::new();
    let libraries: Vec<_> = program
        .imports
        .libraries()
        .iter()
        .map(|library| {
            let id = format!("Imports/{}", library.name);
            library_folder(id, library, program, open, &mut leaves)
        })
        .collect();
    let imports = TreeItem::new("Imports/", "Imports")
        .expanded(open.get("Imports/").copied().unwrap_or(false))
        .children(libraries);
    let mut functions: Vec<_> = program.functions.iter().collect();
    functions.sort_by(|a, b| (&a.namespace, &a.name).cmp(&(&b.namespace, &b.name)));
    let functions = folder(&[], "Functions", &functions, open, &mut leaves);
    (vec![imports, functions], leaves)
}

fn library_folder(
    id: String,
    library: &Library,
    program: &Program,
    open: &HashMap<SharedString, bool>,
    leaves: &mut HashMap<SharedString, Leaf>,
) -> TreeItem {
    let children: Vec<_> = library
        .entries
        .iter()
        .enumerate()
        .map(|(ix, entry)| {
            let (label, leaf) = match entry {
                LibraryEntry::Namespace(inner) => {
                    let id = format!("{id}::{}", inner.name);
                    return library_folder(id, inner, program, open, leaves);
                }
                LibraryEntry::Import(import) => (
                    &import.name,
                    Leaf::Import {
                        original: import.original.clone().map(SharedString::from),
                        target: program.import_target(import),
                    },
                ),
                LibraryEntry::Symbol { name, address } => (name, Leaf::At(*address)),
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

fn folder(
    path: &[String],
    label: &str,
    functions: &[&Function],
    open: &HashMap<SharedString, bool>,
    leaves: &mut HashMap<SharedString, Leaf>,
) -> TreeItem {
    let depth = path.len();
    let (here, below) =
        functions.split_at(functions.partition_point(|f| f.namespace.len() == depth));
    let folders: Vec<_> = below
        .chunk_by(|a, b| a.namespace[depth] == b.namespace[depth])
        .map(|run| {
            let path = &run[0].namespace[..=depth];
            folder(path, &path[depth], run, open, leaves)
        })
        .collect();
    let here = here.iter().map(|function| {
        let id = SharedString::from(id(function.entry));
        leaves.insert(id.clone(), Leaf::At(function.entry));
        TreeItem::new(id, function.name.clone())
    });
    let id = format!("Functions/{}", path.join("::"));
    let expanded = open.get(id.as_str()).copied().unwrap_or(true);
    TreeItem::new(id, label.to_owned())
        .expanded(expanded)
        .children(folders.into_iter().chain(here))
}

fn folders(tree: &TreeState) -> HashMap<SharedString, bool> {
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

fn id(entry: Address) -> String {
    format!("{:08x}", entry.0)
}

fn row(
    ix: usize,
    entry: &TreeEntry,
    selected: bool,
    listing: &Entity<Listing>,
    leaves: &HashMap<SharedString, Leaf>,
    cx: &App,
) -> AnyElement {
    let theme = cx.theme();
    let palette = Palette::of(cx);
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
        Some(Leaf::At(entry)) => (
            "function-duotone",
            palette.name(&item.label),
            Some(
                faint()
                    .flex_none()
                    .whitespace_nowrap()
                    .child(format!("{:x}", entry.0)),
            ),
        ),
        Some(Leaf::Import { original, .. }) => (
            "sign-in-duotone",
            palette.external,
            original
                .clone()
                .map(|original| faint().min_w_0().truncate().child(original)),
        ),
    };
    let selection = if theme.list.active_highlight {
        theme.list_active
    } else {
        theme.accent
    };

    h_flex()
        .id(ix)
        .h(px(24.))
        .px(px(6.))
        .rounded(px(6.))
        .text_size(px(13.))
        .text_color(theme.foreground)
        .map(|row| {
            if selected {
                row.bg(selection)
            } else {
                row.hover(|row| row.bg(theme.tokens.list_hover))
            }
        })
        .child(
            h_flex()
                .w_full()
                .gap_1()
                .pl(px(16.) * entry.depth() as f32)
                // Leaves keep an empty caret slot so their icons line up with folders'.
                .child(div().flex_none().size(px(12.)).children(
                    caret.map(|caret| icon(caret, px(12.)).text_color(theme.muted_foreground)),
                ))
                .child(icon(glyph, px(14.)).text_color(hue))
                .child(div().min_w_0().truncate().child(item.label.clone()))
                .children(note),
        )
        .map(|row| match leaf {
            Some(&Leaf::At(entry)) => {
                let listing = listing.clone();
                row.on_click(move |_, _, cx| {
                    listing.update(cx, |listing, cx| listing.go_to(entry, cx))
                })
            }
            Some(&Leaf::Import {
                target: Some(to), ..
            }) => row.on_click(move |_, window, cx| {
                window.dispatch_action(Box::new(ShowReferencesTo { to }), cx)
            }),
            _ => row,
        })
        .into_any_element()
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use gpui_kit::base::TreeState;
    use gpui_kit::{AppContext as _, Entity, SharedString, TestAppContext};
    use reve_model::{
        Address, Function, Import, Imports, Instruction, Library, LibraryEntry, Program, References,
    };

    use super::{Leaf, folders, items, mark};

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
            format: "ELF".into(),
            architecture: "x86:LE:64:default".into(),
            address_size_bits: 64,
            functions,
            bookmarks: Vec::new(),
            references: References::default(),
            imports,
            sha256: [0; 32],
            start: None,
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
                function("reset", &["ghidra", "Sleigh"], 0x3000),
                function("compare", &["<EXTERNAL>", "std"], 0x4000),
                function("_start", &[], 0x5000),
                function("init", &["ghidra"], 0x6000),
            ],
            Imports::default(),
        );
        let closed = open(&[("Functions/ghidra::Sleigh", false)]);

        let (tree_items, leaves) = items(&program, &closed);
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
                "  ghidra Functions/ghidra",
                "    Sleigh Functions/ghidra::Sleigh",
                "    init 00006000",
                "  _start 00005000",
                "  main 00001000",
            ],
            "folders, then functions, each by name; a closed folder hides what it holds"
        );
        assert_eq!(
            cx.read(|cx| folders(tree.read(cx))),
            open(&[
                ("Functions/", true),
                ("Functions/<EXTERNAL>", true),
                ("Functions/<EXTERNAL>::std", true),
                ("Functions/ghidra", true),
                ("Functions/ghidra::Sleigh", false),
            ]),
            "what a rebuild keeps"
        );

        tree.update(cx, |tree, cx| mark(tree, &leaves, Address(0x3000), cx));
        let (marked, folders) = cx.read(|cx| {
            let tree = tree.read(cx);
            (
                tree.selected_item().map(|item| item.id.clone()),
                folders(tree),
            )
        });
        assert_eq!(marked.as_deref(), Some("00003000"));
        assert!(
            folders.values().all(|&open| open),
            "marking opens the function's folders"
        );
    }

    #[gpui::test]
    fn imports_nest_as_ghidra_lists_them(cx: &mut TestAppContext) {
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
                        LibraryEntry::Symbol {
                            name: "probe_name".into(),
                            address: Address(0x1000),
                        },
                    ],
                },
                Library {
                    name: "libc.so.6".into(),
                    entries: Vec::new(),
                },
            ]),
        );

        let tree = cx
            .update(|cx| cx.new(|cx| TreeState::new(cx).items(items(&program, &HashMap::new()).0)));
        assert_eq!(
            shown(cx, &tree),
            [
                "Imports Imports/",
                "Functions Functions/",
                "  <EXTERNAL> Functions/<EXTERNAL>",
                "    probe_name 00001000",
                "  main 00002000",
            ],
            "Imports first and closed, as Ghidra's Symbol Tree starts"
        );

        let opened = open(&[
            ("Imports/", true),
            ("Imports/<EXTERNAL>", true),
            ("Imports/<EXTERNAL>::std", true),
            ("Functions/", false),
        ]);
        let (names, leaves) = items(&program, &opened);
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
                "    probe_name Imports/<EXTERNAL>#3",
                "  libc.so.6 Imports/libc.so.6",
                "Functions Functions/",
            ],
            "in the order given, namespaces among imports"
        );
        assert!(
            cx.read(|cx| !tree.read(cx).entry(7).unwrap().is_folder()),
            "an empty library has no caret"
        );
        let import = |original: Option<&str>, target: Option<u64>| Leaf::Import {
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
            ("Imports/<EXTERNAL>#3".into(), Leaf::At(Address(0x1000))),
            ("00001000".into(), Leaf::At(Address(0x1000))),
            ("00002000".into(), Leaf::At(Address(0x2000))),
        ]);
        assert_eq!(
            leaves, expected,
            "every leaf in both roots, folders left out"
        );

        let mut kept = opened.clone();
        kept.insert("Functions/<EXTERNAL>".into(), true);
        assert_eq!(
            cx.read(|cx| folders(tree.read(cx))),
            kept,
            "a rebuild keeps every folder as it is, in both categories"
        );

        tree.update(cx, |tree, cx| mark(tree, &leaves, Address(0x1000), cx));
        assert_eq!(
            cx.read(|cx| tree.read(cx).selected_item().map(|item| item.id.clone())),
            Some("00001000".into()),
            "the cursor's function is marked in Functions, not where Imports list it"
        );

        tree.update(cx, |tree, cx| {
            let ix = tree.index_of(&SharedString::from("Imports/<EXTERNAL>#3"));
            tree.set_selected_index(ix, cx);
            mark(tree, &leaves, Address(0x1000), cx);
        });
        assert_eq!(
            cx.read(|cx| tree.read(cx).selected_item().map(|item| item.id.clone())),
            Some("Imports/<EXTERNAL>#3".into()),
            "a clicked Imports symbol at the cursor's function stays selected"
        );
    }
}
