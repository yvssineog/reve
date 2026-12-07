use std::collections::HashSet;
use std::time::Duration;

use gpui_kit::base::{ScrollBounce, Tree, TreeEntry, TreeItem, TreeState};
use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::component::{ActiveTheme as _, h_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use reve_model::{Address, Function, Program};

use super::listing::Listing;
use crate::icon;
use crate::palette::Palette;

// How long the cursor rests in a function before the tree marks it.
const SETTLE: Duration = Duration::from_millis(50);

pub struct Symbols {
    listing: Entity<Listing>,
    tree: Entity<TreeState>,
    // The listing cursor's function, marked or about to be.
    current: Address,
    // The listing's edits the names are from.
    edits: usize,
    marking: Option<Task<()>>,
    _sync: Subscription,
}

impl Symbols {
    // Opens with the functions shown and the listing cursor's marked, then follows the cursor.
    pub fn new(listing: Entity<Listing>, cx: &mut Context<Self>) -> Self {
        let (names, entry, edits) = {
            let listing = listing.read(cx);
            let entry = listing.function().entry;
            (
                items(listing.program(), &HashSet::new()),
                entry,
                listing.edits(),
            )
        };
        let tree = cx.new(|cx| {
            let mut tree = TreeState::new(cx).items(names);
            mark(&mut tree, entry, cx);
            tree
        });
        let sync = cx.observe(&listing, |this, listing, cx| {
            let listing = listing.read(cx);
            let entry = listing.function().entry;
            // An edit can rename a function, which moves it among the names.
            if listing.edits() != this.edits {
                this.edits = listing.edits();
                let names = items(listing.program(), &collapsed(this.tree.read(cx)));
                let marked = this.current;
                this.tree.update(cx, |tree, cx| {
                    tree.set_items(names, cx);
                    mark(tree, marked, cx);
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
        self.tree.update(cx, |tree, cx| mark(tree, entry, cx));
    }
}

impl Render for Symbols {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let scroll = self.tree.read(cx).scroll_handle().clone();
        let listing = self.listing.clone();
        let tree = Tree::new(&self.tree)
            .item(move |ix, entry, state, _, cx| row(ix, entry, state.is_selected(), &listing, cx))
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

fn mark(tree: &mut TreeState, entry: Address, cx: &mut Context<TreeState>) {
    let id = SharedString::from(id(entry));
    if tree.selected_item().is_some_and(|item| item.id == id) {
        return;
    }
    tree.reveal_item(&id, ScrollStrategy::Nearest, cx);
    let ix = tree.index_of(&id);
    tree.set_selected_index(ix, cx);
}

fn items(program: &Program, collapsed: &HashSet<SharedString>) -> Vec<TreeItem> {
    let mut functions: Vec<_> = program.functions.iter().collect();
    functions.sort_by(|a, b| (&a.namespace, &a.name).cmp(&(&b.namespace, &b.name)));
    vec![folder(&[], "Functions", &functions, collapsed)]
}

fn folder(
    path: &[String],
    label: &str,
    functions: &[&Function],
    collapsed: &HashSet<SharedString>,
) -> TreeItem {
    let depth = path.len();
    let (here, below) =
        functions.split_at(functions.partition_point(|f| f.namespace.len() == depth));
    let folders = below
        .chunk_by(|a, b| a.namespace[depth] == b.namespace[depth])
        .map(|run| {
            let path = &run[0].namespace[..=depth];
            folder(path, &path[depth], run, collapsed)
        });
    let here = here
        .iter()
        .map(|function| TreeItem::new(id(function.entry), function.name.clone()));
    let id = format!("Functions/{}", path.join("::"));
    let open = !collapsed.contains(id.as_str());
    TreeItem::new(id, label.to_owned())
        .expanded(open)
        .children(folders.chain(here))
}

fn collapsed(tree: &TreeState) -> HashSet<SharedString> {
    let mut closed = HashSet::new();
    let mut items: Vec<_> = tree.entry(0).map(TreeEntry::item).into_iter().collect();
    while let Some(item) = items.pop() {
        if item.is_folder() && !item.is_expanded() {
            closed.insert(item.id.clone());
        }
        items.extend(&item.children);
    }
    closed
}

fn id(entry: Address) -> String {
    format!("{:08x}", entry.0)
}

// A compact row: indent, caret, icon in its hue, the label, then the function's address on
// the right. When narrow the label gives way first, cut with an ellipsis. Functions take their
// name's hue; pressing one takes every pane to it.
fn row(
    ix: usize,
    entry: &TreeEntry,
    selected: bool,
    listing: &Entity<Listing>,
    cx: &App,
) -> AnyElement {
    let theme = cx.theme();
    let item = entry.item();
    let caret = match (entry.is_folder(), entry.is_expanded()) {
        (false, _) => None,
        (true, false) => Some("caret-right"),
        (true, true) => Some("caret-down"),
    };
    let (glyph, hue, target) = if entry.is_folder() {
        ("folder-simple-duotone", theme.muted_foreground, None)
    } else {
        let target = u64::from_str_radix(&item.id, 16).ok().map(Address);
        (
            "function-duotone",
            Palette::of(cx).name(&item.label),
            target,
        )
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
                // Faint monospace at the label's size, so baselines line up. Never wraps or
                // shrinks; the label gives way instead.
                .when(target.is_some(), |row| {
                    row.child(
                        div()
                            .flex_none()
                            .ml_auto()
                            .pl_2()
                            .whitespace_nowrap()
                            .font_family(theme.mono_font_family.clone())
                            .text_color(theme.muted_foreground.opacity(0.7))
                            .child(item.id.trim_start_matches('0').to_owned()),
                    )
                }),
        )
        .when_some(target, |row, entry| {
            let listing = listing.clone();
            row.on_click(move |_, _, cx| listing.update(cx, |listing, cx| listing.go_to(entry, cx)))
        })
        .into_any_element()
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use gpui_kit::base::TreeState;
    use gpui_kit::{AppContext as _, SharedString, TestAppContext};
    use reve_model::{Address, Function, Program, References};

    use super::{collapsed, items, mark};

    #[gpui::test]
    fn functions_nest_in_their_namespaces(cx: &mut TestAppContext) {
        let function = |name: &str, namespace: &[&str], entry| Function {
            name: name.into(),
            namespace: namespace.iter().map(|&name| name.into()).collect(),
            entry: Address(entry),
            size: 0,
            instructions: Vec::new(),
            plate: None,
            signature: None,
            decompilation: None,
        };
        let program = Program {
            name: "demo".into(),
            format: "ELF".into(),
            architecture: "x86:LE:64:default".into(),
            address_size_bits: 64,
            functions: vec![
                function("main", &[], 0x1000),
                function("compare", &["<EXTERNAL>", "std"], 0x2000),
                function("reset", &["ghidra", "Sleigh"], 0x3000),
                function("compare", &["<EXTERNAL>", "std"], 0x4000),
                function("_start", &[], 0x5000),
                function("init", &["ghidra"], 0x6000),
            ],
            bookmarks: Vec::new(),
            references: References::default(),
            imports: reve_model::Imports::default(),
            sha256: [0; 32],
        };
        let closed = HashSet::from([SharedString::from("Functions/ghidra::Sleigh")]);

        let tree = cx.update(|cx| cx.new(|cx| TreeState::new(cx).items(items(&program, &closed))));
        let shown = cx.read(|cx| {
            let tree = tree.read(cx);
            (0..)
                .map_while(|ix| tree.entry(ix))
                .map(|entry| {
                    let item = entry.item();
                    format!("{}{} {}", "  ".repeat(entry.depth()), item.label, item.id)
                })
                .collect::<Vec<_>>()
        });

        assert_eq!(
            shown,
            [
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
            cx.read(|cx| collapsed(tree.read(cx))),
            closed,
            "what a rebuild keeps closed"
        );

        tree.update(cx, |tree, cx| mark(tree, Address(0x3000), cx));
        let (marked, closed) = cx.read(|cx| {
            let tree = tree.read(cx);
            (
                tree.selected_item().map(|item| item.id.clone()),
                collapsed(tree),
            )
        });
        assert_eq!(marked.as_deref(), Some("00003000"));
        assert!(closed.is_empty(), "marking opens the function's folders");
    }
}
