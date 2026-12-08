use std::rc::Rc;

use gpui_kit::component::ActiveTheme as _;
use gpui_kit::*;
use reve_model::{Address, Function, Import, Program};

use crate::menu::{self, Note, Pick, Row, Section};
use crate::palette::Palette;
use crate::panes::listing::Listing;
use crate::{ShowReferencesTo, icon};

// Places Go To lists at most.
const SHOWN: usize = 8;
const KEPT_FOR_IMPORTS: usize = 2;

pub fn open(listing: Entity<Listing>, window: &mut Window, cx: &mut App) {
    let font = cx.theme().mono_font_family.clone();
    menu::open(
        "Address or symbol",
        "No address, function or import by that name",
        font,
        move |query, cx| places(&listing, query, cx),
        window,
        cx,
    );
}

fn places(listing: &Entity<Listing>, query: &str, cx: &App) -> Vec<Section> {
    let palette = Palette::of(cx);
    let view = listing.read(cx);
    let at: Vec<Row> = address(query)
        .and_then(|address| view.at_or_after(address))
        .map(|(function, instruction)| Row {
            icon: icon("cpu-duotone", menu::GLYPH).text_color(palette.mnemonic),
            label: view.hex(instruction.address).into(),
            note: Note::Text(function.name.clone().into()),
            pick: jump(listing, instruction.address),
        })
        .into_iter()
        .collect();
    let (named, imported) = functions_then_imports(
        SHOWN - at.len(),
        named(&view.program().functions, query),
        imported(view.program(), query),
    );
    let named: Vec<Row> = named
        .into_iter()
        .map(|function| Row {
            icon: icon("function-duotone", menu::GLYPH).text_color(palette.name(&function.name)),
            label: function.name.clone().into(),
            note: Note::Text(view.hex(function.entry).into()),
            pick: jump(listing, function.entry),
        })
        .collect();
    let imported = imported
        .into_iter()
        .map(|(import, to)| Row {
            icon: icon("sign-in-duotone", menu::GLYPH).text_color(palette.external),
            label: import.name.clone().into(),
            note: import
                .original
                .clone()
                .map_or(Note::None, |original| Note::Text(original.into())),
            pick: show_references(listing, to),
        })
        .collect();
    vec![
        Section {
            heading: "Address",
            rows: at,
        },
        Section {
            heading: "Functions",
            rows: named,
        },
        Section {
            heading: "Imports",
            rows: imported,
        },
    ]
}

fn functions_then_imports<F, I>(
    room: usize,
    mut functions: Vec<F>,
    mut imports: Vec<I>,
) -> (Vec<F>, Vec<I>) {
    functions.truncate(room.saturating_sub(imports.len().min(KEPT_FOR_IMPORTS)));
    imports.truncate(room.saturating_sub(functions.len()));
    (functions, imports)
}

// Jumps the listing to `address` and hands it the keyboard.
fn jump(listing: &Entity<Listing>, address: Address) -> Pick {
    let listing = listing.clone();
    Rc::new(move |window, cx| {
        listing.update(cx, |listing, cx| listing.go_to(address, cx));
        window.focus(&listing.focus_handle(cx), cx);
    })
}

fn show_references(listing: &Entity<Listing>, to: Address) -> Pick {
    let listing = listing.clone();
    Rc::new(move |window, cx| {
        window.focus(&listing.focus_handle(cx), cx);
        window.dispatch_action(Box::new(ShowReferencesTo { to }), cx);
    })
}

// The address `query` spells in hex, with or without `0x`.
fn address(query: &str) -> Option<Address> {
    let digits = query.strip_prefix("0x").unwrap_or(query);
    u64::from_str_radix(digits, 16).ok().map(Address)
}

fn named<'a>(functions: &'a [Function], query: &str) -> Vec<&'a Function> {
    let code = functions
        .iter()
        .filter(|function| !function.instructions.is_empty());
    ranked(code, |function| &function.name, query)
}

fn imported<'a>(program: &'a Program, query: &str) -> Vec<(&'a Import, Address)> {
    let reachable = program
        .imports
        .iter()
        .filter_map(|import| Some((import, program.import_target(import)?)));
    ranked(reachable, |&(import, _)| &import.name, query)
}

fn ranked<'a, T>(
    items: impl IntoIterator<Item = T>,
    name: impl Fn(&T) -> &'a str,
    query: &str,
) -> Vec<T> {
    if query.is_empty() {
        return Vec::new();
    }
    let query = query.to_lowercase();
    let mut ranked: Vec<_> = items
        .into_iter()
        .filter_map(|item| {
            let name = name(&item).to_lowercase();
            let rank = if name == query {
                0
            } else if name.starts_with(&query) {
                1
            } else if name.contains(&query) {
                2
            } else {
                return None;
            };
            Some((rank, item))
        })
        .collect();
    ranked.sort_by_key(|&(rank, _)| rank);
    ranked.into_iter().map(|(_, item)| item).collect()
}

#[cfg(test)]
mod tests {
    use reve_model::{
        Address, Function, Import, Imports, Instruction, Library, LibraryEntry, Program, References,
    };

    use super::{address, functions_then_imports, imported, named};

    fn function(name: &str, entry: u64, code: bool) -> Function {
        let instruction = Instruction {
            address: Address(entry),
            size: 4,
            mnemonic: "ret".into(),
            operands: String::new(),
            bytes: vec![0; 4],
            comment: None,
            strings: Vec::new(),
        };
        Function {
            name: name.into(),
            entry: Address(entry),
            size: 4,
            instructions: if code { vec![instruction] } else { Vec::new() },
            namespace: Vec::new(),
            plate: None,
            signature: None,
            decompilation: None,
        }
    }

    #[test]
    fn names_rank_whole_then_start_then_inside() {
        let functions = [
            function("domain", 0x1000, true),
            function("main_loop", 0x1010, true),
            function("main", 0x1020, true),
            function("FUN_00001030", 0x1030, true),
            function("mainframe", 0x2000, false),
            function("main_a", 0x2010, true),
        ];
        let names = |query| -> Vec<_> {
            named(&functions, query)
                .into_iter()
                .map(|function| function.name.as_str())
                .collect()
        };
        assert_eq!(
            names("MAIN"),
            ["main", "main_loop", "main_a", "domain"],
            "functions without code have nowhere to go, and a rank keeps address order"
        );
        assert_eq!(names("fun_"), ["FUN_00001030"]);
        assert!(names("").is_empty());
    }

    #[test]
    fn imports_rank_like_functions_and_need_somewhere_to_go() {
        let import = |name: &str, thunks: &[u64]| {
            LibraryEntry::Import(Import {
                name: name.into(),
                original: None,
                thunks: thunks.iter().copied().map(Address).collect(),
            })
        };
        let program = Program {
            name: "demo".into(),
            format: "ELF".into(),
            architecture: "x86:LE:64:default".into(),
            address_size_bits: 64,
            functions: vec![
                function("wcsstr", 0x1000, true),
                function("strlen", 0x1010, true),
                function("str", 0x1020, false),
            ],
            bookmarks: Vec::new(),
            references: References::default(),
            imports: Imports::new(vec![Library {
                name: "<EXTERNAL>".into(),
                entries: vec![
                    import("wcsstr", &[0x1000]),
                    import("strlen", &[0x1010]),
                    import("strerror", &[]),
                    import("str", &[0x1020]),
                ],
            }]),
            sha256: [0; 32],
            start: None,
        };

        let found: Vec<_> = imported(&program, "STR")
            .into_iter()
            .map(|(import, to)| (import.name.as_str(), to.0))
            .collect();
        assert_eq!(
            found,
            [("str", 0x1020), ("strlen", 0x1010), ("wcsstr", 0x1000)],
            "whole, then start, then inside; one nothing thunks is left out"
        );
    }

    #[test]
    fn imports_keep_two_rows_when_functions_would_fill_them() {
        let lengths = |(functions, imports): (Vec<u8>, Vec<u8>)| (functions.len(), imports.len());
        assert_eq!(
            lengths(functions_then_imports(8, vec![0; 20], vec![0; 5])),
            (6, 2)
        );
        assert_eq!(
            lengths(functions_then_imports(7, vec![0; 20], vec![0; 1])),
            (6, 1)
        );
        assert_eq!(
            lengths(functions_then_imports(8, vec![0; 20], Vec::new())),
            (8, 0)
        );
        assert_eq!(
            lengths(functions_then_imports(8, vec![0; 3], vec![0; 20])),
            (3, 5),
            "imports take what functions leave"
        );
    }

    #[test]
    fn addresses_read_as_hex() {
        assert_eq!(address("0x401000"), Some(Address(0x401000)));
        assert_eq!(address("401a"), Some(Address(0x401a)));
        assert_eq!(address("main"), None);
        assert_eq!(address(""), None);
    }
}
