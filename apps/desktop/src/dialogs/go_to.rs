use std::rc::Rc;

use gpui_kit::component::ActiveTheme as _;
use gpui_kit::*;
use reve_model::{Address, Function, Import, Program};

use crate::app::actions::ShowReferencesTo;
use crate::app::assets::AppAssets;
use crate::app::theme::ThemeColors;
use crate::dialogs::picker::{
    PICKER_GLYPH, PickAction, PickerNote, PickerRow, PickerSection, QuickPicker,
};
use crate::state::Document;

const MAX_RESULTS: usize = 8;
const RESERVED_FOR_IMPORTS: usize = 2;

pub struct GoToDialog;

impl GoToDialog {
    pub fn open(document: Entity<Document>, window: &mut Window, cx: &mut App) {
        let font = cx.theme().mono_font_family.clone();
        QuickPicker::open(
            "Address or symbol",
            "No address, function or import by that name",
            font,
            move |query, cx| Self::sections(&document, query, cx),
            window,
            cx,
        );
    }

    fn sections(document: &Entity<Document>, query: &str, cx: &App) -> Vec<PickerSection> {
        let colors = ThemeColors::of(cx);
        let doc = document.read(cx);
        let explicit = query.starts_with("0x");
        let address_rows: Vec<PickerRow> = Self::parse_address(query)
            .filter(|&address| explicit || doc.spans(address))
            .and_then(|address| doc.at_or_after(address))
            .map(|(function, instruction)| PickerRow {
                icon: AppAssets::icon("cpu-duotone", PICKER_GLYPH).text_color(colors.mnemonic),
                label: doc.hex(instruction.address).into(),
                note: PickerNote::Text(function.name.clone().into()),
                pick: Self::jump(document, instruction.address),
            })
            .into_iter()
            .collect();
        let (named, imported) = Self::balance_results(
            MAX_RESULTS - address_rows.len(),
            Self::matching_functions(&doc.program().functions, query),
            Self::matching_imports(doc.program(), query),
        );
        let named_first = !explicit
            && named.first().is_some_and(|function| {
                function
                    .name
                    .to_lowercase()
                    .starts_with(&query.to_lowercase())
            });
        let function_rows = named
            .into_iter()
            .map(|function| PickerRow {
                icon: AppAssets::icon("function-duotone", PICKER_GLYPH)
                    .text_color(colors.function_name(&function.name)),
                label: function.name.clone().into(),
                note: PickerNote::Text(doc.hex(function.entry).into()),
                pick: Self::jump(document, function.entry),
            })
            .collect();
        let import_rows = imported
            .into_iter()
            .map(|(import, to)| PickerRow {
                icon: AppAssets::icon("sign-in-duotone", PICKER_GLYPH).text_color(colors.external),
                label: import.name.clone().into(),
                note: import
                    .original
                    .clone()
                    .map_or(PickerNote::None, |original| {
                        PickerNote::Text(original.into())
                    }),
                pick: Self::show_references(document, to),
            })
            .collect();
        let mut sections = vec![
            PickerSection {
                heading: "Address",
                rows: address_rows,
            },
            PickerSection {
                heading: "Functions",
                rows: function_rows,
            },
            PickerSection {
                heading: "Imports",
                rows: import_rows,
            },
        ];
        if named_first {
            sections.swap(0, 1);
        }
        sections
    }

    fn balance_results<F, I>(
        room: usize,
        mut functions: Vec<F>,
        mut imports: Vec<I>,
    ) -> (Vec<F>, Vec<I>) {
        functions.truncate(room.saturating_sub(imports.len().min(RESERVED_FOR_IMPORTS)));
        imports.truncate(room.saturating_sub(functions.len()));
        (functions, imports)
    }

    fn jump(document: &Entity<Document>, address: Address) -> PickAction {
        let document = document.clone();
        Rc::new(move |window, cx| {
            document.update(cx, |doc, cx| doc.go_to(address, cx));
            let focus = document.read(cx).focus_handle();
            window.focus(&focus, cx);
        })
    }

    fn show_references(document: &Entity<Document>, to: Address) -> PickAction {
        let document = document.clone();
        Rc::new(move |window, cx| {
            let focus = document.read(cx).focus_handle();
            window.focus(&focus, cx);
            window.dispatch_action(Box::new(ShowReferencesTo { to }), cx);
        })
    }

    fn parse_address(query: &str) -> Option<Address> {
        let digits = query.strip_prefix("0x").unwrap_or(query);
        u64::from_str_radix(digits, 16).ok().map(Address)
    }

    fn matching_functions<'a>(functions: &'a [Function], query: &str) -> Vec<&'a Function> {
        let code = functions
            .iter()
            .filter(|function| !function.instructions.is_empty());
        Self::rank_matches(code, |function| &function.name, query)
    }

    fn matching_imports<'a>(program: &'a Program, query: &str) -> Vec<(&'a Import, Address)> {
        let reachable = program
            .imports
            .iter()
            .filter_map(|import| Some((import, program.import_target(import)?)));
        Self::rank_matches(reachable, |&(import, _)| &import.name, query)
    }

    fn rank_matches<'a, T>(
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
}

#[cfg(test)]
mod tests {
    use gpui_kit::{AppContext as _, Empty, Entity, TestAppContext, WindowOptions};
    use reve_model::{
        Address, Function, Import, Imports, Instruction, Library, LibraryEntry, Program, References,
    };

    use super::GoToDialog;
    use crate::dialogs::QuickPicker;
    use crate::state::{Document, SessionController};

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
            GoToDialog::matching_functions(&functions, query)
                .into_iter()
                .map(|function| function.name.as_str())
                .collect()
        };
        assert_eq!(names("MAIN"), ["main", "main_loop", "main_a", "domain"]);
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
            architecture: "x86:LE:64:default".into(),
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

        let found: Vec<_> = GoToDialog::matching_imports(&program, "STR")
            .into_iter()
            .map(|(import, to)| (import.name.as_str(), to.0))
            .collect();
        assert_eq!(
            found,
            [("str", 0x1020), ("strlen", 0x1010), ("wcsstr", 0x1000)]
        );
    }

    #[test]
    fn imports_keep_two_rows_when_functions_would_fill_them() {
        let lengths = |(functions, imports): (Vec<u8>, Vec<u8>)| (functions.len(), imports.len());
        assert_eq!(
            lengths(GoToDialog::balance_results(8, vec![0; 20], vec![0; 5])),
            (6, 2)
        );
        assert_eq!(
            lengths(GoToDialog::balance_results(7, vec![0; 20], vec![0; 1])),
            (6, 1)
        );
        assert_eq!(
            lengths(GoToDialog::balance_results(8, vec![0; 20], Vec::new())),
            (8, 0)
        );
        assert_eq!(
            lengths(GoToDialog::balance_results(8, vec![0; 3], vec![0; 20])),
            (3, 5)
        );
    }

    fn open(cx: &mut TestAppContext, functions: Vec<Function>) -> Entity<Document> {
        let program = Program {
            name: "demo".into(),
            architecture: "x86:LE:64:default".into(),
            functions,
            bookmarks: Vec::new(),
            references: References::default(),
            imports: Imports::default(),
            sha256: [0; 32],
            start: None,
        };
        cx.update(|cx| {
            gpui_kit::init(cx);
            QuickPicker::init(cx);
            let session = cx.new(|_| SessionController::new(None));
            cx.new(|cx| Document::new(program, session, None, cx))
        })
    }

    fn offered(cx: &TestAppContext, document: &Entity<Document>, query: &str) -> Vec<String> {
        cx.read(|cx| {
            GoToDialog::sections(document, query, cx)
                .iter()
                .flat_map(|section| &section.rows)
                .map(|row| row.label.to_string())
                .collect()
        })
    }

    #[gpui::test]
    fn typing_a_hex_looking_name_and_enter_goes_to_that_function(cx: &mut TestAppContext) {
        let document = open(
            cx,
            vec![
                function("main", 0x1000, true),
                function("add", 0x1010, true),
            ],
        );
        let (window, _) = cx
            .update(|cx| {
                gpui_kit::open_window(WindowOptions::default(), cx, |_, cx| cx.new(|_| Empty))
            })
            .unwrap();
        cx.update_window(window, |_, window, cx| {
            GoToDialog::open(document.clone(), window, cx)
        })
        .unwrap();
        cx.run_until_parked();

        cx.simulate_input(window, "add");
        cx.simulate_keystrokes(window, "enter");

        assert_eq!(
            cx.read(|cx| document.read(cx).address()),
            Address(0x1010),
            "Enter on `add` lands on the function, not on the first instruction"
        );
    }

    #[gpui::test]
    fn bare_hex_is_an_address_only_inside_the_program(cx: &mut TestAppContext) {
        let low = open(
            cx,
            vec![
                function("main", 0x0a00, true),
                function("add", 0x0b00, true),
                function("tail", 0x0c00, true),
            ],
        );
        assert_eq!(offered(cx, &low, "add"), ["add", "00000b00"]);
        assert_eq!(offered(cx, &low, "ad0"), ["00000b00"]);
        assert_eq!(offered(cx, &low, "0xadd"), ["00000b00"]);
        assert_eq!(offered(cx, &low, "f"), Vec::<String>::new());
        assert_eq!(offered(cx, &low, "0xf"), ["00000a00"]);
        assert_eq!(offered(cx, &low, "c01"), Vec::<String>::new());

        let high = open(
            cx,
            vec![
                function("main", 0x1000, true),
                function("add", 0x1010, true),
                function("badge", 0x1020, true),
            ],
        );
        assert_eq!(offered(cx, &high, "add"), ["add"]);
        assert_eq!(offered(cx, &high, "bad"), ["badge"]);
        assert_eq!(offered(cx, &high, "1010"), ["00001010"]);
        assert_eq!(offered(cx, &high, "101c"), ["00001020"]);
    }

    #[test]
    fn addresses_read_as_hex() {
        assert_eq!(
            GoToDialog::parse_address("0x401000"),
            Some(Address(0x401000))
        );
        assert_eq!(GoToDialog::parse_address("401a"), Some(Address(0x401a)));
        assert_eq!(GoToDialog::parse_address("main"), None);
        assert_eq!(GoToDialog::parse_address(""), None);
    }
}
