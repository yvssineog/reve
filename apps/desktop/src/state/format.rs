use std::ops::Range;

use gpui_kit::*;
use reve_model::{Address, Function, Instruction, Program, Site};

use crate::app::theme::ThemeColors;

pub const EOL_GAP: usize = 2;

pub struct XrefSummary {
    pub text: String,
    pub entries: Vec<XrefLink>,
}

pub struct XrefLink {
    pub range: Range<usize>,
    pub target: Option<Address>,
}

#[derive(Default)]
pub struct CodeColumns {
    pub text: String,
    pub hues: Vec<(Range<usize>, HighlightStyle)>,
    pad: usize,
}

impl CodeColumns {
    pub fn push(&mut self, cell: &str, width: usize, hue: Hsla) {
        self.pad_out();
        let start = self.text.len();
        if cell.chars().count() > width {
            let kept: String = cell.chars().take(width - 1).collect();
            self.text.push_str(kept.trim_end());
            self.text.push('…');
        } else {
            self.text.push_str(cell);
        }
        self.pad = width - self.text[start..].chars().count();
        if self.text.len() > start {
            self.hues.push((start..self.text.len(), Self::ink(hue)));
        }
    }

    pub fn pad_out(&mut self) {
        self.text.extend(std::iter::repeat_n(' ', self.pad));
        self.pad = 0;
    }

    pub fn into_text(self) -> StyledText {
        StyledText::new(self.text).with_highlights(self.hues)
    }

    /// Highlights blend over base text alpha; force opaque color then fade back to preserve translucency.
    pub fn ink(hue: Hsla) -> HighlightStyle {
        HighlightStyle {
            color: Some(Hsla { a: 1., ..hue }),
            fade_out: Some(1. - hue.a),
            ..HighlightStyle::default()
        }
    }
}

pub struct CodeFormatter;

impl CodeFormatter {
    pub fn address_digits(program: &Program) -> usize {
        let highest = program
            .functions
            .iter()
            .flat_map(|f| &f.instructions)
            .map(|i| i.address.0)
            .max()
            .unwrap_or(0);
        format!("{highest:x}").len().max(8)
    }

    pub fn hex(address: Address, digits: usize) -> String {
        format!("{:0digits$x}", address.0)
    }

    pub fn site_text(site: Site) -> String {
        match site {
            Site::EntryPoint => "Entry Point".to_owned(),
            Site::Memory(at) => format!("{:08x}", at.0),
        }
    }

    pub fn qualified_name(function: &Function) -> String {
        let mut name = function.namespace.join("::");
        if !name.is_empty() {
            name.push_str("::");
        }
        Self::simplify_templates(&(name + &function.name))
    }

    pub fn signature(function: &Function) -> String {
        function
            .signature
            .as_ref()
            .map_or_else(String::new, |signature| {
                signature.declaration(&Self::simplify_templates(&function.name))
            })
    }

    pub fn simplify_templates(name: &str) -> String {
        let mut out = String::new();
        let mut at = 0;
        while let Some((open, close)) = Self::find_template(name, at) {
            let held = &name[open + 1..close];
            out.push_str(&name[at..open]);
            out.push('<');
            if held.encode_utf16().count() <= 10 {
                out.push_str(held);
            }
            out.push('>');
            at = close + 1;
        }
        out + &name[at..]
    }

    pub fn plate(text: &str) -> String {
        match text.split_once('\n') {
            Some((first, _)) => format!("/* {}… */", first.trim_end()),
            None => format!("/* {text} */"),
        }
    }

    pub fn remark(comment: &str) -> String {
        match comment.split_once('\n') {
            Some((first, _)) => format!("; {}…", first.trim_end()),
            None => format!("; {comment}"),
        }
    }

    pub fn eol(
        columns: &mut CodeColumns,
        instruction: &Instruction,
        field_open: bool,
        colors: &ThemeColors,
    ) -> Option<CodeColumns> {
        let comment = (!field_open)
            .then(|| instruction.comment.as_deref().map(Self::remark))
            .flatten();
        let comment_cells = comment.iter().map(|text| (text.as_str(), colors.comment));
        let string_cells = instruction
            .strings
            .iter()
            .map(|line| (line.as_str(), colors.string));
        let mut beside = CodeColumns::default();
        let target = if field_open {
            columns.pad_out();
            &mut beside
        } else {
            columns
        };
        for (cell, hue) in comment_cells.chain(string_cells) {
            target.push(cell, cell.chars().count() + EOL_GAP, hue);
        }
        (field_open && !instruction.strings.is_empty()).then_some(beside)
    }

    fn find_template(name: &str, from: usize) -> Option<(usize, usize)> {
        let bytes = name.as_bytes();
        (from..bytes.len())
            .filter(|&open| bytes[open] == b'<')
            .find_map(|open| {
                let mut depth = 0;
                for (close, &byte) in bytes.iter().enumerate().skip(open + 1) {
                    match byte {
                        b'>' if depth == 0 => return Some((open, close)),
                        b'>' => depth -= 1,
                        b'<' => depth += 1,
                        _ => {}
                    }
                }
                None
            })
    }
}

#[cfg(test)]
mod tests {
    use gpui_kit::{Hsla, TestAppContext, white};
    use reve_model::{
        Address, CallingConvention, Function, Imports, Instruction, Parameter, ParameterList,
        Program, References, Signature,
    };

    use super::{CodeColumns, CodeFormatter};
    use crate::app::theme::ThemeColors;

    fn function(name: &str, entry: u64, instructions: Vec<Instruction>) -> Function {
        Function {
            name: name.into(),
            entry: Address(entry),
            size: 4 * instructions.len() as u64,
            instructions,
            namespace: Vec::new(),
            plate: None,
            signature: None,
            decompilation: None,
        }
    }

    fn instruction(addr: u64) -> Instruction {
        Instruction {
            address: Address(addr),
            size: 4,
            mnemonic: "nop".into(),
            operands: String::new(),
            bytes: vec![0; 4],
            comment: None,
            strings: Vec::new(),
        }
    }

    fn signature(
        thunk: bool,
        return_type: Option<&str>,
        convention: Option<CallingConvention>,
        parameters: Option<&[(&str, &str)]>,
    ) -> Signature {
        Signature {
            thunk,
            noreturn: false,
            return_type: return_type.map(str::to_owned),
            convention,
            parameters: parameters.map(|items| ParameterList {
                items: items
                    .iter()
                    .map(|&(ty, name)| Parameter {
                        ty: ty.into(),
                        name: name.into(),
                    })
                    .collect(),
                varargs: false,
            }),
        }
    }

    #[test]
    fn templates_simplify_past_ten_utf16_units() {
        let cases = [
            (
                "std::vector<std::__cxx11::string,std::allocator<std::__cxx11::string>>::~vector",
                "std::vector<>::~vector",
            ),
            ("pair<int,longer>", "pair<int,longer>"),
            ("pair<int,longest>", "pair<>"),
            ("cast<é123456789>", "cast<é123456789>"),
            ("a<b<c>>::d<e>", "a<b<c>>::d<e>"),
            ("operator<", "operator<"),
            ("operator<<<char,std::char_traits<char>>", "operator<<<>"),
            ("plain", "plain"),
        ];
        for (name, shown) in cases {
            assert_eq!(CodeFormatter::simplify_templates(name), shown, "{name}");
        }
    }

    #[test]
    fn signatures_format_head_simplified_name_and_params() {
        let cases = [
            (
                "_init",
                signature(
                    false,
                    Some("int"),
                    Some(CallingConvention::Stdcall),
                    Some(&[("EVP_PKEY_CTX *", "ctx")]),
                ),
            ),
            ("FUN_004043c0", signature(false, None, None, None)),
            (
                "operator.new[]",
                signature(true, Some("void *"), None, Some(&[("ulong", "param_1")])),
            ),
            (
                "put",
                signature(true, None, None, Some(&[("char", "param_1")])),
            ),
            (
                "operator<<<char,std::char_traits<char>>",
                signature(
                    false,
                    Some("basic_ostream<> *"),
                    None,
                    Some(&[("basic_ostream<> *", "param_1"), ("char *", "param_2")]),
                ),
            ),
            ("_fini", signature(false, Some("void"), None, Some(&[]))),
        ];
        let shown = cases.map(|(name, signature)| {
            let mut f = function(name, 0x1000, Vec::new());
            f.signature = Some(signature);
            CodeFormatter::signature(&f)
        });
        assert_eq!(
            shown,
            [
                "int __stdcall _init(EVP_PKEY_CTX * ctx)",
                "undefined FUN_004043c0()",
                "thunk void * operator.new[](ulong param_1)",
                "thunk undefined put(char param_1)",
                "basic_ostream<> * operator<<<>(basic_ostream<> * param_1, char * param_2)",
                "void _fini(void)",
            ]
        );
        assert_eq!(
            CodeFormatter::signature(&function("put", 0x1000, Vec::new())),
            ""
        );
    }

    #[test]
    fn comments_and_plates_show_first_line() {
        assert_eq!(
            CodeFormatter::remark("checks the magic"),
            "; checks the magic"
        );
        assert_eq!(
            CodeFormatter::remark("annobin note \nversion 3"),
            "; annobin note…"
        );
        assert_eq!(
            CodeFormatter::plate("ghidra::ATTRIB_FIRST"),
            "/* ghidra::ATTRIB_FIRST */"
        );
        assert_eq!(CodeFormatter::plate("first \nsecond"), "/* first… */");
    }

    #[test]
    fn addresses_pad_to_widest_hex_width() {
        let mut program = Program {
            name: "demo".into(),
            architecture: "x86:LE:64:default".into(),
            functions: vec![function("main", 0x1000, vec![instruction(0x1000)])],
            bookmarks: Vec::new(),
            references: References::default(),
            imports: Imports::default(),
            sha256: [0; 32],
            start: None,
        };
        assert_eq!(CodeFormatter::address_digits(&program), 8);
        program.functions[0].instructions[0].address = Address(0xffff_8000_0000_1020);
        let digits = CodeFormatter::address_digits(&program);
        assert_eq!(digits, 16);
        assert_eq!(
            CodeFormatter::hex(Address(0x1000), digits),
            "0000000000001000"
        );
    }

    #[test]
    fn columns_cut_and_pad_to_widths() {
        let mut columns = CodeColumns::default();
        let ink = white().opacity(0.5);
        columns.push("48 8b bc 24 c0 00", 5, ink);
        columns.push("", 3, ink);
        columns.push("MOV", 7, white());
        columns.push("RDI", 4, ink);
        assert_eq!(columns.text, "48 8…   MOV    RDI");
        let ranges: Vec<_> = columns.hues.iter().map(|(r, _)| r.clone()).collect();
        assert_eq!(ranges, [0..7, 10..13, 17..20]);
        let hue = columns.hues[0].1;
        assert_eq!(hue.color, Some(Hsla { a: 1., ..ink }));
        assert_eq!(hue.fade_out, Some(0.5));
    }

    #[gpui::test]
    fn strings_follow_comment_and_stay_beside_open_field(cx: &mut TestAppContext) {
        cx.update(gpui_kit::init);
        let insn = Instruction {
            strings: vec!["= \"a\"".into(), "= \"b\"".into()],
            ..instruction(0x1000)
        };
        let commented = Instruction {
            comment: Some("note".into()),
            ..insn.clone()
        };
        cx.read(|cx| {
            let colors = ThemeColors::of(cx);
            let kinds = |columns: &CodeColumns| -> Vec<_> {
                let opaque = |hue: Hsla| Some(Hsla { a: 1., ..hue });
                columns
                    .hues
                    .iter()
                    .map(|(range, style)| {
                        let kind = match style.color {
                            c if c == opaque(colors.string) => "string",
                            c if c == opaque(colors.comment) => "comment",
                            _ => "other",
                        };
                        (range.clone(), kind)
                    })
                    .collect()
            };
            let run = |insn: &Instruction, field_open| {
                let mut columns = CodeColumns::default();
                columns.push("rax", 5, colors.fg);
                let beside = CodeFormatter::eol(&mut columns, insn, field_open, &colors);
                (columns, beside)
            };

            let (closed, beside) = run(&insn, false);
            assert_eq!(closed.text, "rax  = \"a\"  = \"b\"");
            assert_eq!(
                kinds(&closed),
                [(0..3, "other"), (5..10, "string"), (12..17, "string")]
            );
            assert!(beside.is_none());
            assert_eq!(
                run(&commented, false).0.text,
                "rax  ; note  = \"a\"  = \"b\""
            );

            let (open, beside) = run(&commented, true);
            assert_eq!(open.text, "rax  ");
            let beside = beside.expect("strings remain beside open field");
            assert_eq!(beside.text, "= \"a\"  = \"b\"");
            assert_eq!(kinds(&beside), [(0..5, "string"), (7..12, "string")]);
            assert!(run(&instruction(0x1000), true).1.is_none());
        });
    }
}
