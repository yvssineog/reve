use reve_model::{Address, Function, Program, Site};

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
    simplify_templates(&(name + &function.name))
}

pub fn signature(function: &Function) -> String {
    function
        .signature
        .as_ref()
        .map_or_else(String::new, |signature| {
            signature.declaration(&simplify_templates(&function.name))
        })
}

pub fn simplify_templates(name: &str) -> String {
    let mut out = String::new();
    let mut at = 0;
    while let Some((open, close)) = find_template(name, at) {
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

#[cfg(test)]
mod tests {
    use reve_model::{
        Address, CallingConvention, Function, Imports, Instruction, Parameter, ParameterList,
        Program, References, Signature,
    };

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
            declared: false,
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
            assert_eq!(super::simplify_templates(name), shown, "{name}");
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
            super::signature(&f)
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
        assert_eq!(super::signature(&function("put", 0x1000, Vec::new())), "");
    }

    #[test]
    fn comments_and_plates_show_first_line() {
        assert_eq!(super::remark("checks the magic"), "; checks the magic");
        assert_eq!(super::remark("annobin note \nversion 3"), "; annobin note…");
        assert_eq!(
            super::plate("ghidra::ATTRIB_FIRST"),
            "/* ghidra::ATTRIB_FIRST */"
        );
        assert_eq!(super::plate("first \nsecond"), "/* first… */");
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
            history: Vec::new(),
            strings: Vec::new(),
            call_returns: Vec::new(),
            unbounded_switches: Vec::new(),
        };
        assert_eq!(super::address_digits(&program), 8);
        program.functions[0].instructions[0].address = Address(0xffff_8000_0000_1020);
        let digits = super::address_digits(&program);
        assert_eq!(digits, 16);
        assert_eq!(super::hex(Address(0x1000), digits), "0000000000001000");
    }
}
