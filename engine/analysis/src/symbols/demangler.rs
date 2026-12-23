use cpp_demangle::{DemangleOptions, Symbol as CppSymbol};

const STD_CHAR_ALIASES: &[(&str, &str)] = &[
    (
        "basic_string<char, std::char_traits<char>, std::allocator<char> >",
        "string",
    ),
    (
        "basic_ostringstream<char, std::char_traits<char>, std::allocator<char> >",
        "ostringstream",
    ),
    (
        "basic_istringstream<char, std::char_traits<char>, std::allocator<char> >",
        "istringstream",
    ),
    (
        "basic_stringstream<char, std::char_traits<char>, std::allocator<char> >",
        "stringstream",
    ),
    (
        "basic_stringbuf<char, std::char_traits<char>, std::allocator<char> >",
        "stringbuf",
    ),
    ("basic_ifstream<char, std::char_traits<char> >", "ifstream"),
    ("basic_ofstream<char, std::char_traits<char> >", "ofstream"),
    ("basic_fstream<char, std::char_traits<char> >", "fstream"),
    ("basic_filebuf<char, std::char_traits<char> >", "filebuf"),
    ("basic_istream<char, std::char_traits<char> >", "istream"),
    ("basic_ostream<char, std::char_traits<char> >", "ostream"),
    ("basic_iostream<char, std::char_traits<char> >", "iostream"),
    (
        "basic_streambuf<char, std::char_traits<char> >",
        "streambuf",
    ),
    ("basic_ios<char, std::char_traits<char> >", "ios"),
];

const GLOBAL_PREFIXES: [&str; 2] = ["_GLOBAL__sub_I_", "_GLOBAL__sub_D_"];

/// The import tree nests one level per namespace segment, and everything that walks it recurses.
const MAX_NAMESPACE_DEPTH: usize = 64;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DemangledSymbol {
    pub namespace: Vec<String>,
    pub name: String,
    pub full: String,
}

pub(crate) struct Demangler;

impl Demangler {
    pub(crate) fn is_cold_symbol(mangled: &str) -> bool {
        mangled.ends_with(".cold")
            || mangled.rsplit_once(".cold.").is_some_and(|(_, suffix)| {
                !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit())
            })
    }

    /// Strips trailing C++ member qualifiers, returning `(trimmed, saw_const_or_volatile)`.
    pub(crate) fn strip_trailing_qualifiers(mut s: &str) -> (&str, bool) {
        let mut is_const_or_volatile = false;
        loop {
            let trimmed = s.trim();
            if let Some(rest) = trimmed.strip_suffix(" const") {
                is_const_or_volatile = true;
                s = rest;
            } else if let Some(rest) = trimmed.strip_suffix(" volatile") {
                is_const_or_volatile = true;
                s = rest;
            } else if let Some(rest) = trimmed
                .strip_suffix(" &&")
                .or_else(|| trimmed.strip_suffix(" &"))
                .or_else(|| trimmed.strip_suffix(" [abi:cxx11]"))
            {
                s = rest;
            } else {
                return (trimmed, is_const_or_volatile);
            }
        }
    }

    /// Splits `a::b<c::d>::foo` on top-level `::` outside angle/paren/bracket nesting.
    pub(crate) fn split_qualified(qualified: &str) -> (Vec<String>, String) {
        let mut parts = Self::split_all_segments(qualified);
        let name = parts.pop().unwrap_or_default();
        (parts, name)
    }

    pub(crate) fn demangle(mangled: &str) -> Option<DemangledSymbol> {
        let mut inner = mangled;
        while let Some(rest) = GLOBAL_PREFIXES
            .iter()
            .find_map(|prefix| inner.strip_prefix(prefix))
        {
            inner = rest;
        }
        let mut d = Self::demangle_unprefixed(inner)?;
        if d.namespace.len() > MAX_NAMESPACE_DEPTH {
            return None;
        }
        d.name
            .insert_str(0, &mangled[..mangled.len() - inner.len()]);
        Some(d)
    }

    fn demangle_unprefixed(mangled: &str) -> Option<DemangledSymbol> {
        let (base, suffix) = Self::split_compiler_suffix(mangled);
        if let Some(rust) = Self::try_rust(base) {
            return Some(rust);
        }
        if base.starts_with("_Z") || base.starts_with("__Z") {
            let mut d = Self::try_itanium(base)?;
            if let Some(clone_suffix) = suffix
                && (clone_suffix.starts_with(".constprop")
                    || clone_suffix.starts_with(".isra")
                    || clone_suffix.starts_with(".part")
                    || clone_suffix.starts_with(".lto_priv")
                    || clone_suffix.starts_with(".cold"))
            {
                d.full = format!("{} [clone {clone_suffix}]", d.full);
            }
            return Some(d);
        }
        None
    }

    fn split_compiler_suffix(mangled: &str) -> (&str, Option<&str>) {
        match mangled.find('.') {
            Some(dot) if mangled.starts_with("_Z") || mangled.starts_with("_R") => {
                (&mangled[..dot], Some(&mangled[dot..]))
            }
            _ => (mangled, None),
        }
    }

    fn has_rust_hash(mangled: &str) -> bool {
        let Some(rest) = mangled.strip_suffix('E') else {
            return false;
        };
        let Some(pos) = rest.rfind("17h") else {
            return false;
        };
        let hash = &rest[pos + 3..];
        hash.len() == 16 && hash.bytes().all(|b| b.is_ascii_hexdigit())
    }

    fn is_operator_angle(text: &str, index: usize) -> bool {
        let prefix = &text[..index];
        prefix.ends_with("operator") || prefix.ends_with("operator<")
    }

    fn try_rust(mangled: &str) -> Option<DemangledSymbol> {
        if !mangled.starts_with("_R")
            && !(mangled.starts_with("_ZN") && Self::has_rust_hash(mangled))
        {
            return None;
        }
        let sym = rustc_demangle::try_demangle(mangled).ok()?;
        let full = format!("{sym:#}");
        let (namespace, name) = Self::split_qualified(&full);
        if name.is_empty() {
            return None;
        }
        Some(DemangledSymbol {
            namespace,
            name,
            full,
        })
    }

    fn try_itanium(mangled: &str) -> Option<DemangledSymbol> {
        let symbol = CppSymbol::new(mangled).ok()?;
        let no_params = symbol
            .demangle(&DemangleOptions::new().no_params().no_return_type())
            .ok()?;
        let full = Self::normalize_plate(&symbol.demangle(&DemangleOptions::new()).ok()?);

        if let Some(special) = Self::parse_special(&no_params, &full) {
            return Some(special);
        }

        let (cleaned, _) = Self::strip_trailing_qualifiers(&no_params);
        let (mut namespace, raw_name) = Self::split_qualified(cleaned);
        for segment in &mut namespace {
            *segment = Self::normalize_segment(segment);
        }
        let name = Self::normalize_leaf(&raw_name, namespace.last().map(String::as_str));
        if name.is_empty() {
            return None;
        }
        Some(DemangledSymbol {
            namespace,
            name,
            full,
        })
    }

    fn parse_special(no_params: &str, full: &str) -> Option<DemangledSymbol> {
        const SPECIALS: &[(&str, &str)] = &[
            ("vtable for ", "vtable"),
            ("typeinfo for ", "typeinfo"),
            ("typeinfo name for ", "typeinfo-name"),
            ("guard variable for ", "guard-variable"),
        ];
        for &(prefix, leaf) in SPECIALS {
            if let Some(target) = no_params.strip_prefix(prefix) {
                let mut namespace = Self::split_all_segments(target.trim());
                namespace.retain(|part| !part.is_empty());
                if namespace.is_empty() {
                    return None;
                }
                return Some(DemangledSymbol {
                    namespace,
                    name: leaf.to_owned(),
                    full: full.to_owned(),
                });
            }
        }
        for prefix in [
            "non-virtual thunk to ",
            "virtual thunk to ",
            "covariant return thunk to ",
        ] {
            if let Some(target) = no_params.strip_prefix(prefix) {
                let (cleaned, _) = Self::strip_trailing_qualifiers(target.trim());
                let (mut namespace, raw_name) = Self::split_qualified(cleaned);
                for segment in &mut namespace {
                    *segment = Self::normalize_segment(segment);
                }
                let name = Self::normalize_leaf(&raw_name, namespace.last().map(String::as_str));
                if !name.is_empty() {
                    return Some(DemangledSymbol {
                        namespace,
                        name,
                        full: full.to_owned(),
                    });
                }
            }
        }
        None
    }

    fn split_all_segments(qualified: &str) -> Vec<String> {
        let bytes = qualified.as_bytes();
        let mut parts = Vec::new();
        let mut start = 0;
        let mut angle = 0i32;
        let mut paren = 0i32;
        let mut bracket = 0i32;
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                b'(' => paren += 1,
                b')' => paren = (paren - 1).max(0),
                b'[' => bracket += 1,
                b']' => bracket = (bracket - 1).max(0),
                b'<' if paren == 0 && !Self::is_operator_angle(qualified, i) => angle += 1,
                b'>' if paren == 0 && angle > 0 => angle -= 1,
                b':' if angle == 0
                    && paren == 0
                    && bracket == 0
                    && i + 1 < bytes.len()
                    && bytes[i + 1] == b':' =>
                {
                    let segment = qualified[start..i].trim();
                    if !segment.is_empty() {
                        parts.push(segment.to_owned());
                    }
                    i += 2;
                    start = i;
                    continue;
                }
                _ => {}
            }
            i += 1;
        }
        let tail = qualified[start..].trim();
        if !tail.is_empty() {
            parts.push(tail.to_owned());
        }
        parts
    }

    fn normalize_segment(raw: &str) -> String {
        Self::compact_symbol(&Self::replace_std_aliases(raw))
    }

    fn replace_std_aliases(input: &str) -> String {
        if !input.contains("basic_") {
            return input.to_owned();
        }
        let mut out = input.to_owned();
        for &(long_name, short_name) in STD_CHAR_ALIASES {
            if out.contains(long_name) {
                out = out.replace(long_name, short_name);
            }
        }
        out
    }

    fn normalize_plate(full: &str) -> String {
        let mut out = Self::replace_std_aliases(full);
        if out.contains("::basic_") || out.contains("::~basic_") {
            for &(_, short_name) in STD_CHAR_ALIASES {
                let ctor_from = format!("{short_name}::basic_{short_name}(");
                if out.contains(&ctor_from) {
                    out = out.replace(&ctor_from, &format!("{short_name}::{short_name}("));
                }
                let dtor_from = format!("{short_name}::~basic_{short_name}(");
                if out.contains(&dtor_from) {
                    out = out.replace(&dtor_from, &format!("{short_name}::~{short_name}("));
                }
            }
        }
        out
    }

    fn normalize_leaf(raw: &str, parent: Option<&str>) -> String {
        if let Some(short) = parent {
            let bare = raw.strip_prefix('~').unwrap_or(raw);
            let is_dtor = raw.starts_with('~');
            if bare == format!("basic_{short}") {
                return if is_dtor {
                    format!("~{short}")
                } else {
                    short.to_owned()
                };
            }
        }

        let replaced = Self::replace_std_aliases(raw);
        if let Some(rest) = replaced.strip_prefix("operator ") {
            let rest = rest.trim();
            return format!("operator.{}", Self::compact_symbol(rest).replace(' ', "."));
        }
        if let Some(op) = Self::strip_operator_template(&replaced) {
            return op.to_owned();
        }
        Self::compact_symbol(&replaced)
    }

    fn strip_operator_template(raw: &str) -> Option<&str> {
        let rest = raw.strip_prefix("operator")?;
        for sym in [
            "<<", ">>", "<=", ">=", "==", "!=", "&&", "||", "+=", "-=", "*=", "/=", "%=", "&=",
            "|=", "^=", "->", "+", "-", "*", "/", "%", "&", "|", "^", "=", "<", ">", "!", "~",
            "()", "[]",
        ] {
            if let Some(after) = rest.strip_prefix(sym) {
                let trimmed = after.trim_start();
                if trimmed.starts_with('<') && trimmed.ends_with('>') {
                    return Some(&raw[.."operator".len() + sym.len()]);
                }
            }
        }
        None
    }

    fn compact_symbol(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let chars: Vec<char> = s.chars().collect();
        for (i, &ch) in chars.iter().enumerate() {
            if ch == ' ' {
                let prev = out.chars().last();
                let next = chars.get(i + 1).copied();
                if matches!(prev, Some(',' | '*' | '>')) || matches!(next, Some('>' | '(')) {
                    continue;
                }
                out.push('_');
            } else {
                out.push(ch);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demangles_itanium_cpp_namespaces_and_operators() {
        let d = Demangler::demangle("_ZdlPv").unwrap();
        assert!(d.namespace.is_empty());
        assert_eq!(d.name, "operator.delete");

        let d = Demangler::demangle("_ZN6ghidra7OpState3fooEi").unwrap();
        assert_eq!(d.namespace, ["ghidra", "OpState"]);
        assert_eq!(d.name, "foo");

        let d =
            Demangler::demangle("_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE6appendEPKc")
                .unwrap();
        assert_eq!(d.namespace, ["std", "__cxx11", "string"]);
        assert_eq!(d.name, "append");

        let d = Demangler::demangle("_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEED1Ev")
            .unwrap();
        assert_eq!(d.namespace, ["std", "__cxx11", "string"]);
        assert_eq!(d.name, "~string");

        let d = Demangler::demangle("_GLOBAL__sub_I__ZN6ghidra12ATTRIB_FIRSTE").unwrap();
        assert_eq!(d.namespace, ["ghidra"]);
        assert_eq!(d.name, "_GLOBAL__sub_I_ATTRIB_FIRST");
    }

    #[test]
    fn repeated_global_prefixes_do_not_overflow_the_stack() {
        let mangled = format!(
            "{}_GLOBAL__sub_D__ZN6ghidra12ATTRIB_FIRSTE",
            "_GLOBAL__sub_I_".repeat(200_000)
        );
        let d = Demangler::demangle(&mangled).unwrap();
        assert_eq!(d.namespace, ["ghidra"]);
        assert!(d.name.starts_with("_GLOBAL__sub_I__GLOBAL__sub_I_"));
        assert!(
            d.name
                .ends_with("_GLOBAL__sub_I__GLOBAL__sub_D_ATTRIB_FIRST")
        );
    }

    #[test]
    fn demangles_rust_symbols_and_skips_plain_c() {
        assert!(Demangler::demangle("main").is_none());
        assert!(Demangler::demangle("strlen").is_none());
        let d = Demangler::demangle("_ZN4core3fmt5write17h0123456789abcdefE").unwrap();
        assert_eq!(d.namespace, ["core", "fmt"]);
        assert_eq!(d.name, "write");
    }

    #[test]
    fn splits_template_operators_without_breaking_angles() {
        let (ns, name) = Demangler::split_qualified("std::vector<std::pair<int, int>>::operator<=");
        assert_eq!(ns, ["std", "vector<std::pair<int, int>>"]);
        assert_eq!(name, "operator<=");
    }
}
