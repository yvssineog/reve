//! In-process GNU/Itanium C++ and Rust symbol demangling into Ghidra's `(namespace, name)`
//! structure.

use cpp_demangle::{DemangleOptions, Symbol as CppSymbol};

/// Demangled symbol split into Ghidra's namespace hierarchy and leaf name.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Demangled {
    /// Outermost-first namespace/class components (`["std", "__cxx11", "string"]`).
    pub namespace: Vec<String>,
    /// Unqualified symbol name (`"compare"`, `"operator.delete"`).
    pub name: String,
    /// Full demangled signature string when available.
    pub full: String,
}

/// Demangle a mangled GNU C++ or Rust symbol name. Returns `None` for plain C / unmangled names
/// or names that fail to demangle.
pub fn demangle_symbol(mangled: &str) -> Option<Demangled> {
    // Handle GCC global initializer/destructor wrappers: `_GLOBAL__sub_I_<mangled>` and
    // `_GLOBAL__sub_D_<mangled>`, matching Ghidra's GnuDemangler.
    for prefix in ["_GLOBAL__sub_I_", "_GLOBAL__sub_D_"] {
        if let Some(inner) = mangled.strip_prefix(prefix) {
            if let Some(mut d) = demangle_symbol(inner) {
                d.name = format!("{prefix}{}", d.name);
                return Some(d);
            }
            return None;
        }
    }
    // Strip GCC clone suffixes (e.g. `.cold`, `.constprop.0`, `.isra.0`, `.part.0`, `.lto_priv.0`)
    // before demangling, preserving clone annotations on `full` for Ghidra plate parity.
    let (base, suffix) = split_compiler_suffix(mangled);
    if let Some(rust) = try_rust(base) {
        return Some(rust);
    }
    if base.starts_with("_Z") || base.starts_with("__Z") {
        let mut d = try_itanium(base)?;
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
    // GCC appends `.part.N`, `.isra.N`, `.constprop.N`, `.cold`, `.localalias`, etc.
    match mangled.find('.') {
        Some(dot) if mangled.starts_with("_Z") || mangled.starts_with("_R") => {
            (&mangled[..dot], Some(&mangled[dot..]))
        }
        _ => (mangled, None),
    }
}

fn try_rust(mangled: &str) -> Option<Demangled> {
    if !mangled.starts_with("_R") && !(mangled.starts_with("_ZN") && has_rust_hash(mangled)) {
        return None;
    }
    let sym = rustc_demangle::try_demangle(mangled).ok()?;
    let full = format!("{sym:#}");
    let (namespace, name) = split_qualified(&full);
    if name.is_empty() {
        return None;
    }
    Some(Demangled {
        namespace,
        name,
        full,
    })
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

fn try_itanium(mangled: &str) -> Option<Demangled> {
    let symbol = CppSymbol::new(mangled).ok()?;
    // Render without parameters first to isolate the qualified name cleanly.
    let no_params = symbol
        .demangle(&DemangleOptions::new().no_params().no_return_type())
        .ok()?;
    let full = normalize_plate(&symbol.demangle(&DemangleOptions::new()).ok()?);

    // Handle special Itanium symbols (`vtable for X`, `typeinfo for X`, `guard variable for X`,
    // `non-virtual thunk to X`, `virtual thunk to X`, `construction vtable for ...`).
    if let Some(special) = parse_special(&no_params, &full) {
        return Some(special);
    }

    let cleaned = strip_trailing_qualifiers(&no_params);
    let (mut namespace, raw_name) = split_qualified(cleaned);
    for segment in &mut namespace {
        *segment = normalize_ghidra_segment(segment);
    }
    let name = normalize_ghidra_leaf(&raw_name, namespace.last().map(String::as_str));
    if name.is_empty() {
        return None;
    }
    Some(Demangled {
        namespace,
        name,
        full,
    })
}

/// Whether `mangled` is a GCC `-freorder-blocks-and-partition` cold fragment label (`.cold` or
/// `.cold.<N>`), which Ghidra treats as a label rather than a standalone function.
pub fn is_cold_symbol(mangled: &str) -> bool {
    mangled.ends_with(".cold")
        || mangled.rsplit_once(".cold.").is_some_and(|(_, suffix)| {
            !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit())
        })
}

fn parse_special(no_params: &str, full: &str) -> Option<Demangled> {
    const PREFIXES: &[(&str, &str)] = &[
        ("vtable for ", "vtable"),
        ("typeinfo for ", "typeinfo"),
        ("typeinfo name for ", "typeinfo-name"),
        ("guard variable for ", "guard-variable"),
    ];
    for &(prefix, leaf) in PREFIXES {
        if let Some(target) = no_params.strip_prefix(prefix) {
            let mut namespace = split_all_segments(target.trim());
            if namespace.is_empty() {
                return None;
            }
            // Ghidra puts `vtable` inside the class's namespace.
            let name = leaf.to_owned();
            // Keep namespace intact.
            namespace.retain(|part| !part.is_empty());
            return Some(Demangled {
                namespace,
                name,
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
            let cleaned = strip_trailing_qualifiers(target.trim());
            let (mut namespace, raw_name) = split_qualified(cleaned);
            for segment in &mut namespace {
                *segment = normalize_ghidra_segment(segment);
            }
            let name = normalize_ghidra_leaf(&raw_name, namespace.last().map(String::as_str));
            if !name.is_empty() {
                return Some(Demangled {
                    namespace,
                    name,
                    full: full.to_owned(),
                });
            }
        }
    }
    None
}

fn strip_trailing_qualifiers(mut s: &str) -> &str {
    loop {
        let trimmed = s.trim();
        let next = trimmed
            .strip_suffix(" const")
            .or_else(|| trimmed.strip_suffix(" volatile"))
            .or_else(|| trimmed.strip_suffix(" &&"))
            .or_else(|| trimmed.strip_suffix(" &"))
            .or_else(|| trimmed.strip_suffix(" [abi:cxx11]"));
        match next {
            Some(shorter) => s = shorter,
            None => return trimmed,
        }
    }
}

/// Split `a::b<c::d>::foo` on top-level `::` (outside `<...>`, `(...)`, `[...]`).
pub fn split_qualified(qualified: &str) -> (Vec<String>, String) {
    let mut parts = split_all_segments(qualified);
    let name = parts.pop().unwrap_or_default();
    (parts, name)
}

fn split_all_segments(qualified: &str) -> Vec<String> {
    let bytes = qualified.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0;
    let mut angle: i32 = 0;
    let mut paren: i32 = 0;
    let mut bracket: i32 = 0;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => paren += 1,
            b')' => paren = (paren - 1).max(0),
            b'[' => bracket += 1,
            b']' => bracket = (bracket - 1).max(0),
            b'<' if paren == 0 && !is_operator_angle(qualified, i) => angle += 1,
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

/// Avoid treating `operator<`, `operator<=`, `operator<<`, `operator->` as template angle brackets.
fn is_operator_angle(text: &str, index: usize) -> bool {
    let prefix = &text[..index];
    prefix.ends_with("operator") || prefix.ends_with("operator<")
}

/// Standard C++ `std::basic_*<char, ...>` typedefs that GNU `c++filt` / Ghidra's `GnuDemangler`
/// collapse to their short names.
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

fn normalize_ghidra_segment(raw: &str) -> String {
    compact_ghidra_symbol(&replace_std_aliases(raw))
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

/// Normalize `cpp_demangle`'s full output to match GNU `c++filt` / Ghidra plate comment style
/// (collapse `std::basic_*` typedef aliases and their constructor/destructor names while keeping
/// GNU `> >` template spacing).
fn normalize_plate(full: &str) -> String {
    let mut out = replace_std_aliases(full);
    if out.contains("::basic_") || out.contains("::~basic_") {
        for &(_, short_name) in STD_CHAR_ALIASES {
            let ctor_from = format!("{short_name}::basic_{short_name}(");
            if out.contains(&ctor_from) {
                let ctor_to = format!("{short_name}::{short_name}(");
                out = out.replace(&ctor_from, &ctor_to);
            }
            let dtor_from = format!("{short_name}::~basic_{short_name}(");
            if out.contains(&dtor_from) {
                let dtor_to = format!("{short_name}::~{short_name}(");
                out = out.replace(&dtor_from, &dtor_to);
            }
        }
    }
    out
}

/// Normalize a leaf symbol name to match Ghidra's `GnuDemangler`: collapse `basic_*` ctors/dtors
/// to their typedef alias, normalize `operator ...` to `operator....`, strip template arguments on
/// stream/symbolic operators, and apply Ghidra's symbol character rules (` ` -> `_`, no spaces
/// after `,` or before `>`).
fn normalize_ghidra_leaf(raw: &str, parent: Option<&str>) -> String {
    // Collapse `basic_string` / `~basic_string` ctors & dtors when the enclosing class collapsed.
    if let Some(short) = parent {
        let bare = raw.strip_prefix('~').unwrap_or(raw);
        let is_dtor = raw.starts_with('~');
        let basic_for_short = format!("basic_{short}");
        if bare == basic_for_short {
            return if is_dtor {
                format!("~{short}")
            } else {
                short.to_owned()
            };
        }
    }

    let replaced = replace_std_aliases(raw);
    if let Some(rest) = replaced.strip_prefix("operator ") {
        let rest = rest.trim();
        return format!("operator.{}", compact_ghidra_symbol(rest).replace(' ', "."));
    }

    // Ghidra drops template argument lists on symbolic operators like `operator<< <...>`.
    if let Some(op) = strip_operator_template(&replaced) {
        return op.to_owned();
    }

    compact_ghidra_symbol(&replaced)
}

fn strip_operator_template(raw: &str) -> Option<&str> {
    let rest = raw.strip_prefix("operator")?;
    for sym in [
        "<<", ">>", "<=", ">=", "==", "!=", "&&", "||", "+=", "-=", "*=", "/=", "%=", "&=", "|=",
        "^=", "->", "+", "-", "*", "/", "%", "&", "|", "^", "=", "<", ">", "!", "~", "()", "[]",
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

/// Apply Ghidra's `SymbolUtilities` spacing rules inside demangled template names: remove spaces
/// after commas and before closing `>`, then replace remaining whitespace with `_`.
fn compact_ghidra_symbol(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if ch == ' ' {
            let prev = out.chars().last();
            let next = chars.get(i + 1).copied();
            if prev == Some(',')
                || prev == Some('*')
                || prev == Some('>')
                || next == Some('>')
                || next == Some('(')
            {
                i += 1;
                continue;
            }
            out.push('_');
        } else {
            out.push(ch);
        }
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demangles_itanium_cpp_namespaces_and_operators() {
        let d = demangle_symbol("_ZdlPv").unwrap();
        assert!(d.namespace.is_empty());
        assert_eq!(d.name, "operator.delete");

        let d = demangle_symbol("_ZN6ghidra7OpState3fooEi").unwrap();
        assert_eq!(d.namespace, ["ghidra", "OpState"]);
        assert_eq!(d.name, "foo");

        let d = demangle_symbol("_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE6appendEPKc")
            .unwrap();
        assert_eq!(d.namespace, ["std", "__cxx11", "string"]);
        assert_eq!(d.name, "append");

        let d =
            demangle_symbol("_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEED1Ev").unwrap();
        assert_eq!(d.namespace, ["std", "__cxx11", "string"]);
        assert_eq!(d.name, "~string");

        let d = demangle_symbol("_GLOBAL__sub_I__ZN6ghidra12ATTRIB_FIRSTE").unwrap();
        assert_eq!(d.namespace, ["ghidra"]);
        assert_eq!(d.name, "_GLOBAL__sub_I_ATTRIB_FIRST");
    }

    #[test]
    fn demangles_rust_symbols_and_skips_plain_c() {
        assert!(demangle_symbol("main").is_none());
        assert!(demangle_symbol("strlen").is_none());
        let d = demangle_symbol("_ZN4core3fmt5write17h0123456789abcdefE").unwrap();
        assert_eq!(d.namespace, ["core", "fmt"]);
        assert_eq!(d.name, "write");
    }

    #[test]
    fn handles_template_operator_comparison_without_splitting_inside_angles() {
        let (ns, name) = split_qualified("std::vector<std::pair<int, int>>::operator<=");
        assert_eq!(ns, ["std", "vector<std::pair<int, int>>"]);
        assert_eq!(name, "operator<=");
    }
}
