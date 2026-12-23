use std::collections::HashSet;

use iced_x86::{FlowControl, Instruction as IcedInstruction, Mnemonic, OpKind, Register};
use reve_model::{CallingConvention, Parameter, ParameterList, Signature};

use crate::{
    elf::{DiscoveredFunction, ElfImage},
    passes::libc::LibcSignatures,
    symbols::Demangler,
    x86::registers::{gpr_index, is_pure_dest_write, is_read_only_dest, xmm_arg_index},
};

struct ParsedCpp<'a> {
    return_type: Option<&'a str>,
    params: Vec<&'a str>,
    has_param_parens: bool,
    is_const_or_volatile: bool,
}

pub(crate) struct SignatureAnalyzer {
    known_classes: HashSet<Vec<String>>,
}

impl SignatureAnalyzer {
    pub(crate) fn new(elf: &ElfImage, functions: &[DiscoveredFunction]) -> Self {
        let mut known_classes = HashSet::new();

        for sym in &elf.symbols {
            if let Some(d) = &sym.demangled
                && matches!(d.name.as_str(), "vtable" | "typeinfo" | "typeinfo-name")
                && !d.namespace.is_empty()
            {
                known_classes.insert(d.namespace.clone());
            }
        }

        for func in functions {
            let ns = Self::strip_external(&func.namespace);
            if ns.is_empty() {
                continue;
            }
            let class_name = ns.last().unwrap().as_str();
            let is_ctor_or_dtor =
                func.name == class_name || func.name.strip_prefix('~') == Some(class_name);
            let is_const_method = func
                .demangled
                .as_ref()
                .is_some_and(|d| Self::parse_cpp(&d.full).is_some_and(|p| p.is_const_or_volatile));
            if is_ctor_or_dtor || is_const_method {
                known_classes.insert(ns.to_vec());
            }
        }

        Self { known_classes }
    }

    pub(crate) fn build(
        &self,
        discovered: &DiscoveredFunction,
        decoded: &[IcedInstruction],
        is_noreturn: bool,
    ) -> (Option<String>, Signature) {
        let plate = (!discovered.is_thunk)
            .then(|| discovered.demangled.as_ref().map(|d| d.full.clone()))
            .flatten();

        let unknown = Signature {
            thunk: discovered.is_thunk,
            noreturn: is_noreturn,
            declared: false,
            return_type: None,
            convention: None,
            parameters: None,
        };

        if discovered.demangled.is_none()
            && let Some((return_type, convention, parameters)) =
                LibcSignatures::lookup(&discovered.name, discovered.is_thunk)
        {
            return (
                plate,
                Signature {
                    return_type: Some(return_type.to_owned()),
                    convention,
                    parameters: Some(parameters),
                    ..unknown
                },
            );
        }

        if let Some(d) = &discovered.demangled
            && let Some(parsed) = Self::parse_cpp(&d.full)
        {
            return (
                plate,
                self.build_cpp_signature(discovered, decoded, parsed, unknown),
            );
        }

        (plate, unknown)
    }

    fn build_cpp_signature(
        &self,
        discovered: &DiscoveredFunction,
        decoded: &[IcedInstruction],
        parsed: ParsedCpp<'_>,
        unknown: Signature,
    ) -> Signature {
        let ns = Self::strip_external(&discovered.namespace);
        let is_top_std = ns.len() == 1 && ns[0].eq_ignore_ascii_case("std");
        let is_in_std = ns
            .last()
            .is_some_and(|last| last.eq_ignore_ascii_case("std"));
        let class_name = ns.last().map(String::as_str);
        let short_class = class_name.map(Self::simplify_short_name);
        let is_ctor = short_class
            .as_deref()
            .is_some_and(|c| discovered.name == c || discovered.name.starts_with(&format!("{c}<")));
        let is_dtor = short_class
            .as_deref()
            .is_some_and(|c| discovered.name.strip_prefix('~') == Some(c));
        let is_operator = discovered.name.starts_with("operator");

        if discovered.name.starts_with("_GLOBAL__sub_I_")
            || discovered.name.starts_with("_GLOBAL__sub_D_")
        {
            return Signature {
                convention: Some(CallingConvention::Stdcall),
                parameters: Some(ParameterList::default()),
                ..unknown
            };
        }

        let is_thiscall = if ns.is_empty() || is_in_std {
            false
        } else if is_ctor || is_dtor || (is_operator && parsed.params.len() <= 1) {
            true
        } else if !discovered.is_thunk && !is_top_std {
            let (int_live, fp_live) = Self::live_in_arg_counts(decoded);
            let (exp_int, exp_fp) = Self::count_expected_arg_regs(&parsed.params);
            int_live + fp_live > exp_int + exp_fp
                || int_live > exp_int
                || (parsed.is_const_or_volatile && int_live > 0)
                || (self.known_classes.contains(ns)
                    && decoded
                        .first()
                        .is_some_and(|i| i.flow_control() == FlowControl::UnconditionalBranch))
        } else {
            false
        };

        let return_type = if matches!(discovered.name.as_str(), "operator.new" | "operator.new[]") {
            Some("void *".to_owned())
        } else if matches!(
            discovered.name.as_str(),
            "operator.delete" | "operator.delete[]"
        ) {
            Some("void".to_owned())
        } else {
            parsed.return_type.map(Self::format_type)
        };

        let convention = if is_thiscall {
            Some(CallingConvention::Thiscall)
        } else if !discovered.is_thunk && !is_top_std && parsed.has_param_parens {
            Some(CallingConvention::Stdcall)
        } else {
            None
        };

        let mut parameters = ParameterList::default();
        if is_thiscall && let Some(cls) = class_name {
            parameters.items.push(Parameter {
                ty: format!("{} *", Self::simplify_short_name(cls)),
                name: "this".to_owned(),
            });
        }
        let mut param_num = 1usize;
        for raw_ty in parsed.params {
            let trimmed = raw_ty.trim();
            if trimmed.is_empty() || trimmed == "void" {
                continue;
            }
            if trimmed == "..." {
                parameters.varargs = true;
                continue;
            }
            parameters.items.push(Parameter {
                ty: Self::format_type(trimmed),
                name: format!("param_{param_num}"),
            });
            param_num += 1;
        }
        let listed = parsed.has_param_parens || !parameters.items.is_empty() || parameters.varargs;

        Signature {
            return_type,
            convention,
            parameters: listed.then_some(parameters),
            ..unknown
        }
    }

    fn strip_external(ns: &[String]) -> &[String] {
        if ns.first().map(String::as_str) == Some("<EXTERNAL>") {
            &ns[1..]
        } else {
            ns
        }
    }

    fn live_in_arg_counts(decoded: &[IcedInstruction]) -> (usize, usize) {
        // SysV AMD64 integer argument register slots: RDI, RSI, RDX, RCX, R8, R9.
        const INT_ARG_SLOTS: [usize; 6] = [7, 6, 2, 1, 8, 9];

        let mut written_int = 0u16;
        let mut read_int = 0u16;
        let mut written_xmm = 0u8;
        let mut read_xmm = 0u8;
        let mut seen_branch = false;

        for insn in decoded.iter().take(128) {
            let mnem = insn.mnemonic();
            match insn.flow_control() {
                FlowControl::Call | FlowControl::IndirectCall | FlowControl::Return => {
                    if !seen_branch {
                        break;
                    }
                    continue;
                }
                _ => {}
            }

            let op_count = insn.op_count();
            let is_zero_idiom = matches!(
                mnem,
                Mnemonic::Xor | Mnemonic::Pxor | Mnemonic::Xorps | Mnemonic::Xorpd
            ) && op_count == 2
                && insn.op0_kind() == OpKind::Register
                && insn.op1_kind() == OpKind::Register
                && insn.op0_register() == insn.op1_register();

            for op_idx in 0..op_count {
                match insn.op_kind(op_idx) {
                    OpKind::Memory => {
                        Self::mark_read(
                            insn.memory_base(),
                            written_int,
                            &mut read_int,
                            written_xmm,
                            &mut read_xmm,
                        );
                        Self::mark_read(
                            insn.memory_index(),
                            written_int,
                            &mut read_int,
                            written_xmm,
                            &mut read_xmm,
                        );
                    }
                    OpKind::Register
                        if !is_zero_idiom && !(op_idx == 0 && is_pure_dest_write(mnem)) =>
                    {
                        Self::mark_read(
                            insn.op_register(op_idx),
                            written_int,
                            &mut read_int,
                            written_xmm,
                            &mut read_xmm,
                        );
                    }
                    _ => {}
                }
            }

            if !seen_branch
                && op_count >= 1
                && insn.op0_kind() == OpKind::Register
                && !is_read_only_dest(mnem)
            {
                Self::mark_write(insn.op0_register(), &mut written_int, &mut written_xmm);
            }

            if matches!(
                insn.flow_control(),
                FlowControl::ConditionalBranch
                    | FlowControl::UnconditionalBranch
                    | FlowControl::IndirectBranch
            ) {
                seen_branch = true;
            }
        }

        let mut int_count = 0usize;
        for (pos, &slot) in INT_ARG_SLOTS.iter().enumerate() {
            if read_int & (1u16 << slot) != 0 {
                int_count = pos + 1;
            }
        }
        let mut fp_count = 0usize;
        for pos in 0..8usize {
            if read_xmm & (1u8 << pos) != 0 {
                fp_count = pos + 1;
            }
        }
        (int_count, fp_count)
    }

    fn mark_read(
        reg: Register,
        written_int: u16,
        read_int: &mut u16,
        written_xmm: u8,
        read_xmm: &mut u8,
    ) {
        if let Some(slot) = gpr_index(reg) {
            let bit = 1u16 << slot;
            if written_int & bit == 0 {
                *read_int |= bit;
            }
        } else if let Some(xmm) = xmm_arg_index(reg) {
            let bit = 1u8 << xmm;
            if written_xmm & bit == 0 {
                *read_xmm |= bit;
            }
        }
    }

    fn mark_write(reg: Register, written_int: &mut u16, written_xmm: &mut u8) {
        if let Some(slot) = gpr_index(reg) {
            *written_int |= 1u16 << slot;
        } else if let Some(xmm) = xmm_arg_index(reg) {
            *written_xmm |= 1u8 << xmm;
        }
    }

    fn count_expected_arg_regs(params: &[&str]) -> (usize, usize) {
        let mut ints = 0usize;
        let mut fps = 0usize;
        for raw in params {
            let t = raw.trim();
            if t.is_empty() || t == "void" || t == "..." {
                continue;
            }
            if matches!(t, "float" | "double" | "const float" | "const double") {
                fps += 1;
            } else {
                ints += 1;
            }
        }
        (ints, fps)
    }

    fn parse_cpp(full: &str) -> Option<ParsedCpp<'_>> {
        let mut s = full.trim();
        if let Some(pos) = s.rfind(" [clone ") {
            s = s[..pos].trim_end();
        }
        let (s, is_const_or_volatile) = Demangler::strip_trailing_qualifiers(s);

        if !s.ends_with(')') {
            return Some(ParsedCpp {
                return_type: None,
                params: Vec::new(),
                has_param_parens: false,
                is_const_or_volatile,
            });
        }
        let bytes = s.as_bytes();
        let mut depth = 0i32;
        let mut open_idx = None;
        for i in (0..bytes.len()).rev() {
            match bytes[i] {
                b')' => depth += 1,
                b'(' => {
                    depth -= 1;
                    if depth == 0 {
                        open_idx = Some(i);
                        break;
                    }
                }
                _ => {}
            }
        }
        let open = open_idx?;
        let params = Self::split_top_level_commas(&s[open + 1..bytes.len() - 1]);
        let return_type = Self::extract_return_type(s[..open].trim());

        Some(ParsedCpp {
            return_type,
            params,
            has_param_parens: true,
            is_const_or_volatile,
        })
    }

    fn extract_return_type(prefix: &str) -> Option<&str> {
        if prefix.starts_with("non-virtual thunk to ")
            || prefix.starts_with("virtual thunk to ")
            || prefix.starts_with("covariant return thunk to ")
        {
            return None;
        }
        let bytes = prefix.as_bytes();
        let mut angle = 0i32;
        let mut paren = 0i32;
        let mut split_at = None;
        for i in 0..bytes.len() {
            match bytes[i] {
                b'<' => angle += 1,
                b'>' if angle > 0 => angle -= 1,
                b'(' => paren += 1,
                b')' if paren > 0 => paren -= 1,
                b' ' if angle == 0 && paren == 0 => {
                    let left = prefix[..i].trim();
                    let right = prefix[i + 1..].trim();
                    if !left.ends_with("operator")
                        && !right.starts_with("const")
                        && !right.starts_with("volatile")
                        && !right.starts_with('*')
                        && !right.starts_with('&')
                    {
                        split_at = Some(i);
                    }
                }
                _ => {}
            }
        }
        let pos = split_at?;
        let ret = prefix[..pos].trim();
        let name = prefix[pos + 1..].trim();
        if ret.is_empty() || name.is_empty() || name.starts_with("const") {
            None
        } else {
            Some(ret)
        }
    }

    fn split_top_level_commas(s: &str) -> Vec<&str> {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Vec::new();
        }
        let bytes = trimmed.as_bytes();
        let mut out = Vec::new();
        let mut start = 0usize;
        let mut angle = 0i32;
        let mut paren = 0i32;
        for i in 0..bytes.len() {
            match bytes[i] {
                b'<' => angle += 1,
                b'>' if angle > 0 => angle -= 1,
                b'(' => paren += 1,
                b')' if paren > 0 => paren -= 1,
                b',' if angle == 0 && paren == 0 => {
                    out.push(trimmed[start..i].trim());
                    start = i + 1;
                }
                _ => {}
            }
        }
        out.push(trimmed[start..].trim());
        out
    }

    fn format_type(raw: &str) -> String {
        let mut s = raw.trim().to_owned();
        let mut ptr_depth = 0usize;
        loop {
            let trimmed = s.trim_end();
            if let Some(rest) = trimmed
                .strip_suffix("&&")
                .or_else(|| trimmed.strip_suffix('&'))
                .or_else(|| trimmed.strip_suffix('*'))
            {
                ptr_depth += 1;
                s = rest.to_owned();
            } else if let Some(rest) = trimmed
                .strip_suffix(" const")
                .or_else(|| trimmed.strip_suffix(" volatile"))
                .or_else(|| trimmed.strip_suffix(" restrict"))
            {
                s = rest.to_owned();
            } else {
                s = trimmed.to_owned();
                break;
            }
        }

        loop {
            let trimmed = s.trim_start();
            let next = trimmed
                .strip_prefix("const ")
                .or_else(|| trimmed.strip_prefix("volatile "))
                .or_else(|| trimmed.strip_prefix("struct "))
                .or_else(|| trimmed.strip_prefix("class "))
                .or_else(|| trimmed.strip_prefix("enum "));
            match next {
                Some(rest) => s = rest.to_owned(),
                None => {
                    s = trimmed.to_owned();
                    break;
                }
            }
        }

        let base = match s.as_str() {
            "unsigned long" | "unsigned long int" | "long unsigned int" => "ulong".to_owned(),
            "unsigned int" | "unsigned" => "uint".to_owned(),
            "unsigned short" | "unsigned short int" | "short unsigned int" => "ushort".to_owned(),
            "unsigned char" => "uchar".to_owned(),
            "signed char" => "schar".to_owned(),
            "long long" | "long long int" => "longlong".to_owned(),
            "unsigned long long" | "unsigned long long int" | "long long unsigned int" => {
                "ulonglong".to_owned()
            }
            "long double" => "longdouble".to_owned(),
            "long int" => "long".to_owned(),
            "short int" => "short".to_owned(),
            "wchar_t" => "wchar_t".to_owned(),
            "bool" | "char" | "short" | "int" | "long" | "float" | "double" | "void" => s,
            other => Self::simplify_short_name(other),
        };

        if ptr_depth == 0 {
            base
        } else {
            format!("{base} {}", "*".repeat(ptr_depth))
        }
    }

    fn simplify_short_name(ty: &str) -> String {
        let (_, leaf) = Demangler::split_qualified(ty);
        let base = leaf.find('<').map_or(leaf.as_str(), |lt| &leaf[..lt]);
        base.trim().to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_cpp_parameter_types() {
        assert_eq!(
            SignatureAnalyzer::format_type("ghidra::Range const&"),
            "Range *"
        );
        assert_eq!(
            SignatureAnalyzer::format_type("ghidra::AddrSpace*"),
            "AddrSpace *"
        );
        assert_eq!(SignatureAnalyzer::format_type("unsigned long"), "ulong");
        assert_eq!(SignatureAnalyzer::format_type("std::ostream&"), "ostream *");
        assert_eq!(
            SignatureAnalyzer::format_type("std::vector<int, std::allocator<int>> const&"),
            "vector *"
        );
        assert_eq!(SignatureAnalyzer::format_type("char const*"), "char *");
    }

    #[test]
    fn parses_cpp_const_method_and_clone_suffix() {
        let p = SignatureAnalyzer::parse_cpp(
            "ghidra::RangeList::getRange(ghidra::AddrSpace*, unsigned long) const",
        )
        .unwrap();
        assert!(p.is_const_or_volatile);
        assert_eq!(p.params, vec!["ghidra::AddrSpace*", "unsigned long"]);
        assert_eq!(p.return_type, None);

        let p2 = SignatureAnalyzer::parse_cpp(
            "__static_initialization_and_destruction_0(int, int) [clone .constprop.93]",
        )
        .unwrap();
        assert!(!p2.is_const_or_volatile);
        assert_eq!(p2.params, vec!["int", "int"]);
    }
}
