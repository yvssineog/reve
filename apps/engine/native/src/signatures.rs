//! Parallel calling-convention identification, Listing signature formatting, and plate comments.
//!
//! Replaces Ghidra's `Call Convention ID` (`DecompilerCallConventionAnalyzer`), `Demangler GNU`
//! signature/plate application, and `generic_clib_64` import signature lookup in parallel Rust.

use std::collections::HashSet;

use iced_x86::{FlowControl, Instruction as IcedInstruction, Mnemonic, OpKind, Register};
use reve_model::Signature;

use crate::{
    constprop::gpr_index,
    elf::{DiscoveredFunction, LoadedElf},
};

/// Collect all C++ namespace paths that represent classes/structs in `elf` (detected from
/// vtables, typeinfo symbols, constructors, destructors, and `const`/`volatile` methods).
pub fn collect_known_classes(
    elf: &LoadedElf,
    functions: &[DiscoveredFunction],
) -> HashSet<Vec<String>> {
    let mut classes = HashSet::new();

    for sym in &elf.symbols {
        if let Some(d) = &sym.demangled
            && matches!(d.name.as_str(), "vtable" | "typeinfo" | "typeinfo-name")
            && !d.namespace.is_empty()
        {
            classes.insert(d.namespace.clone());
        }
    }

    for func in functions {
        let ns = strip_external(&func.namespace);
        if ns.is_empty() {
            continue;
        }
        let class_name = ns.last().unwrap().as_str();
        let is_ctor_or_dtor =
            func.name == class_name || func.name.strip_prefix('~') == Some(class_name);
        let is_const_method = func
            .demangled
            .as_ref()
            .is_some_and(|d| parse_cpp_full(&d.full).is_some_and(|p| p.is_const_or_volatile));
        if is_ctor_or_dtor || is_const_method {
            classes.insert(ns.to_vec());
        }
    }

    classes
}

/// Build Ghidra-compatible `(plate, signature)` for one function.
pub fn build_plate_and_signature(
    discovered: &DiscoveredFunction,
    decoded: &[IcedInstruction],
    is_noreturn: bool,
    known_classes: &HashSet<Vec<String>>,
) -> (Option<String>, Signature) {
    let plate = if !discovered.is_thunk {
        discovered.demangled.as_ref().map(|d| d.full.clone())
    } else {
        None
    };

    let mut head = String::new();
    if discovered.is_thunk {
        head.push_str("thunk ");
    }
    if is_noreturn {
        head.push_str("noreturn ");
    }

    // 1. Check standard startup/libc/POSIX prototypes (`generic_clib_64` + `_init`/`_fini`).
    if discovered.demangled.is_none()
        && let Some((ret, cc, params)) = known_c_signature(&discovered.name, discovered.is_thunk)
    {
        head.push_str(ret);
        head.push(' ');
        if !cc.is_empty() {
            head.push_str(cc);
            head.push(' ');
        }
        return (
            plate,
            Signature {
                head,
                parameters: params.to_owned(),
            },
        );
    }

    // 2. Demangled C++ function signature (Itanium ABI).
    if let Some(d) = &discovered.demangled
        && let Some(parsed) = parse_cpp_full(&d.full)
    {
        let ns = strip_external(&discovered.namespace);
        let is_top_std = ns.len() == 1 && ns[0].eq_ignore_ascii_case("std");
        let is_in_std = ns
            .last()
            .is_some_and(|last| last.eq_ignore_ascii_case("std"));
        let class_name = ns.last().map(String::as_str);
        let short_class = class_name.map(simplify_short_name);
        let is_ctor = short_class
            .as_deref()
            .is_some_and(|c| discovered.name == c || discovered.name.starts_with(&format!("{c}<")));
        let is_dtor = short_class
            .as_deref()
            .is_some_and(|c| discovered.name.strip_prefix('~') == Some(c));
        let is_operator = discovered.name.starts_with("operator");
        let is_global_init = discovered.name.starts_with("_GLOBAL__sub_I_")
            || discovered.name.starts_with("_GLOBAL__sub_D_");
        if is_global_init {
            head.push_str("undefined __stdcall ");
            return (
                plate,
                Signature {
                    head,
                    parameters: "void".to_owned(),
                },
            );
        }

        let mangled_param_count = parsed.params.len();
        // Match `DemangledFunction.isThisCall` (ctors, dtors, <=1-param member operators) and
        // `DecompilerParallelConventionAnalysisCmd` (live-in SysV argument count >= mangled + 1).
        let is_thiscall = if ns.is_empty() || is_in_std {
            false
        } else if is_ctor || is_dtor || (is_operator && mangled_param_count <= 1) {
            true
        } else if !discovered.is_thunk && !is_top_std {
            let (int_live, fp_live) = live_in_arg_counts(decoded);
            let (exp_int, exp_fp) = count_expected_arg_regs(&parsed.params);
            let live_total = int_live + fp_live;
            let exp_total = exp_int + exp_fp;
            live_total > exp_total
                || int_live > exp_int
                || (parsed.is_const_or_volatile && int_live > 0)
                || (known_classes.contains(ns)
                    && decoded
                        .first()
                        .is_some_and(|i| i.flow_control() == FlowControl::UnconditionalBranch))
        } else {
            false
        };

        let ret_type = if matches!(discovered.name.as_str(), "operator.new" | "operator.new[]") {
            "void *".to_owned()
        } else if matches!(
            discovered.name.as_str(),
            "operator.delete" | "operator.delete[]"
        ) {
            "void".to_owned()
        } else if let Some(explicit_ret) = parsed.return_type {
            format_ghidra_type(explicit_ret)
        } else {
            "undefined".to_owned()
        };

        head.push_str(&ret_type);
        head.push(' ');
        if is_thiscall {
            head.push_str("__thiscall ");
        } else if !discovered.is_thunk && !is_top_std && parsed.has_param_parens {
            // Ghidra's `DecompilerCallConventionAnalyzer` assigns `__stdcall` (SysV AMD64 default
            // in `x86-64-gcc.cspec`) to non-thunk, non-`std` demangled functions that aren't
            // `__thiscall`.
            head.push_str("__stdcall ");
        }

        let mut params = Vec::with_capacity(parsed.params.len() + usize::from(is_thiscall));
        if is_thiscall && let Some(cls) = class_name {
            params.push(format!("{} * this", simplify_short_name(cls)));
        }
        let mut param_num = 1usize;
        for raw_ty in parsed.params {
            let trimmed = raw_ty.trim();
            if trimmed.is_empty() || trimmed == "void" {
                continue;
            }
            if trimmed == "..." {
                params.push("...".to_owned());
                continue;
            }
            let ghidra_ty = format_ghidra_type(trimmed);
            params.push(format!("{ghidra_ty} param_{param_num}"));
            param_num += 1;
        }
        if params.is_empty() && parsed.has_param_parens {
            params.push("void".to_owned());
        }

        return (
            plate,
            Signature {
                head,
                parameters: params.join(", "),
            },
        );
    }

    // 3. Default Ghidra signature for plain C / `FUN_*` functions.
    head.push_str("undefined ");
    (
        plate,
        Signature {
            head,
            parameters: String::new(),
        },
    )
}

fn strip_external(ns: &[String]) -> &[String] {
    if ns.first().map(String::as_str) == Some("<EXTERNAL>") {
        &ns[1..]
    } else {
        ns
    }
}

/// Estimate `(int_args, fp_args)` read-before-written in a SysV AMD64 function.
fn live_in_arg_counts(decoded: &[IcedInstruction]) -> (usize, usize) {
    // SysV AMD64 integer arg regs: RDI(0), RSI(1), RDX(2), RCX(3), R8(4), R9(5).
    const INT_ARG_SLOTS: [usize; 6] = [7, 6, 2, 1, 8, 9];

    let mut written_int: u16 = 0;
    let mut read_int: u16 = 0;
    let mut written_xmm: u8 = 0;
    let mut read_xmm: u8 = 0;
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
                    mark_read(
                        insn.memory_base(),
                        written_int,
                        &mut read_int,
                        written_xmm,
                        &mut read_xmm,
                    );
                    mark_read(
                        insn.memory_index(),
                        written_int,
                        &mut read_int,
                        written_xmm,
                        &mut read_xmm,
                    );
                }
                OpKind::Register => {
                    let is_pure_write = op_idx == 0 && is_pure_dest_write(mnem);
                    if !is_zero_idiom && !is_pure_write {
                        mark_read(
                            insn.op_register(op_idx),
                            written_int,
                            &mut read_int,
                            written_xmm,
                            &mut read_xmm,
                        );
                    }
                }
                _ => {}
            }
        }

        if !seen_branch
            && op_count >= 1
            && insn.op0_kind() == OpKind::Register
            && !is_read_only_op0(mnem)
        {
            mark_write(insn.op0_register(), &mut written_int, &mut written_xmm);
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
    for (arg_pos, &slot) in INT_ARG_SLOTS.iter().enumerate() {
        if read_int & (1u16 << slot) != 0 {
            int_count = arg_pos + 1;
        }
    }
    let mut fp_count = 0usize;
    for arg_pos in 0..8usize {
        if read_xmm & (1u8 << arg_pos) != 0 {
            fp_count = arg_pos + 1;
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

fn xmm_arg_index(reg: Register) -> Option<usize> {
    use Register::*;
    match reg {
        XMM0 | YMM0 => Some(0),
        XMM1 | YMM1 => Some(1),
        XMM2 | YMM2 => Some(2),
        XMM3 | YMM3 => Some(3),
        XMM4 | YMM4 => Some(4),
        XMM5 | YMM5 => Some(5),
        XMM6 | YMM6 => Some(6),
        XMM7 | YMM7 => Some(7),
        _ => Option::None,
    }
}

fn is_pure_dest_write(mnem: Mnemonic) -> bool {
    matches!(
        mnem,
        Mnemonic::Mov
            | Mnemonic::Movzx
            | Mnemonic::Movsx
            | Mnemonic::Movsxd
            | Mnemonic::Lea
            | Mnemonic::Pop
            | Mnemonic::Movss
            | Mnemonic::Movsd
            | Mnemonic::Movaps
            | Mnemonic::Movapd
            | Mnemonic::Movups
            | Mnemonic::Movupd
            | Mnemonic::Movdqa
            | Mnemonic::Movdqu
            | Mnemonic::Movq
            | Mnemonic::Movd
            | Mnemonic::Seta
            | Mnemonic::Setae
            | Mnemonic::Setb
            | Mnemonic::Setbe
            | Mnemonic::Sete
            | Mnemonic::Setg
            | Mnemonic::Setge
            | Mnemonic::Setl
            | Mnemonic::Setle
            | Mnemonic::Setne
            | Mnemonic::Setno
            | Mnemonic::Setnp
            | Mnemonic::Setns
            | Mnemonic::Seto
            | Mnemonic::Setp
            | Mnemonic::Sets
    )
}

fn is_read_only_op0(mnem: Mnemonic) -> bool {
    matches!(
        mnem,
        Mnemonic::Cmp
            | Mnemonic::Test
            | Mnemonic::Push
            | Mnemonic::Comiss
            | Mnemonic::Comisd
            | Mnemonic::Ucomiss
            | Mnemonic::Ucomisd
    )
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

struct ParsedCpp<'a> {
    return_type: Option<&'a str>,
    params: Vec<&'a str>,
    has_param_parens: bool,
    is_const_or_volatile: bool,
}

/// Extract parameter list, trailing `const`/`volatile` qualifiers, and optional explicit return
/// type from a demangled C++ signature string (e.g. `ghidra::RangeList::inRange(ghidra::Range const&) const`).
fn parse_cpp_full(full: &str) -> Option<ParsedCpp<'_>> {
    // Strip trailing `[clone ...]` annotation before locating the parameter list.
    let mut s = full.trim();
    if let Some(pos) = s.rfind(" [clone ") {
        s = s[..pos].trim_end();
    }

    // Strip trailing member qualifiers (`const`, `volatile`, `&`, `&&`, `[abi:cxx11]`).
    let mut is_const_or_volatile = false;
    loop {
        if let Some(rest) = s.strip_suffix(" const") {
            is_const_or_volatile = true;
            s = rest.trim_end();
        } else if let Some(rest) = s.strip_suffix(" volatile") {
            is_const_or_volatile = true;
            s = rest.trim_end();
        } else if let Some(rest) = s.strip_suffix(" &&") {
            s = rest.trim_end();
        } else if let Some(rest) = s.strip_suffix(" &") {
            s = rest.trim_end();
        } else if let Some(rest) = s.strip_suffix(" [abi:cxx11]") {
            s = rest.trim_end();
        } else {
            break;
        }
    }

    // Find the matching `(` for the trailing `)` parameter list.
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
    let param_str = &s[open + 1..bytes.len() - 1];
    let params = split_top_level_commas(param_str);

    // Check whether the prefix before `(` has an explicit return type (separated by a top-level
    // space outside `<...>` and not part of `operator ...` or `non-virtual thunk to ...`).
    let prefix = s[..open].trim();
    let return_type = extract_return_type(prefix);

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
                // Ignore spaces inside `operator new`, `operator delete`, `const ...`, etc.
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

/// Convert a demangled C++ type expression (e.g. `ghidra::Range const&`, `unsigned long`,
/// `std::vector<int, std::allocator<int>> const&`, `ghidra::AddrSpace*`) into Ghidra's
/// simplified Listing display name (`Range *`, `ulong`, `vector *`, `AddrSpace *`).
pub fn format_ghidra_type(raw: &str) -> String {
    let mut s = raw.trim().to_owned();

    // Count trailing pointer / reference indirections (`*`, `&`, `&&`) while stripping `const` /
    // `volatile` / `restrict` qualifiers between them.
    let mut ptr_depth = 0usize;
    loop {
        let trimmed = s.trim_end();
        if let Some(rest) = trimmed.strip_suffix("&&") {
            ptr_depth += 1;
            s = rest.to_owned();
        } else if let Some(rest) = trimmed.strip_suffix('&') {
            ptr_depth += 1;
            s = rest.to_owned();
        } else if let Some(rest) = trimmed.strip_suffix('*') {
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

    // Strip leading qualifiers (`const `, `volatile `, `struct `, `class `, `enum `).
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
        other => simplify_short_name(other),
    };

    if ptr_depth == 0 {
        base
    } else {
        let stars = "*".repeat(ptr_depth);
        format!("{base} {stars}")
    }
}

/// Take the unqualified short name of a C++ type and strip `<...>` template arguments, matching
/// Ghidra's `TemplateSimplifier` in `Export.java`.
fn simplify_short_name(ty: &str) -> String {
    let (_, leaf) = crate::demangle::split_qualified(ty);
    let base = if let Some(lt) = leaf.find('<') {
        &leaf[..lt]
    } else {
        leaf.as_str()
    };
    base.trim().to_owned()
}

/// Compact table of standard C/POSIX/`_init`/`_fini` function prototypes matching Ghidra's
/// `generic_clib_64` data type archive.
fn known_c_signature(
    name: &str,
    is_thunk: bool,
) -> Option<(&'static str, &'static str, &'static str)> {
    if !is_thunk {
        return match name {
            "_init" => Some(("int", "__stdcall", "EVP_PKEY_CTX * ctx")),
            _ => Option::None,
        };
    }
    match name {
        "getchar" => Some(("int", "", "void")),
        "getc" | "fgetc" => Some(("int", "", "FILE * __stream")),
        "ferror" | "feof" => Some(("int", "", "FILE * __stream")),
        "clearerr" => Some(("void", "", "FILE * __stream")),
        "fileno" => Some(("int", "", "FILE * __stream")),
        "isalnum" | "isalpha" | "isdigit" | "isxdigit" | "isspace" | "isprint" | "islower"
        | "isupper" | "tolower" | "toupper" => Some(("int", "", "int param_1")),
        "log" | "sqrt" | "round" | "floor" | "ceil" | "fabs" | "sin" | "cos" | "exp" => {
            Some(("double", "", "double __x"))
        }
        "pow" => Some(("double", "", "double __x, double __y")),
        "ldexp" => Some(("double", "", "double __x, int __exponent")),
        "opendir" => Some(("DIR *", "", "char * __name")),
        "readdir" => Some(("dirent *", "", "DIR * __dirp")),
        "closedir" => Some(("int", "", "DIR * __dirp")),
        "__ctype_b_loc" => Some(("ushort * *", "", "void")),
        "getcwd" => Some(("char *", "", "char * __buf, size_t __size")),
        "__xstat" => Some(("int", "", "int __ver, char * __filename, stat * __stat_buf")),
        "signal" => Some(("__sighandler_t", "", "int __sig, __sighandler_t __handler")),
        "printf" => Some(("int", "", "char * __format, ...")),
        "fprintf" => Some(("int", "", "FILE * __stream, char * __format, ...")),
        "sprintf" => Some(("int", "", "char * __s, char * __format, ...")),
        "snprintf" => Some((
            "int",
            "",
            "char * __s, size_t __maxlen, char * __format, ...",
        )),
        "vfprintf" => Some((
            "int",
            "",
            "FILE * __s, char * __format, __gnuc_va_list __arg",
        )),
        "vsprintf" => Some((
            "int",
            "",
            "char * __s, char * __format, __gnuc_va_list __arg",
        )),
        "vsnprintf" => Some((
            "int",
            "",
            "char * __s, size_t __maxlen, char * __format, __gnuc_va_list __arg",
        )),
        "sscanf" => Some(("int", "", "char * __s, char * __format, ...")),
        "strlen" => Some(("size_t", "", "char * __s")),
        "strcmp" => Some(("int", "", "char * __s1, char * __s2")),
        "strncmp" => Some(("int", "", "char * __s1, char * __s2, size_t __n")),
        "strchr" => Some(("char *", "", "char * __s, int __c")),
        "strrchr" => Some(("char *", "", "char * __s, int __c")),
        "strstr" => Some(("char *", "", "char * __haystack, char * __needle")),
        "strcpy" => Some(("char *", "", "char * __dest, char * __src")),
        "strncpy" => Some(("char *", "", "char * __dest, char * __src, size_t __n")),
        "strcat" => Some(("char *", "", "char * __dest, char * __src")),
        "memcpy" => Some(("void *", "", "void * __dest, void * __src, size_t __n")),
        "memmove" => Some(("void *", "", "void * __dest, void * __src, size_t __n")),
        "memset" => Some(("void *", "", "void * __s, int __c, size_t __n")),
        "memcmp" => Some(("int", "", "void * __s1, void * __s2, size_t __n")),
        "memchr" => Some(("void *", "", "void * __s, int __c, size_t __n")),
        "malloc" => Some(("void *", "", "size_t __size")),
        "calloc" => Some(("void *", "", "size_t __nmemb, size_t __size")),
        "realloc" => Some(("void *", "", "void * __ptr, size_t __size")),
        "free" => Some(("void", "", "void * __ptr")),
        "fopen" => Some(("FILE *", "", "char * __filename, char * __modes")),
        "fclose" => Some(("int", "", "FILE * __stream")),
        "fread" => Some((
            "size_t",
            "",
            "void * __ptr, size_t __size, size_t __n, FILE * __stream",
        )),
        "fwrite" => Some((
            "size_t",
            "",
            "void * __ptr, size_t __size, size_t __n, FILE * __s",
        )),
        "ftell" => Some(("long", "", "FILE * __stream")),
        "fseek" => Some(("int", "", "FILE * __stream, long __off, int __whence")),
        "fgets" => Some(("char *", "", "char * __s, int __n, FILE * __stream")),
        "fputs" => Some(("int", "", "char * __s, FILE * __stream")),
        "fputc" => Some(("int", "", "int __c, FILE * __stream")),
        "fflush" => Some(("int", "", "FILE * __stream")),
        "puts" => Some(("int", "", "char * __s")),
        "putchar" => Some(("int", "", "int __c")),
        "exit" => Some(("void", "", "int __status")),
        "_exit" => Some(("void", "", "int __status")),
        "abort" => Some(("void", "", "void")),
        "__errno_location" => Some(("int *", "", "void")),
        "strerror" => Some(("char *", "", "int __errnum")),
        "perror" => Some(("void", "", "char * __s")),
        "getenv" => Some(("char *", "", "char * __name")),
        "atoi" => Some(("int", "", "char * __nptr")),
        "atol" => Some(("long", "", "char * __nptr")),
        "strtol" => Some(("long", "", "char * __nptr, char * * __endptr, int __base")),
        "strtoul" => Some(("ulong", "", "char * __nptr, char * * __endptr, int __base")),
        "strtod" => Some(("double", "", "char * __nptr, char * * __endptr")),
        "qsort" => Some((
            "void",
            "",
            "void * __base, size_t __nmemb, size_t __size, __compar_fn_t __compar",
        )),
        "__stack_chk_fail" => Some(("void", "", "void")),
        "__assert_fail" => Some((
            "void",
            "",
            "char * __assertion, char * __file, uint __line, char * __function",
        )),
        _ => Option::None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_ghidra_cpp_parameter_types() {
        assert_eq!(format_ghidra_type("ghidra::Range const&"), "Range *");
        assert_eq!(format_ghidra_type("ghidra::AddrSpace*"), "AddrSpace *");
        assert_eq!(format_ghidra_type("unsigned long"), "ulong");
        assert_eq!(format_ghidra_type("std::ostream&"), "ostream *");
        assert_eq!(
            format_ghidra_type("std::vector<int, std::allocator<int>> const&"),
            "vector *"
        );
        assert_eq!(format_ghidra_type("char const*"), "char *");
    }

    #[test]
    fn parses_cpp_const_method_and_clone_suffix() {
        let p =
            parse_cpp_full("ghidra::RangeList::getRange(ghidra::AddrSpace*, unsigned long) const")
                .unwrap();
        assert!(p.is_const_or_volatile);
        assert_eq!(p.params, vec!["ghidra::AddrSpace*", "unsigned long"]);
        assert_eq!(p.return_type, None);

        let p2 = parse_cpp_full(
            "__static_initialization_and_destruction_0(int, int) [clone .constprop.93]",
        )
        .unwrap();
        assert!(!p2.is_const_or_volatile);
        assert_eq!(p2.params, vec!["int", "int"]);
    }
}
