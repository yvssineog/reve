//! Parallel x86-64 disassembly, CFG function body recovery, Ghidra-compatible operand formatting,
//! direct cross-references, and inline string previews.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

use iced_x86::{
    Code, Decoder, DecoderOptions, FlowControl, Formatter, FormatterOutput, FormatterTextKind,
    Instruction as IcedInstruction, IntelFormatter, Mnemonic, OpKind, Register,
};
use rayon::prelude::*;
use reve_model::{
    Address, Function, Instruction, Program, Reference, ReferenceKind, References, Site,
};

use crate::{
    constprop::propagate_constants,
    demangle::is_cold_symbol,
    elf::{
        DiscoveredFunction, GHIDRA_ELF_FORMAT, GHIDRA_X86_64_ARCH, LoadedElf, default_function_name,
    },
    signatures::{build_plate_and_signature, collect_known_classes},
    strings::string_preview,
    switch::recover_switches,
};

/// Ghidra's built-in non-returning ELF/C++/Rust function names (`ElfFunctionsThatDoNotReturn` and
/// `RustFunctionsThatDoNotReturn`, matched after stripping leading underscores).
const NORETURN_NAMES: &[&str] = &[
    "exit",
    "cexit",
    "c_exit",
    "abort",
    "reboot",
    "longjmp",
    "longjmp_chk",
    "siglongjmp",
    "panic",
    "stack_chk_fail",
    "cxa_throw",
    "cxa_terminate",
    "cxa_call_unexpected",
    "cxa_bad_cast",
    "Unwind_Resume",
    "assert_fail",
    "assert_rtn",
    "fortify_fail",
    "ZSt9terminatev",
    "ZN10__cxxabiv111__terminateEPFvvE",
    "pthread_exit",
    "rust_start_panic",
    "rust_panic_cleanup",
    "rust_foreign_exception",
    "rust_drop_panic",
    "rust_begin_unwind",
    "rg_oom",
];

const NORETURN_PREFIXES: &[&str] = &[
    "ZN5alloc5alloc18handle_alloc_error",
    "ZN5alloc7raw_vec17capacity_overflow",
    "ZN3std5alloc8rust_oom",
    "ZN3std10sys_common9backtrace26__rust_end_short_backtrace",
    "ZN4core9panicking5panic",
    "ZN3std7process5abort",
    "ZN3std3sys4unix14abort_internal",
    "ZSt17__throw_bad_alloc",
    "ZSt16__throw_bad_cast",
    "ZSt20__throw_length_error",
    "ZSt20__throw_out_of_rangePKc",
];

/// Disassemble `elf` into a complete `reve_model::Program` (functions, instructions, direct
/// control-flow & data cross-references, inline string previews, imports, and start location).
pub fn disassemble_elf(elf: &LoadedElf) -> Program {
    // 1. Seed function map from ELF symbols, `.eh_frame`, PLT, entry, and `.init`/`.fini`.
    let mut functions: BTreeMap<Address, DiscoveredFunction> = elf
        .functions
        .iter()
        .cloned()
        .map(|f| (f.entry, f))
        .collect();

    // `.cold` labels (`Program.COLD_ENTRY_MAP_NAME` in Ghidra) are explicitly skipped by Ghidra's
    // `SharedReturnAnalysisCmd` so hot->cold branches fold into the caller's body instead of
    // spawning standalone functions.
    let cold_addresses: BTreeSet<Address> = elf
        .symbols
        .iter()
        .filter(|sym| sym.is_function && is_cold_symbol(&sym.raw_name))
        .map(|sym| sym.address)
        .collect();

    // 2. Discover additional functions via direct `CALL`s and Ghidra's `SharedReturnAnalysisCmd`
    // (unconditional jumps crossing another function boundary to a non-`.cold` target that has no
    // conditional-jump incoming edges).
    let noreturn = collect_noreturn_entries(&functions);
    discover_calls_and_shared_returns(elf, &mut functions, &cold_addresses, &noreturn);
    let noreturn = collect_noreturn_entries(&functions);

    let sized_ranges: Vec<(u64, u64)> = functions
        .values()
        .filter(|f| f.size > 0)
        .map(|f| (f.entry.0, f.entry.0.saturating_add(f.size)))
        .collect();
    let func_entries: BTreeSet<Address> = functions.keys().copied().collect();
    let sorted_entries: Vec<Address> = functions.keys().copied().collect();
    let func_list: Vec<DiscoveredFunction> = functions.into_values().collect();
    let known_classes = collect_known_classes(elf, &func_list);

    // 3. Disassemble, propagate constants, recover switch jump tables, and compute signatures +
    // plates for every function in parallel with `rayon`.
    let results: Vec<(Function, Vec<Reference>)> = func_list
        .into_par_iter()
        .enumerate()
        .map(|(idx, discovered)| {
            let next_entry = sorted_entries.get(idx + 1).copied();
            disassemble_function(
                elf,
                discovered,
                next_entry,
                &func_entries,
                &sized_ranges,
                &noreturn,
                &known_classes,
            )
        })
        .collect();

    let mut model_functions = Vec::with_capacity(results.len());
    let mut all_refs = Vec::new();
    let mut code_ranges: Vec<(u64, u64)> = Vec::new();
    for (func, refs) in results {
        for insn in &func.instructions {
            let start = insn.address.0;
            let end = start.saturating_add(u64::from(insn.size));
            if let Some(last) = code_ranges.last_mut()
                && last.1 == start
            {
                last.1 = end;
            } else {
                code_ranges.push((start, end));
            }
        }
        model_functions.push(func);
        all_refs.extend(refs);
    }
    code_ranges.sort_unstable_by_key(|&(s, _)| s);
    let merged_code = merge_ranges(code_ranges);

    // 4. Add data-to-code pointer references (vtables, `.init_array`/`.fini_array`, function
    // pointer tables, and ELF `e_entry`), matching Ghidra's data pointer analysis.
    collect_data_to_code_refs(elf, &func_entries, &mut all_refs);

    // 5. Add EntryPoint references for the ELF entry point and exported dynamic functions.
    if func_entries.contains(&elf.entry_point) {
        all_refs.push(Reference {
            from: Site::EntryPoint,
            operand: 0,
            to: elf.entry_point,
            kind: ReferenceKind::External,
        });
    }
    for sym in &elf.symbols {
        if sym.is_dynamic && sym.is_function && func_entries.contains(&sym.address) {
            all_refs.push(Reference {
                from: Site::EntryPoint,
                operand: 0,
                to: sym.address,
                kind: ReferenceKind::External,
            });
        }
    }

    // Export.java:164 exports references targeting `code`; string/data references are represented
    // inline via `Instruction.strings`.
    all_refs.retain(|r| in_ranges(&merged_code, r.to.0));

    Program {
        name: elf.name.clone(),
        format: GHIDRA_ELF_FORMAT.into(),
        architecture: GHIDRA_X86_64_ARCH.into(),
        address_size_bits: 64,
        functions: model_functions,
        bookmarks: Vec::new(),
        references: References::new(all_refs, Vec::new()),
        imports: elf.imports.clone(),
        start: elf.start,
        sha256: elf.sha256,
    }
}

fn collect_noreturn_entries(
    functions: &BTreeMap<Address, DiscoveredFunction>,
) -> BTreeSet<Address> {
    let mut out = BTreeSet::new();
    for (&entry, func) in functions {
        let candidates = [func.raw_name.as_deref(), Some(func.name.as_str())];
        if candidates.into_iter().flatten().any(is_noreturn_name) {
            out.insert(entry);
        }
    }
    out
}

pub(crate) fn is_noreturn_name(name: &str) -> bool {
    let stripped = name.trim_start_matches('_');
    if NORETURN_NAMES.contains(&stripped) {
        return true;
    }
    NORETURN_PREFIXES
        .iter()
        .any(|prefix| stripped.starts_with(prefix))
}

fn in_ranges(sorted_ranges: &[(u64, u64)], addr: u64) -> bool {
    let Some(ix) = sorted_ranges
        .partition_point(|&(start, _)| start <= addr)
        .checked_sub(1)
    else {
        return false;
    };
    let (start, end) = sorted_ranges[ix];
    addr >= start && addr < end
}

/// Mirror Ghidra's disassembly + `GccExceptionAnalyzer` + `SharedReturnAnalysisCmd` pipeline:
/// 1. Follow all reachable code from known functions and LSDA landing pads (including calls,
///    conditional jumps, and unconditional jumps) so `cond_jump_targets` is complete before
///    deciding shared-return splits.
/// 2. Add direct `CALL` targets as functions.
/// 3. Apply `SharedReturnAnalysisCmd` (`assumeContiguousFunctions = true`,
///    `considerConditionalBranches = false`, skipping `COLD_ENTRY_MAP_NAME`).
fn discover_calls_and_shared_returns(
    elf: &LoadedElf,
    functions: &mut BTreeMap<Address, DiscoveredFunction>,
    cold_addresses: &BTreeSet<Address>,
    noreturn: &BTreeSet<Address>,
) {
    let mut scanned_entries: BTreeSet<Address> = BTreeSet::new();
    let mut cond_jump_targets: BTreeSet<Address> = BTreeSet::new();
    let mut fallthrough_targets: BTreeSet<Address> = BTreeSet::new();
    let mut uncond_jumps: Vec<(Address, Address)> = Vec::new();
    let mut all_calls: BTreeSet<Address> = BTreeSet::new();

    let sized_ranges: Vec<(u64, u64)> = functions
        .values()
        .filter(|f| f.size > 0)
        .map(|f| (f.entry.0, f.entry.0.saturating_add(f.size)))
        .collect();

    // Seed worklist with all known functions plus LSDA landing pads.
    let mut to_scan: Vec<(Address, u64)> = functions.values().map(|f| (f.entry, f.size)).collect();
    for &lp in &elf.landing_pads {
        if elf.is_executable(lp.0)
            && !functions.contains_key(&lp)
            && !in_ranges(&sized_ranges, lp.0)
        {
            to_scan.push((lp, 0));
        }
    }

    // Phase 1: reachability scan (follow CALL, Jcc, and JMP targets so every conditional jump
    // and fall-through inside cold blocks is discovered before SharedReturnAnalysis runs).
    while !to_scan.is_empty() {
        let entries_snapshot: Vec<Address> = functions.keys().copied().collect();
        let batch: Vec<(Address, u64)> = to_scan
            .drain(..)
            .filter(|(addr, _)| scanned_entries.insert(*addr))
            .collect();
        if batch.is_empty() {
            break;
        }

        let scan_results: Vec<RegionFlows> = batch
            .into_par_iter()
            .map(|(entry, size)| scan_region_flows(elf, entry, size, &entries_snapshot, noreturn))
            .collect();

        for flows in scan_results {
            for target in flows.calls {
                if all_calls.insert(target)
                    && !scanned_entries.contains(&target)
                    && !in_ranges(&sized_ranges, target.0)
                {
                    to_scan.push((target, 0));
                }
            }
            for target in flows.conds {
                cond_jump_targets.insert(target);
                if !scanned_entries.contains(&target) && !in_ranges(&sized_ranges, target.0) {
                    to_scan.push((target, 0));
                }
            }
            fallthrough_targets.extend(flows.fallthroughs);
            for (src, dest) in flows.unconds {
                uncond_jumps.push((src, dest));
                if !scanned_entries.contains(&dest) && !in_ranges(&sized_ranges, dest.0) {
                    to_scan.push((dest, 0));
                }
            }
        }
    }

    // Phase 2: promote direct CALL targets to functions.
    for target in all_calls {
        if !functions.contains_key(&target) && elf.is_executable(target.0) {
            functions.insert(
                target,
                DiscoveredFunction {
                    entry: target,
                    size: 0,
                    name: default_function_name(target),
                    raw_name: None,
                    namespace: Vec::new(),
                    demangled: None,
                    is_thunk: false,
                },
            );
        }
    }

    // Phase 3: apply `SharedReturnAnalysisCmd` using complete `cond_jump_targets` and
    // `fallthrough_targets` (`checkIfCouldHaveFallThruTo`), skipping `.cold` entries and
    // single-instruction terminators.
    loop {
        let sorted_entries: Vec<Address> = functions.keys().copied().collect();
        let mut shared_return_targets = Vec::new();
        for &(src, dest) in &uncond_jumps {
            if functions.contains_key(&dest)
                || cold_addresses.contains(&dest)
                || cond_jump_targets.contains(&dest)
                || fallthrough_targets.contains(&dest)
                || !elf.is_executable(dest.0)
                || is_single_terminator(elf, dest.0)
            {
                continue;
            }
            if crosses_another_function(&sorted_entries, src, dest) {
                shared_return_targets.push(dest);
            }
        }
        if shared_return_targets.is_empty() {
            break;
        }
        shared_return_targets.sort_unstable();
        shared_return_targets.dedup();
        for dest in shared_return_targets {
            functions.entry(dest).or_insert_with(|| DiscoveredFunction {
                entry: dest,
                size: 0,
                name: default_function_name(dest),
                raw_name: None,
                namespace: Vec::new(),
                demangled: None,
                is_thunk: false,
            });
        }
    }
}

struct RegionFlows {
    calls: Vec<Address>,
    conds: Vec<Address>,
    unconds: Vec<(Address, Address)>,
    fallthroughs: Vec<Address>,
}

fn is_single_terminator(elf: &LoadedElf, addr: u64) -> bool {
    let Some(bytes) = elf.read_bytes(addr, 15).or_else(|| {
        let seg = elf.segment_at(addr)?;
        let off = usize::try_from(addr.checked_sub(seg.vaddr)?).ok()?;
        seg.data.get(off..)
    }) else {
        return true;
    };
    let mut decoder = Decoder::with_ip(64, bytes, addr, DecoderOptions::NONE);
    let instr = decoder.decode();
    matches!(
        instr.flow_control(),
        FlowControl::Return | FlowControl::Exception | FlowControl::Interrupt
    )
}

/// Exact `SharedReturnAnalysisCmd` boundary test (lines 170–248):
/// - Forward jump (`src < dest`): `dest >= next_function_after(src)`
/// - Backward jump (`src > dest`): `dest < prev_function_before_or_at(src)`
fn crosses_another_function(sorted_entries: &[Address], src: Address, dest: Address) -> bool {
    if src < dest {
        let ix = sorted_entries.partition_point(|&e| e <= src);
        sorted_entries
            .get(ix)
            .is_some_and(|&next_func| dest >= next_func)
    } else if src > dest {
        let ix = sorted_entries.partition_point(|&e| e <= src);
        ix.checked_sub(1)
            .and_then(|prev| sorted_entries.get(prev))
            .is_some_and(|&prev_func| dest < prev_func)
    } else {
        false
    }
}

/// Fast decode pass for one function or landing pad returning `(call_targets, cond_jump_targets,
/// uncond_jumps, fallthroughs)`.
fn scan_region_flows(
    elf: &LoadedElf,
    entry: Address,
    size: u64,
    sorted_entries: &[Address],
    noreturn: &BTreeSet<Address>,
) -> RegionFlows {
    let mut calls = Vec::new();
    let mut conds = Vec::new();
    let mut unconds = Vec::new();
    let mut fallthroughs = Vec::new();

    let Some(seg) = elf.segment_at(entry.0) else {
        return RegionFlows {
            calls,
            conds,
            unconds,
            fallthroughs,
        };
    };
    if !elf.is_executable(entry.0) {
        return RegionFlows {
            calls,
            conds,
            unconds,
            fallthroughs,
        };
    }

    let next_entry = {
        let ix = sorted_entries.partition_point(|&e| e <= entry);
        sorted_entries.get(ix).copied()
    };
    let bound_end = if size > 0 {
        let sym_end = entry.0.saturating_add(size);
        match next_entry {
            Some(next) if next.0 > entry.0 => sym_end.min(next.0),
            _ => sym_end,
        }
    } else {
        match next_entry {
            Some(next) if next.0 > entry.0 => next.0,
            _ => seg.end(),
        }
    }
    .min(seg.end());

    let Some(start_off) = usize::try_from(entry.0.checked_sub(seg.vaddr).unwrap_or(u64::MAX)).ok()
    else {
        return RegionFlows {
            calls,
            conds,
            unconds,
            fallthroughs,
        };
    };
    let end_off = usize::try_from(bound_end.saturating_sub(seg.vaddr))
        .unwrap_or(seg.data.len())
        .min(seg.data.len());
    if start_off >= end_off {
        return RegionFlows {
            calls,
            conds,
            unconds,
            fallthroughs,
        };
    }

    let mut work: VecDeque<u64> = VecDeque::new();
    let mut seen: BTreeSet<u64> = BTreeSet::new();

    if size > 0 {
        // Linear sweep within known FDE/symbol bounds (captures switch blocks and intra-FDE LSDA
        // landing pads such as `0x42b5a4: jmp 0x403e42`).
        let mut decoder = Decoder::with_ip(
            64,
            &seg.data[start_off..end_off],
            entry.0,
            DecoderOptions::NONE,
        );
        let mut instr = IcedInstruction::default();
        while decoder.can_decode() {
            decoder.decode_out(&mut instr);
            if instr.code() == Code::INVALID {
                break;
            }
            let stop = record_flow(
                elf,
                &instr,
                entry.0,
                bound_end,
                &mut calls,
                &mut conds,
                &mut unconds,
                &mut work,
                &mut seen,
            );
            let is_noreturn_call = instr.flow_control() == FlowControl::Call
                && noreturn.contains(&Address(instr.near_branch_target()));
            if !stop && !is_noreturn_call {
                fallthroughs.push(Address(instr.next_ip()));
            }
        }
    } else {
        work.push_back(entry.0);
        seen.insert(entry.0);
    }

    // Follow any unknown-size CFG blocks or out-of-range `.cold` blocks.
    while let Some(block_ip) = work.pop_front() {
        let Some(bseg) = elf.segment_at(block_ip) else {
            continue;
        };
        if !elf.is_executable(block_ip) {
            continue;
        }
        let Some(off) = usize::try_from(block_ip.checked_sub(bseg.vaddr).unwrap_or(u64::MAX)).ok()
        else {
            continue;
        };
        let b_end = if block_ip >= entry.0 && block_ip < bound_end {
            end_off
        } else {
            bseg.data.len()
        };
        if off >= b_end {
            continue;
        }
        let mut decoder =
            Decoder::with_ip(64, &bseg.data[off..b_end], block_ip, DecoderOptions::NONE);
        let mut instr = IcedInstruction::default();
        while decoder.can_decode() {
            decoder.decode_out(&mut instr);
            let ip = instr.ip();
            if instr.code() == Code::INVALID {
                break;
            }
            if ip != block_ip && seen.contains(&ip) {
                break;
            }
            if ip != entry.0 && sorted_entries.binary_search(&Address(ip)).is_ok() {
                break;
            }
            if !elf.is_executable(ip) {
                break;
            }
            seen.insert(ip);
            let stop = record_flow(
                elf,
                &instr,
                entry.0,
                bound_end,
                &mut calls,
                &mut conds,
                &mut unconds,
                &mut work,
                &mut seen,
            );
            let is_noreturn_call = instr.flow_control() == FlowControl::Call
                && noreturn.contains(&Address(instr.near_branch_target()));
            if stop || is_noreturn_call {
                break;
            }
            fallthroughs.push(Address(instr.next_ip()));
        }
    }

    RegionFlows {
        calls,
        conds,
        unconds,
        fallthroughs,
    }
}

#[allow(clippy::too_many_arguments)]
fn record_flow(
    elf: &LoadedElf,
    instr: &IcedInstruction,
    entry: u64,
    bound_end: u64,
    calls: &mut Vec<Address>,
    conds: &mut Vec<Address>,
    unconds: &mut Vec<(Address, Address)>,
    work: &mut VecDeque<u64>,
    seen: &mut BTreeSet<u64>,
) -> bool {
    match instr.flow_control() {
        FlowControl::Call => {
            let target = instr.near_branch_target();
            if target != 0 && elf.is_executable(target) {
                calls.push(Address(target));
            }
            false
        }
        FlowControl::ConditionalBranch => {
            let target = instr.near_branch_target();
            if target != 0 && elf.is_executable(target) {
                conds.push(Address(target));
                if seen.insert(target) {
                    work.push_back(target);
                }
            }
            false
        }
        FlowControl::UnconditionalBranch => {
            let target = instr.near_branch_target();
            if target != 0 && elf.is_executable(target) {
                unconds.push((Address(instr.ip()), Address(target)));
                if target >= entry && target < bound_end && seen.insert(target) {
                    work.push_back(target);
                }
            }
            true
        }
        FlowControl::Return
        | FlowControl::IndirectBranch
        | FlowControl::Exception
        | FlowControl::Interrupt => true,
        _ => false,
    }
}

#[allow(clippy::too_many_arguments)]
fn disassemble_function(
    elf: &LoadedElf,
    discovered: DiscoveredFunction,
    next_entry: Option<Address>,
    all_entries: &BTreeSet<Address>,
    sized_ranges: &[(u64, u64)],
    noreturn: &BTreeSet<Address>,
    known_classes: &HashSet<Vec<String>>,
) -> (Function, Vec<Reference>) {
    let is_noreturn = noreturn.contains(&discovered.entry);
    let Some(seg) = elf.segment_at(discovered.entry.0) else {
        let (plate, signature) =
            build_plate_and_signature(&discovered, &[], is_noreturn, known_classes);
        return (
            Function {
                name: discovered.name,
                namespace: discovered.namespace,
                entry: discovered.entry,
                size: discovered.size,
                instructions: Vec::new(),
                plate,
                signature: Some(signature),
                decompilation: None,
            },
            Vec::new(),
        );
    };

    let bound_end = if discovered.size > 0 {
        let sym_end = discovered.entry.0.saturating_add(discovered.size);
        match next_entry {
            Some(next) if next.0 > discovered.entry.0 => sym_end.min(next.0),
            _ => sym_end,
        }
    } else {
        match next_entry {
            Some(next) if next.0 > discovered.entry.0 => next.0,
            _ => seg.end(),
        }
    }
    .min(seg.end());

    let decoded = decode_function_instructions(
        elf,
        seg,
        discovered.entry.0,
        bound_end,
        discovered.size > 0,
        all_entries,
        sized_ranges,
        noreturn,
    );

    // Run parallel per-function analysis passes: constant propagation, jump-table recovery, and
    // calling-convention / signature / plate synthesis.
    let prop = propagate_constants(elf, &decoded);
    let switch_refs = recover_switches(elf, &decoded, &prop.indirect_branch_states);
    let (plate, signature) =
        build_plate_and_signature(&discovered, &decoded, is_noreturn, known_classes);

    let mut formatter = ghidra_formatter();
    let mut instructions = Vec::with_capacity(decoded.len());
    let mut refs = Vec::new();
    let mut body_size = 0u64;

    for instr in decoded {
        let addr = instr.ip();
        let len = instr.len();
        body_size += len as u64;
        let raw_bytes = elf.read_bytes(addr, len).unwrap_or(&[]).to_vec();
        let (mnemonic, operands) = format_ghidra_instruction(&mut formatter, &instr);

        let instr_refs = extract_references(elf, &instr);
        let mut strings = Vec::new();
        for r in &instr_refs {
            if !r.kind.is_call()
                && !r.kind.is_jump()
                && r.kind != ReferenceKind::ThunkReference
                && let Some(preview) = string_preview(elf, r.to.0)
                && !strings.contains(&preview)
            {
                strings.push(preview);
            }
        }
        if let Some(propagated) = prop.strings.get(&addr) {
            for preview in propagated {
                if !strings.contains(preview) {
                    strings.push(preview.clone());
                }
            }
        }
        refs.extend(instr_refs);

        instructions.push(Instruction {
            address: Address(addr),
            size: len as u32,
            mnemonic,
            operands,
            bytes: raw_bytes,
            comment: None,
            strings,
        });
    }

    for (from, to) in prop.computed_calls {
        refs.push(Reference {
            from: Site::Memory(Address(from)),
            operand: 0,
            to: Address(to),
            kind: ReferenceKind::ComputedCall,
        });
    }
    refs.extend(switch_refs);

    let size = if discovered.size > 0 && body_size <= discovered.size {
        discovered.size
    } else {
        body_size
    };

    (
        Function {
            name: discovered.name,
            namespace: discovered.namespace,
            entry: discovered.entry,
            size,
            instructions,
            plate,
            signature: Some(signature),
            decompilation: None,
        },
        refs,
    )
}

fn merge_ranges(sorted: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    let mut out: Vec<(u64, u64)> = Vec::with_capacity(sorted.len());
    for (start, end) in sorted {
        if let Some(last) = out.last_mut()
            && start <= last.1
        {
            last.1 = last.1.max(end);
        } else {
            out.push((start, end));
        }
    }
    out
}

/// Scan read-only / data pointer sections (vtables, `.init_array`, `.fini_array`, function tables)
/// and the ELF header `e_entry` slot for pointers targeting known function entries.
fn collect_data_to_code_refs(
    elf: &LoadedElf,
    func_entries: &BTreeSet<Address>,
    out: &mut Vec<Reference>,
) {
    // ELF64 header `e_entry` field sits at `load_base + 0x18`.
    if let Some(first_seg) = elf.segments.first()
        && first_seg.slice(first_seg.vaddr, 4) == Some(b"\x7fELF")
        && func_entries.contains(&elf.entry_point)
    {
        out.push(Reference {
            from: Site::Memory(Address(first_seg.vaddr + 0x18)),
            operand: 0,
            to: elf.entry_point,
            kind: ReferenceKind::Data,
        });
    }

    for sec in &elf.sections {
        if !matches!(
            sec.name.as_str(),
            ".rodata" | ".data.rel.ro" | ".data" | ".init_array" | ".fini_array"
        ) {
            continue;
        }
        let align_pad = ((8 - (sec.vaddr % 8)) % 8) as usize;
        if align_pad >= sec.data.len() {
            continue;
        }
        let aligned_vaddr = sec.vaddr + align_pad as u64;
        for (idx, chunk) in sec.data[align_pad..].as_chunks::<8>().0.iter().enumerate() {
            let raw = u64::from_le_bytes(*chunk);
            let target = if elf.base != 0 && raw != 0 && raw < elf.base {
                raw.wrapping_add(elf.base)
            } else {
                raw
            };
            if func_entries.contains(&Address(target)) {
                out.push(Reference {
                    from: Site::Memory(Address(aligned_vaddr + (idx as u64) * 8)),
                    operand: 0,
                    to: Address(target),
                    kind: ReferenceKind::Data,
                });
            }
        }
    }
}

/// Decode all instructions in a function, including unowned `.text.unlikely` cold blocks branched
/// to from the function body, while stopping cleanly at non-returning calls, terminators, and
/// other function entries (including `SharedReturnAnalysisCmd`-discovered functions).
#[allow(clippy::too_many_arguments)]
fn decode_function_instructions(
    elf: &LoadedElf,
    seg: &crate::elf::MemorySegment,
    entry: u64,
    bound_end: u64,
    has_known_size: bool,
    all_entries: &BTreeSet<Address>,
    sized_ranges: &[(u64, u64)],
    noreturn: &BTreeSet<Address>,
) -> Vec<IcedInstruction> {
    if entry >= bound_end {
        return Vec::new();
    }
    let start_off = usize::try_from(entry.saturating_sub(seg.vaddr)).unwrap_or(seg.data.len());
    let end_off = usize::try_from(bound_end.saturating_sub(seg.vaddr))
        .unwrap_or(seg.data.len())
        .min(seg.data.len());
    if start_off >= end_off {
        return Vec::new();
    }

    let mut by_addr: BTreeMap<u64, IcedInstruction> = BTreeMap::new();
    let mut cold_work: VecDeque<u64> = VecDeque::new();
    let mut cold_seen: BTreeSet<u64> = BTreeSet::new();

    let is_unowned_cold = |target: u64| -> bool {
        target != 0
            && (target < entry || target >= bound_end)
            && elf.is_executable(target)
            && !all_entries.contains(&Address(target))
            && !in_ranges(sized_ranges, target)
    };

    if has_known_size {
        let mut hot = Vec::new();
        let mut decoder = Decoder::with_ip(
            64,
            &seg.data[start_off..end_off],
            entry,
            DecoderOptions::NONE,
        );
        while decoder.can_decode() {
            let instr = decoder.decode();
            if instr.code() == Code::INVALID {
                break;
            }
            if matches!(
                instr.flow_control(),
                FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch
            ) {
                let target = instr.near_branch_target();
                if is_unowned_cold(target) && cold_seen.insert(target) {
                    cold_work.push_back(target);
                }
            }
            hot.push(instr);
        }
        while hot
            .last()
            .is_some_and(|i| matches!(i.mnemonic(), Mnemonic::Nop | Mnemonic::Int3))
            && hot.len() > 1
            && matches!(
                hot[hot.len() - 2].flow_control(),
                FlowControl::Return
                    | FlowControl::UnconditionalBranch
                    | FlowControl::IndirectBranch
                    | FlowControl::Exception
            )
        {
            hot.pop();
        }
        for instr in hot {
            by_addr.insert(instr.ip(), instr);
        }
    } else {
        let mut work = VecDeque::new();
        let mut queued = BTreeSet::new();
        work.push_back(entry);
        queued.insert(entry);

        while let Some(block_ip) = work.pop_front() {
            let Some(off) =
                usize::try_from(block_ip.checked_sub(seg.vaddr).unwrap_or(u64::MAX)).ok()
            else {
                continue;
            };
            if off >= end_off {
                continue;
            }
            let mut decoder =
                Decoder::with_ip(64, &seg.data[off..end_off], block_ip, DecoderOptions::NONE);
            while decoder.can_decode() {
                let instr = decoder.decode();
                let ip = instr.ip();
                if instr.code() == Code::INVALID || by_addr.contains_key(&ip) {
                    break;
                }
                if ip != entry && all_entries.contains(&Address(ip)) {
                    break;
                }
                let flow = instr.flow_control();
                let target = instr.near_branch_target();
                by_addr.insert(ip, instr);
                match flow {
                    FlowControl::Call => {
                        if noreturn.contains(&Address(target)) {
                            break;
                        }
                    }
                    FlowControl::ConditionalBranch => {
                        if target >= entry && target < bound_end {
                            if queued.insert(target) {
                                work.push_back(target);
                            }
                        } else if is_unowned_cold(target) && cold_seen.insert(target) {
                            cold_work.push_back(target);
                        }
                    }
                    FlowControl::UnconditionalBranch => {
                        if target >= entry && target < bound_end {
                            if queued.insert(target) {
                                work.push_back(target);
                            }
                        } else if is_unowned_cold(target) && cold_seen.insert(target) {
                            cold_work.push_back(target);
                        }
                        break;
                    }
                    FlowControl::Return
                    | FlowControl::IndirectBranch
                    | FlowControl::Exception
                    | FlowControl::Interrupt => break,
                    _ => {}
                }
            }
        }
    }

    // Follow any reachable cold partition blocks belonging to this function.
    while let Some(cold_ip) = cold_work.pop_front() {
        let Some(cold_seg) = elf.segment_at(cold_ip) else {
            continue;
        };
        let Some(off) =
            usize::try_from(cold_ip.checked_sub(cold_seg.vaddr).unwrap_or(u64::MAX)).ok()
        else {
            continue;
        };
        let mut decoder =
            Decoder::with_ip(64, &cold_seg.data[off..], cold_ip, DecoderOptions::NONE);
        while decoder.can_decode() {
            let instr = decoder.decode();
            let ip = instr.ip();
            if instr.code() == Code::INVALID || by_addr.contains_key(&ip) {
                break;
            }
            if !elf.is_executable(ip)
                || all_entries.contains(&Address(ip))
                || in_ranges(sized_ranges, ip)
            {
                break;
            }
            let flow = instr.flow_control();
            let target = instr.near_branch_target();
            by_addr.insert(ip, instr);
            match flow {
                FlowControl::Call => {
                    if noreturn.contains(&Address(target)) {
                        break;
                    }
                }
                FlowControl::ConditionalBranch => {
                    if is_unowned_cold(target) && cold_seen.insert(target) {
                        cold_work.push_back(target);
                    }
                }
                FlowControl::UnconditionalBranch => {
                    if is_unowned_cold(target) && cold_seen.insert(target) {
                        cold_work.push_back(target);
                    }
                    break;
                }
                FlowControl::Return
                | FlowControl::IndirectBranch
                | FlowControl::Exception
                | FlowControl::Interrupt => break,
                _ => {}
            }
        }
    }

    by_addr.into_values().collect()
}

fn ghidra_formatter() -> IntelFormatter {
    let mut fmt = IntelFormatter::new();
    let opts = fmt.options_mut();
    opts.set_uppercase_mnemonics(true);
    opts.set_uppercase_registers(true);
    opts.set_uppercase_hex(false);
    opts.set_hex_prefix("0x");
    opts.set_hex_suffix("");
    opts.set_first_operand_char_index(0);
    opts.set_space_after_operand_separator(true);
    opts.set_space_after_memory_bracket(false);
    opts.set_space_between_memory_add_operators(true);
    opts.set_rip_relative_addresses(true);
    opts.set_branch_leading_zeros(false);
    opts.set_small_hex_numbers_in_decimal(false);
    opts.set_add_leading_zero_to_hex_numbers(false);
    opts.set_show_branch_size(false);
    fmt
}

/// Format an `iced_x86::Instruction` into `(mnemonic, operands)` matching Ghidra's x86-64 Listing.
fn format_ghidra_instruction(
    formatter: &mut IntelFormatter,
    instr: &IcedInstruction,
) -> (String, String) {
    struct SplitOutput {
        prefix: String,
        mnemonic: String,
        operands: String,
        seen_mnemonic: bool,
        in_operands: bool,
    }
    impl FormatterOutput for SplitOutput {
        fn write(&mut self, text: &str, kind: FormatterTextKind) {
            if !self.in_operands {
                match kind {
                    FormatterTextKind::Prefix => {
                        self.prefix.push_str(text);
                    }
                    FormatterTextKind::Mnemonic => {
                        self.mnemonic.push_str(text);
                        self.seen_mnemonic = true;
                    }
                    FormatterTextKind::Text if text.trim().is_empty() => {
                        if self.seen_mnemonic {
                            self.in_operands = true;
                        }
                    }
                    _ => {
                        self.in_operands = true;
                        self.operands.push_str(text);
                    }
                }
            } else {
                self.operands.push_str(text);
            }
        }
    }

    let mut out = SplitOutput {
        prefix: String::new(),
        mnemonic: String::new(),
        operands: String::new(),
        seen_mnemonic: false,
        in_operands: false,
    };
    formatter.format(instr, &mut out);

    // Ghidra decodes `XCHG AX,AX` (`66 90`) and `XCHG RAX,RAX` (`48 90`) as `NOP`.
    if out.mnemonic == "XCHG" && matches!(out.operands.as_str(), "AX, AX" | "EAX, EAX" | "RAX, RAX")
    {
        return ("NOP".to_owned(), String::new());
    }

    let mut mnemonic = normalize_ghidra_mnemonic(&out.mnemonic);
    let prefix_upper = out.prefix.trim().to_ascii_uppercase();
    match prefix_upper.as_str() {
        "REP" | "REPE" | "REPZ" | "REPNE" | "REPNZ" => {
            let suffix = match prefix_upper.as_str() {
                "REPE" | "REPZ" => "REPE",
                "REPNE" | "REPNZ" => "REPNE",
                _ => "REP",
            };
            mnemonic = format!("{mnemonic}.{suffix}");
        }
        "LOCK" => {
            mnemonic = format!("{mnemonic}.LOCK");
        }
        _ => {}
    }

    // Format direct branch targets with Ghidra's 8-digit zero-padded hex for 32-bit addresses.
    let operands = if instr.op_count() == 1
        && matches!(
            instr.op0_kind(),
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
        ) {
        let target = instr.near_branch_target();
        if target <= u32::MAX as u64 {
            format!("0x{target:08x}")
        } else {
            format!("0x{target:x}")
        }
    } else {
        out.operands
    };

    (mnemonic, operands)
}

/// Map Intel condition-code aliases emitted by `iced-x86` to the canonical mnemonics used by
/// Ghidra's x86-64 SLEIGH specification (`x86.sinc`).
fn normalize_ghidra_mnemonic(mnemonic: &str) -> String {
    match mnemonic {
        "JE" => "JZ",
        "JNE" => "JNZ",
        "JB" | "JNAE" => "JC",
        "JAE" | "JNB" => "JNC",
        "SETE" => "SETZ",
        "SETNE" => "SETNZ",
        "SETB" | "SETNAE" => "SETC",
        "SETAE" | "SETNB" => "SETNC",
        "CMOVE" => "CMOVZ",
        "CMOVNE" => "CMOVNZ",
        "CMOVB" | "CMOVNAE" => "CMOVC",
        "CMOVAE" | "CMOVNB" => "CMOVNC",
        other => other,
    }
    .to_owned()
}

fn extract_references(elf: &LoadedElf, instr: &IcedInstruction) -> Vec<Reference> {
    let from = Site::Memory(Address(instr.ip()));
    let mut refs = Vec::new();
    let op_count = instr.op_count();

    for op_idx in 0..op_count {
        match instr.op_kind(op_idx) {
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
                let target = instr.near_branch_target();
                let kind = match instr.flow_control() {
                    FlowControl::Call => ReferenceKind::UnconditionalCall,
                    FlowControl::UnconditionalBranch => ReferenceKind::UnconditionalJump,
                    FlowControl::ConditionalBranch => ReferenceKind::ConditionalJump,
                    _ => ReferenceKind::Flow,
                };
                refs.push(Reference {
                    from,
                    operand: op_idx as i32,
                    to: Address(target),
                    kind,
                });
            }
            OpKind::Memory => {
                if instr.memory_base() == Register::RIP {
                    let target = instr.ip_rel_memory_address();
                    if elf.contains(target) {
                        let kind = match instr.mnemonic() {
                            Mnemonic::Lea => ReferenceKind::Data,
                            Mnemonic::Call => ReferenceKind::Read,
                            Mnemonic::Jmp => ReferenceKind::Data,
                            _ if op_idx == 0 && !is_read_only_dest(instr.mnemonic()) => {
                                ReferenceKind::Write
                            }
                            _ => ReferenceKind::Read,
                        };
                        refs.push(Reference {
                            from,
                            operand: op_idx as i32,
                            to: Address(target),
                            kind,
                        });
                    }
                } else if instr.memory_base() == Register::None
                    && instr.memory_index() == Register::None
                {
                    let target = instr.memory_displacement64();
                    if target >= 0x1000 && elf.contains(target) {
                        let kind = if instr.mnemonic() == Mnemonic::Lea {
                            ReferenceKind::Data
                        } else if op_idx == 0 && !is_read_only_dest(instr.mnemonic()) {
                            ReferenceKind::Write
                        } else {
                            ReferenceKind::Read
                        };
                        refs.push(Reference {
                            from,
                            operand: op_idx as i32,
                            to: Address(target),
                            kind,
                        });
                    }
                }
            }
            OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate64 => {
                let imm = instr.immediate(op_idx);
                // Only treat immediates that point into a loaded section (excluding tiny offsets)
                // as scalar data references, matching Ghidra's ELF Scalar Operand References.
                if imm >= 0x10000 && elf.contains(imm) {
                    refs.push(Reference {
                        from,
                        operand: op_idx as i32,
                        to: Address(imm),
                        kind: ReferenceKind::Data,
                    });
                }
            }
            _ => {}
        }
    }
    refs
}

fn is_read_only_dest(mnemonic: Mnemonic) -> bool {
    matches!(
        mnemonic,
        Mnemonic::Cmp
            | Mnemonic::Test
            | Mnemonic::Push
            | Mnemonic::Comiss
            | Mnemonic::Comisd
            | Mnemonic::Ucomiss
            | Mnemonic::Ucomisd
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_x86_64_instructions_in_ghidra_style() {
        // `48 89 e5` = MOV RBP, RSP; `74 04` = JZ 0x00001009; `e8 00 00 00 00` = CALL 0x0000100a;
        // `66 90` = NOP; `f3 48 ab` = STOSQ.REP; `c3` = RET
        let code = [
            0x48, 0x89, 0xe5, 0x74, 0x04, 0xe8, 0x00, 0x00, 0x00, 0x00, 0x66, 0x90, 0xf3, 0x48,
            0xab, 0xc3,
        ];
        let mut decoder = Decoder::with_ip(64, &code, 0x1000, DecoderOptions::NONE);
        let mut fmt = ghidra_formatter();

        assert_eq!(
            format_ghidra_instruction(&mut fmt, &decoder.decode()),
            ("MOV".into(), "RBP, RSP".into())
        );
        assert_eq!(
            format_ghidra_instruction(&mut fmt, &decoder.decode()),
            ("JZ".into(), "0x00001009".into())
        );
        assert_eq!(
            format_ghidra_instruction(&mut fmt, &decoder.decode()),
            ("CALL".into(), "0x0000100a".into())
        );
        assert_eq!(
            format_ghidra_instruction(&mut fmt, &decoder.decode()),
            ("NOP".into(), "".into())
        );
        let (m4, _) = format_ghidra_instruction(&mut fmt, &decoder.decode());
        assert_eq!(m4, "STOSQ.REP");
        assert_eq!(
            format_ghidra_instruction(&mut fmt, &decoder.decode()),
            ("RET".into(), "".into())
        );
    }
}
