//! Parallel x86-64 jump-table / switch recovery.
//!
//! Replaces Ghidra's `Decompiler Switch Analysis` for GCC/Clang x86-64 jump tables by backward
//! slicing indirect branches (`JMP reg` and `JMP [table + idx*scale]`) to recover table base,
//! entry encoding (`Abs64`, `Abs32`, `Rel32`), and case bounds (`CMP + Jcc` or `AND mask`).

use std::collections::{BTreeSet, HashMap};

use iced_x86::{FlowControl, Instruction as IcedInstruction, Mnemonic, OpKind, Register};
use reve_model::{Address, Reference, ReferenceKind, Site};

use crate::{
    constprop::{RegState, gpr_index},
    elf::LoadedElf,
};

const MAX_SWITCH_CASES: usize = 2048;

#[derive(Clone, Copy, Debug)]
enum TableKind {
    /// 8-byte absolute target addresses at `table + idx * 8`.
    Abs64 { table: u64 },
    /// 4-byte unsigned absolute target addresses at `table + idx * 4`.
    Abs32 { table: u64 },
    /// 4-byte signed offsets relative to `base` stored at `table + idx * 4`.
    Rel32 { table: u64, base: u64 },
}

#[derive(Clone, Copy, Debug)]
struct TableSpec {
    kind: TableKind,
    index_reg: usize,
    load_idx: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Tracked {
    Reg(usize),
    /// Stack slot `(is_rbp, displacement)`.
    Stack(bool, i64),
}

/// Recover `ReferenceKind::ComputedJump` switch references for all indirect branches in one
/// function.
pub fn recover_switches(
    elf: &LoadedElf,
    decoded: &[IcedInstruction],
    indirect_states: &HashMap<u64, RegState>,
) -> Vec<Reference> {
    if decoded.is_empty() {
        return Vec::new();
    }
    let insn_addrs: BTreeSet<u64> = decoded.iter().map(|i| i.ip()).collect();
    let func_min = *insn_addrs.first().unwrap();
    let func_max = decoded
        .iter()
        .map(|i| i.next_ip())
        .max()
        .unwrap_or(func_min);

    let mut refs = Vec::new();
    for (idx, insn) in decoded.iter().enumerate() {
        if insn.flow_control() != FlowControl::IndirectBranch {
            continue;
        }
        let state = indirect_states.get(&insn.ip());
        let Some(spec) = match_jump_table(elf, decoded, idx, state) else {
            continue;
        };
        let targets = resolve_targets(elf, decoded, spec, &insn_addrs, func_min, func_max);
        for target in targets {
            refs.push(Reference {
                from: Site::Memory(Address(insn.ip())),
                operand: 0,
                to: Address(target),
                kind: ReferenceKind::ComputedJump,
            });
        }
    }
    refs
}

fn match_jump_table(
    elf: &LoadedElf,
    decoded: &[IcedInstruction],
    jmp_idx: usize,
    state: Option<&RegState>,
) -> Option<TableSpec> {
    let jmp = &decoded[jmp_idx];
    if jmp.mnemonic() != Mnemonic::Jmp || jmp.op_count() != 1 {
        return None;
    }

    // Form 1: `JMP qword ptr [table + idx*8]` or `JMP qword ptr [base + idx*8]`.
    if jmp.op0_kind() == OpKind::Memory {
        let index_reg = gpr_index(jmp.memory_index())?;
        let scale = jmp.memory_index_scale();
        if scale != 8 {
            return None;
        }
        let table = resolve_mem_table_base(elf, decoded, jmp_idx, jmp, state)?;
        return Some(TableSpec {
            kind: TableKind::Abs64 { table },
            index_reg,
            load_idx: jmp_idx,
        });
    }

    // Form 2+: `JMP reg`. Walk backwards inside the function to trace how `reg` was loaded.
    if jmp.op0_kind() != OpKind::Register {
        return None;
    }
    let mut target_reg = gpr_index(jmp.op0_register())?;
    let mut rel_base: Option<u64> = None;
    let start = jmp_idx.saturating_sub(16);

    for i in (start..jmp_idx).rev() {
        let insn = &decoded[i];
        // Stop if we cross a call or return boundary.
        if matches!(
            insn.flow_control(),
            FlowControl::Return | FlowControl::Call | FlowControl::IndirectCall
        ) {
            break;
        }
        if insn.op_count() < 2 || insn.op0_kind() != OpKind::Register {
            continue;
        }
        if gpr_index(insn.op0_register()) != Some(target_reg) {
            continue;
        }
        match insn.mnemonic() {
            Mnemonic::Add => {
                // PIC jump table: `add reg, base_reg` or `add reg, imm`.
                if rel_base.is_none() {
                    if insn.op1_kind() == OpKind::Register {
                        let base_r = insn.op1_register();
                        rel_base = resolve_register_const(decoded, i, base_r, state);
                    } else if let Some(imm) = imm_u64(insn, 1) {
                        rel_base = Some(imm);
                    }
                }
            }
            Mnemonic::Mov | Mnemonic::Movsxd | Mnemonic::Movsx | Mnemonic::Movzx => {
                if insn.op1_kind() == OpKind::Register {
                    target_reg = gpr_index(insn.op1_register())?;
                    continue;
                }
                if insn.op1_kind() == OpKind::Memory {
                    let index_reg = gpr_index(insn.memory_index())?;
                    let scale = insn.memory_index_scale();
                    let table = resolve_mem_table_base(elf, decoded, i, insn, state)?;
                    let kind = match (scale, rel_base) {
                        (8, None) => TableKind::Abs64 { table },
                        (4, Some(base)) => TableKind::Rel32 { table, base },
                        (4, None) => TableKind::Abs32 { table },
                        _ => return None,
                    };
                    return Some(TableSpec {
                        kind,
                        index_reg,
                        load_idx: i,
                    });
                }
                return None;
            }
            _ => return None,
        }
    }
    None
}

fn resolve_mem_table_base(
    elf: &LoadedElf,
    decoded: &[IcedInstruction],
    load_idx: usize,
    insn: &IcedInstruction,
    state: Option<&RegState>,
) -> Option<u64> {
    let base_reg = insn.memory_base();
    let disp = insn.memory_displacement64();
    let table = if base_reg == Register::None {
        disp
    } else {
        let base_val = resolve_register_const(decoded, load_idx, base_reg, state)?;
        base_val.wrapping_add(disp)
    };
    if table >= 0x1000 && elf.is_readable_data(table) {
        Some(table)
    } else {
        None
    }
}

fn resolve_register_const(
    decoded: &[IcedInstruction],
    before_idx: usize,
    reg: Register,
    state: Option<&RegState>,
) -> Option<u64> {
    let target = gpr_index(reg)?;
    let start = before_idx.saturating_sub(24);
    for i in (start..before_idx).rev() {
        let insn = &decoded[i];
        if insn.op_count() >= 2
            && insn.op0_kind() == OpKind::Register
            && gpr_index(insn.op0_register()) == Some(target)
        {
            match insn.mnemonic() {
                Mnemonic::Lea if insn.memory_base() == Register::RIP => {
                    return Some(insn.ip_rel_memory_address());
                }
                Mnemonic::Lea
                    if insn.memory_base() == Register::None
                        && insn.memory_index() == Register::None =>
                {
                    return Some(insn.memory_displacement64());
                }
                Mnemonic::Mov => {
                    if let Some(imm) = imm_u64(insn, 1) {
                        return Some(imm);
                    }
                    if insn.op1_kind() == OpKind::Register {
                        return resolve_register_const(decoded, i, insn.op1_register(), state);
                    }
                }
                _ => break,
            }
        }
    }
    state.and_then(|st| st.get_reg(reg)?.singleton())
}

fn resolve_targets(
    elf: &LoadedElf,
    decoded: &[IcedInstruction],
    spec: TableSpec,
    insn_addrs: &BTreeSet<u64>,
    func_min: u64,
    func_max: u64,
) -> Vec<u64> {
    let is_valid_case = |target: u64| -> bool {
        elf.is_executable(target)
            && (insn_addrs.contains(&target) || (target >= func_min && target < func_max))
    };

    if let Some(count) = find_case_count(decoded, spec.load_idx, spec.index_reg) {
        let mut unique = BTreeSet::new();
        let mut valid_all = true;
        for i in 0..count {
            let Some(target) = read_table_entry(elf, spec.kind, i) else {
                valid_all = false;
                break;
            };
            if !elf.is_executable(target) {
                valid_all = false;
                break;
            }
            unique.insert(target);
        }
        if valid_all && !unique.is_empty() {
            return unique.into_iter().collect();
        }
    }

    // Fallback: probe consecutive entries in the table while every target lies inside the
    // function's own instructions.
    let mut unique = BTreeSet::new();
    for i in 0..MAX_SWITCH_CASES {
        let Some(target) = read_table_entry(elf, spec.kind, i) else {
            break;
        };
        if !is_valid_case(target) {
            break;
        }
        unique.insert(target);
    }
    if unique.len() >= 2 {
        unique.into_iter().collect()
    } else {
        Vec::new()
    }
}

fn read_table_entry(elf: &LoadedElf, kind: TableKind, index: usize) -> Option<u64> {
    match kind {
        TableKind::Abs64 { table } => {
            let addr = table.checked_add((index as u64).checked_mul(8)?)?;
            if !elf.is_readable_data(addr) {
                return None;
            }
            elf.read_u64(addr)
        }
        TableKind::Abs32 { table } => {
            let addr = table.checked_add((index as u64).checked_mul(4)?)?;
            if !elf.is_readable_data(addr) {
                return None;
            }
            let b: [u8; 4] = elf.read_bytes(addr, 4)?.try_into().ok()?;
            Some(u64::from(u32::from_le_bytes(b)))
        }
        TableKind::Rel32 { table, base } => {
            let addr = table.checked_add((index as u64).checked_mul(4)?)?;
            if !elf.is_readable_data(addr) {
                return None;
            }
            let b: [u8; 4] = elf.read_bytes(addr, 4)?.try_into().ok()?;
            let rel = i32::from_le_bytes(b) as i64;
            Some(base.wrapping_add_signed(rel))
        }
    }
}

/// Backward-slice the index register from `load_idx` to locate a `CMP + Jcc` or `AND mask`
/// bounds check guarding the jump table.
fn find_case_count(
    decoded: &[IcedInstruction],
    load_idx: usize,
    index_reg: usize,
) -> Option<usize> {
    let mut tracked = Tracked::Reg(index_reg);
    let start = load_idx.saturating_sub(32);

    for i in (start..load_idx).rev() {
        let insn = &decoded[i];
        match insn.mnemonic() {
            Mnemonic::Cmp => {
                if insn.op_count() == 2
                    && matches_tracked(insn, 0, tracked)
                    && let Some(bound) = imm_u64(insn, 1)
                    && bound < MAX_SWITCH_CASES as u64
                {
                    // Find the conditional branch immediately following this `CMP`.
                    let hi = (i + 3).min(load_idx);
                    for branch in &decoded[(i + 1)..=hi] {
                        if branch.flow_control() == FlowControl::ConditionalBranch {
                            let count = match branch.mnemonic() {
                                // `ja` / `jbe` / `jg` / `jle` test `<= bound` => `bound + 1` cases.
                                Mnemonic::Ja | Mnemonic::Jbe | Mnemonic::Jg | Mnemonic::Jle => {
                                    bound + 1
                                }
                                // `jae` / `jb` / `jge` / `jl` test `< bound` => `bound` cases.
                                Mnemonic::Jae | Mnemonic::Jb | Mnemonic::Jge | Mnemonic::Jl => {
                                    bound
                                }
                                _ => continue,
                            };
                            if count >= 2 && count <= MAX_SWITCH_CASES as u64 {
                                return Some(count as usize);
                            }
                        }
                    }
                }
            }
            Mnemonic::And => {
                if insn.op_count() == 2
                    && matches_tracked(insn, 0, tracked)
                    && let Some(mask) = imm_u64(insn, 1)
                    && mask >= 1
                    && mask < MAX_SWITCH_CASES as u64
                    && (mask + 1).is_power_of_two()
                {
                    return Some((mask + 1) as usize);
                }
            }
            Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd
                if insn.op_count() == 2 && matches_tracked(insn, 0, tracked) =>
            {
                if insn.op1_kind() == OpKind::Register
                    && let Some(src_reg) = gpr_index(insn.op1_register())
                {
                    tracked = Tracked::Reg(src_reg);
                } else if insn.op1_kind() == OpKind::Memory
                    && let Some((is_rbp, disp)) = stack_slot(insn)
                {
                    tracked = Tracked::Stack(is_rbp, disp);
                }
            }
            _ => {}
        }
    }
    None
}

fn matches_tracked(insn: &IcedInstruction, op_idx: u32, tracked: Tracked) -> bool {
    match (tracked, insn.op_kind(op_idx)) {
        (Tracked::Reg(r), OpKind::Register) => gpr_index(insn.op_register(op_idx)) == Some(r),
        (Tracked::Stack(is_rbp, disp), OpKind::Memory) => stack_slot(insn) == Some((is_rbp, disp)),
        _ => false,
    }
}

fn stack_slot(insn: &IcedInstruction) -> Option<(bool, i64)> {
    if insn.memory_index() != Register::None {
        return None;
    }
    match insn.memory_base() {
        Register::RBP => Some((true, insn.memory_displacement64() as i64)),
        Register::RSP => Some((false, insn.memory_displacement64() as i64)),
        _ => None,
    }
}

fn imm_u64(insn: &IcedInstruction, op_idx: u32) -> Option<u64> {
    match insn.op_kind(op_idx) {
        OpKind::Immediate8
        | OpKind::Immediate8_2nd
        | OpKind::Immediate16
        | OpKind::Immediate32
        | OpKind::Immediate64
        | OpKind::Immediate8to16
        | OpKind::Immediate8to32
        | OpKind::Immediate8to64
        | OpKind::Immediate32to64 => Some(insn.immediate(op_idx)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use iced_x86::{Decoder, DecoderOptions};

    use super::*;

    #[test]
    fn recovers_bounds_through_stack_slot_and_register_copy() {
        // `cmp dword ptr [rbp-0x1c], 0x5b; ja +0x3e; mov eax, [rbp-0x1c]; mov rax, [rax*8+0x414640]; jmp rax`
        let code: &[u8] = &[
            0x83, 0x7d, 0xe4, 0x5b, // cmp dword ptr [rbp-0x1c], 0x5b
            0x77, 0x3e, // ja +0x3e
            0x8b, 0x45, 0xe4, // mov eax, [rbp-0x1c]
            0x48, 0x8b, 0x04, 0xc5, 0x40, 0x46, 0x41, 0x00, // mov rax, [rax*8+0x414640]
            0xff, 0xe0, // jmp rax
        ];
        let mut decoder = Decoder::with_ip(64, code, 0x401c05, DecoderOptions::NONE);
        let insns: Vec<IcedInstruction> = decoder.iter().collect();
        assert_eq!(
            find_case_count(&insns, 3, gpr_index(Register::RAX).unwrap()),
            Some(0x5c)
        );
    }
}
