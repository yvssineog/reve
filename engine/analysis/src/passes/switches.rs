use std::collections::{BTreeSet, HashMap};

use iced_x86::{FlowControl, Instruction as IcedInstruction, Mnemonic, OpKind, Register};
use reve_model::{Address, Reference, ReferenceKind, Site};

use crate::{
    elf::ElfImage,
    passes::{constants::RegisterState, decoded_function::DecodedFunction},
    x86::registers::{gpr_index, immediate_u64, stack_slot},
};

const MAX_SWITCH_CASES: usize = 2048;
const MAX_REGISTER_COPIES: usize = 16;

#[derive(Clone, Copy, Debug)]
enum TableKind {
    Abs64 { table: u64 },
    Abs32 { table: u64 },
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
    Stack(bool, i64),
}

pub(crate) struct SwitchAnalyzer<'a> {
    elf: &'a ElfImage,
}

impl<'a> SwitchAnalyzer<'a> {
    pub(crate) fn new(elf: &'a ElfImage) -> Self {
        Self { elf }
    }

    pub(crate) fn recover(
        &self,
        function: &DecodedFunction,
        indirect_states: &HashMap<u64, RegisterState>,
    ) -> Vec<Reference> {
        let Some(entry) = function.body().first() else {
            return Vec::new();
        };
        let decoded = function.instructions();
        let insn_addrs: BTreeSet<u64> = decoded.iter().map(|i| i.ip()).collect();
        let func_min = entry.ip();
        let func_max = function
            .body()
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
            let Some(spec) = self.match_jump_table(decoded, idx, state) else {
                continue;
            };
            for target in self.resolve_targets(decoded, spec, &insn_addrs, func_min, func_max) {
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
        &self,
        decoded: &[IcedInstruction],
        jmp_idx: usize,
        state: Option<&RegisterState>,
    ) -> Option<TableSpec> {
        let jmp = &decoded[jmp_idx];
        if jmp.mnemonic() != Mnemonic::Jmp || jmp.op_count() != 1 {
            return None;
        }

        if jmp.op0_kind() == OpKind::Memory {
            let index_reg = gpr_index(jmp.memory_index())?;
            if jmp.memory_index_scale() != 8 {
                return None;
            }
            let table = self.resolve_table_base(decoded, jmp_idx, jmp, state)?;
            return Some(TableSpec {
                kind: TableKind::Abs64 { table },
                index_reg,
                load_idx: jmp_idx,
            });
        }

        if jmp.op0_kind() != OpKind::Register {
            return None;
        }
        let mut target_reg = gpr_index(jmp.op0_register())?;
        let mut rel_base: Option<u64> = None;
        let start = jmp_idx.saturating_sub(16);

        for i in (start..jmp_idx).rev() {
            let insn = &decoded[i];
            if matches!(
                insn.flow_control(),
                FlowControl::Return | FlowControl::Call | FlowControl::IndirectCall
            ) {
                break;
            }
            if insn.op_count() < 2
                || insn.op0_kind() != OpKind::Register
                || gpr_index(insn.op0_register()) != Some(target_reg)
            {
                continue;
            }
            match insn.mnemonic() {
                Mnemonic::Add => {
                    if rel_base.is_none() {
                        if insn.op1_kind() == OpKind::Register {
                            rel_base = Self::resolve_register_const(
                                decoded,
                                i,
                                insn.op1_register(),
                                state,
                            );
                        } else if let Some(imm) = immediate_u64(insn, 1) {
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
                        let table = self.resolve_table_base(decoded, i, insn, state)?;
                        let kind = match (insn.memory_index_scale(), rel_base) {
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

    fn resolve_table_base(
        &self,
        decoded: &[IcedInstruction],
        load_idx: usize,
        insn: &IcedInstruction,
        state: Option<&RegisterState>,
    ) -> Option<u64> {
        let base_reg = insn.memory_base();
        let disp = insn.memory_displacement64();
        let table = if base_reg == Register::None {
            disp
        } else {
            Self::resolve_register_const(decoded, load_idx, base_reg, state)?.wrapping_add(disp)
        };
        (table >= 0x1000 && self.elf.is_readable_data(table)).then_some(table)
    }

    fn resolve_register_const(
        decoded: &[IcedInstruction],
        mut before_idx: usize,
        mut reg: Register,
        state: Option<&RegisterState>,
    ) -> Option<u64> {
        'copies: for _ in 0..MAX_REGISTER_COPIES {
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
                            if let Some(imm) = immediate_u64(insn, 1) {
                                return Some(imm);
                            }
                            if insn.op1_kind() == OpKind::Register {
                                reg = insn.op1_register();
                                before_idx = i;
                                continue 'copies;
                            }
                        }
                        _ => break 'copies,
                    }
                }
            }
            break;
        }
        state.and_then(|st| st.get_reg(reg)?.singleton())
    }

    fn resolve_targets(
        &self,
        decoded: &[IcedInstruction],
        spec: TableSpec,
        insn_addrs: &BTreeSet<u64>,
        func_min: u64,
        func_max: u64,
    ) -> Vec<u64> {
        if let Some(count) = Self::find_case_count(decoded, spec.load_idx, spec.index_reg) {
            let mut unique = BTreeSet::new();
            let mut valid_all = true;
            for i in 0..count {
                let Some(target) = self.read_table_entry(spec.kind, i) else {
                    valid_all = false;
                    break;
                };
                if !self.elf.is_executable(target) {
                    valid_all = false;
                    break;
                }
                unique.insert(target);
            }
            if valid_all && !unique.is_empty() {
                return unique.into_iter().collect();
            }
        }

        let mut unique = BTreeSet::new();
        for i in 0..MAX_SWITCH_CASES {
            let Some(target) = self.read_table_entry(spec.kind, i) else {
                break;
            };
            let inside = insn_addrs.contains(&target) || (target >= func_min && target < func_max);
            if !self.elf.is_executable(target) || !inside {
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

    fn read_table_entry(&self, kind: TableKind, index: usize) -> Option<u64> {
        match kind {
            TableKind::Abs64 { table } => {
                let addr = table.checked_add((index as u64).checked_mul(8)?)?;
                self.elf
                    .is_readable_data(addr)
                    .then(|| self.elf.read_u64(addr))?
            }
            TableKind::Abs32 { table } => {
                let addr = table.checked_add((index as u64).checked_mul(4)?)?;
                if !self.elf.is_readable_data(addr) {
                    return None;
                }
                let b: [u8; 4] = self.elf.read_bytes(addr, 4)?.try_into().ok()?;
                Some(u64::from(u32::from_le_bytes(b)))
            }
            TableKind::Rel32 { table, base } => {
                let addr = table.checked_add((index as u64).checked_mul(4)?)?;
                if !self.elf.is_readable_data(addr) {
                    return None;
                }
                let b: [u8; 4] = self.elf.read_bytes(addr, 4)?.try_into().ok()?;
                Some(base.wrapping_add_signed(i32::from_le_bytes(b) as i64))
            }
        }
    }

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
                        && Self::matches_tracked(insn, 0, tracked)
                        && let Some(bound) = immediate_u64(insn, 1)
                        && bound < MAX_SWITCH_CASES as u64
                    {
                        let hi = (i + 3).min(load_idx);
                        for branch in &decoded[(i + 1)..=hi] {
                            if branch.flow_control() == FlowControl::ConditionalBranch {
                                let count = match branch.mnemonic() {
                                    Mnemonic::Ja | Mnemonic::Jbe | Mnemonic::Jg | Mnemonic::Jle => {
                                        bound + 1
                                    }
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
                        && Self::matches_tracked(insn, 0, tracked)
                        && let Some(mask) = immediate_u64(insn, 1)
                        && mask >= 1
                        && mask < MAX_SWITCH_CASES as u64
                        && (mask + 1).is_power_of_two()
                    {
                        return Some((mask + 1) as usize);
                    }
                }
                Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd
                    if insn.op_count() == 2 && Self::matches_tracked(insn, 0, tracked) =>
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
            (Tracked::Stack(is_rbp, disp), OpKind::Memory) => {
                stack_slot(insn) == Some((is_rbp, disp))
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use iced_x86::{Decoder, DecoderOptions};

    use super::*;

    #[test]
    fn recovers_bounds_through_stack_slot_and_register_copy() {
        let code: &[u8] = &[
            0x83, 0x7d, 0xe4, 0x5b, 0x77, 0x3e, 0x8b, 0x45, 0xe4, 0x48, 0x8b, 0x04, 0xc5, 0x40,
            0x46, 0x41, 0x00, 0xff, 0xe0,
        ];
        let mut decoder = Decoder::with_ip(64, code, 0x401c05, DecoderOptions::NONE);
        let insns: Vec<IcedInstruction> = decoder.iter().collect();
        assert_eq!(
            SwitchAnalyzer::find_case_count(&insns, 3, gpr_index(Register::RAX).unwrap()),
            Some(0x5c)
        );
    }

    #[test]
    fn follows_register_copies_without_recursing() {
        // lea rbx, [rip + 0x10]; mov rax, rbx
        let short: &[u8] = &[0x48, 0x8d, 0x1d, 0x10, 0x00, 0x00, 0x00, 0x48, 0x89, 0xd8];
        let insns: Vec<IcedInstruction> = Decoder::with_ip(64, short, 0x1000, DecoderOptions::NONE)
            .iter()
            .collect();
        assert_eq!(
            SwitchAnalyzer::resolve_register_const(&insns, insns.len(), Register::RAX, None),
            Some(0x1017)
        );

        // mov rax, rbx; mov rbx, rax, repeated
        let chain = [0x48, 0x89, 0xd8, 0x48, 0x89, 0xc3].repeat(200_000);
        let insns: Vec<IcedInstruction> =
            Decoder::with_ip(64, &chain, 0x1000, DecoderOptions::NONE)
                .iter()
                .collect();
        assert_eq!(
            SwitchAnalyzer::resolve_register_const(&insns, insns.len(), Register::RAX, None),
            None
        );
    }
}
