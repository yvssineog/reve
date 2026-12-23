use std::collections::{BTreeSet, HashMap};

use iced_x86::{FlowControl, Instruction as IcedInstruction, Mnemonic, OpKind, Register};
use reve_model::{Address, Reference, ReferenceKind, Site};

use crate::{
    elf::ElfImage,
    passes::{constants::RegisterState, decoded_function::DecodedFunction},
    x86::registers::{gpr_index, immediate_u64},
};

const MAX_SWITCH_CASES: usize = 2048;
const MAX_REGISTER_COPIES: usize = 16;
/// How many instructions before a jump its target can be loaded.
const MAX_TARGET_DISTANCE: usize = 48;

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
    Memory {
        base: Register,
        index: Register,
        scale: u32,
        displacement: u64,
    },
}

impl Tracked {
    fn memory(insn: &IcedInstruction) -> Self {
        Self::Memory {
            base: insn.memory_base(),
            index: insn.memory_index(),
            scale: insn.memory_index_scale(),
            displacement: insn.memory_displacement64(),
        }
    }

    /// Whether the decompiler loses the link between a comparison and the jump: it follows
    /// registers and the stack, not other memory.
    fn is_opaque(self) -> bool {
        matches!(self, Self::Memory { base, .. } if !matches!(base, Register::RBP | Register::RSP))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CaseCount {
    count: usize,
    is_opaque: bool,
}

/// The switches of one function: a reference to each case, and the jumps whose table has no size
/// that a register comparison right before them checks.
#[derive(Default)]
pub(crate) struct Switches {
    pub(crate) cases: Vec<Reference>,
    pub(crate) unbounded: Vec<Address>,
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
        has_known_size: bool,
    ) -> Switches {
        let Some(entry) = function.body().first() else {
            return Switches::default();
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

        // The cases of a function without a size may not be decoded yet.
        let is_case = |target: u64| {
            insn_addrs.contains(&target)
                || (!has_known_size && (func_min..func_max).contains(&target))
        };

        let mut switches = Switches::default();
        for (idx, insn) in decoded.iter().enumerate() {
            if insn.flow_control() != FlowControl::IndirectBranch {
                continue;
            }
            let state = indirect_states.get(&insn.ip());
            let Some(spec) = self.match_jump_table(decoded, idx, state) else {
                continue;
            };
            let bound = Self::find_case_count(decoded, spec.load_idx, spec.index_reg);
            let bounded = bound.and_then(|bound| self.bounded_targets(spec, bound.count));
            let is_unbounded = bounded.is_none() || bound.is_some_and(|bound| bound.is_opaque);
            let targets = bounded.unwrap_or_else(|| self.unbounded_targets(decoded, spec, is_case));
            // The decompiler crashes on a switch without cases or that the entry never reaches.
            if is_unbounded && state.is_some() && !targets.is_empty() {
                switches.unbounded.push(Address(insn.ip()));
            }
            for target in targets {
                switches.cases.push(Reference {
                    from: Site::Memory(Address(insn.ip())),
                    operand: 0,
                    to: Address(target),
                    kind: ReferenceKind::ComputedJump,
                });
            }
        }
        switches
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
        let start = jmp_idx.saturating_sub(MAX_TARGET_DISTANCE);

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
                        if insn.memory_index_scale() == 1 {
                            return self.match_unscaled_load(decoded, i, insn, rel_base, state);
                        }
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

    /// GCC without optimization scales the index in its own `lea reg, [index*4]`.
    fn match_unscaled_load(
        &self,
        decoded: &[IcedInstruction],
        load_idx: usize,
        load: &IcedInstruction,
        rel_base: Option<u64>,
        state: Option<&RegisterState>,
    ) -> Option<TableSpec> {
        let (first, second) = (load.memory_base(), load.memory_index());
        [(first, second), (second, first)]
            .into_iter()
            .find_map(|(scaled, table)| {
                let scaled = gpr_index(scaled)?;
                let start = load_idx.saturating_sub(MAX_REGISTER_COPIES);
                let scale_idx = (start..load_idx).rev().find(|&i| {
                    decoded[i].op0_kind() == OpKind::Register
                        && gpr_index(decoded[i].op0_register()) == Some(scaled)
                })?;
                let scale = &decoded[scale_idx];
                if scale.mnemonic() != Mnemonic::Lea
                    || scale.memory_base() != Register::None
                    || scale.memory_displacement64() != 0
                {
                    return None;
                }
                let table = Self::resolve_register_const(decoded, load_idx, table, state)?;
                let kind = match (scale.memory_index_scale(), rel_base) {
                    (8, None) => TableKind::Abs64 { table },
                    (4, Some(base)) => TableKind::Rel32 { table, base },
                    _ => return None,
                };
                self.elf.is_readable_data(table).then_some(TableSpec {
                    kind,
                    index_reg: gpr_index(scale.memory_index())?,
                    load_idx: scale_idx,
                })
            })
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

    fn bounded_targets(&self, spec: TableSpec, count: usize) -> Option<BTreeSet<u64>> {
        (0..count)
            .map(|i| {
                self.read_table_entry(spec.kind, i)
                    .filter(|&target| self.elf.is_executable(target))
            })
            .collect()
    }

    /// Reads a table up to the first entry that is no case, or to the next table of the function.
    fn unbounded_targets(
        &self,
        decoded: &[IcedInstruction],
        spec: TableSpec,
        is_case: impl Fn(u64) -> bool,
    ) -> BTreeSet<u64> {
        let (table, entry_size) = match spec.kind {
            TableKind::Abs64 { table } => (table, 8),
            TableKind::Abs32 { table } | TableKind::Rel32 { table, .. } => (table, 4),
        };
        let max_cases = decoded
            .iter()
            .filter(|insn| insn.is_ip_rel_memory_operand())
            .map(|insn| insn.ip_rel_memory_address())
            .filter(|&other| other > table)
            .min()
            .map_or(MAX_SWITCH_CASES, |next| {
                MAX_SWITCH_CASES.min(((next - table) / entry_size) as usize)
            });
        let targets: BTreeSet<u64> = (0..max_cases)
            .map_while(|i| {
                self.read_table_entry(spec.kind, i)
                    .filter(|&target| self.elf.is_executable(target) && is_case(target))
            })
            .collect();
        if targets.len() >= 2 {
            targets
        } else {
            BTreeSet::new()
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
    ) -> Option<CaseCount> {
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
                                    return Some(CaseCount {
                                        count: count as usize,
                                        is_opaque: tracked.is_opaque(),
                                    });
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
                        return Some(CaseCount {
                            count: (mask + 1) as usize,
                            is_opaque: tracked.is_opaque(),
                        });
                    }
                }
                Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd
                    if insn.op_count() == 2 && Self::matches_tracked(insn, 0, tracked) =>
                {
                    if insn.op1_kind() == OpKind::Register
                        && let Some(src_reg) = gpr_index(insn.op1_register())
                    {
                        tracked = Tracked::Reg(src_reg);
                    } else if insn.op1_kind() == OpKind::Memory {
                        tracked = Tracked::memory(insn);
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
            (Tracked::Memory { .. }, OpKind::Memory) => tracked == Tracked::memory(insn),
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
            Some(CaseCount {
                count: 0x5c,
                is_opaque: false
            })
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
