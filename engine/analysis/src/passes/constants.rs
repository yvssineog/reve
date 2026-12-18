use std::collections::{BTreeMap, HashMap, VecDeque};

use iced_x86::{FlowControl, Instruction as IcedInstruction, Mnemonic, OpKind, Register};

use crate::{
    elf::ElfImage,
    passes::{decoded_function::DecodedFunction, strings::StringScanner},
    x86::registers::{gpr_index, immediate_i64, stack_slot},
};

const MAX_CONST_VALUES: usize = 8;
const MAX_BLOCK_VISITS: u8 = 2;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct ConstSet {
    values: Vec<u64>,
    overflowed: bool,
}

impl ConstSet {
    pub(crate) fn unknown() -> Self {
        Self {
            values: Vec::new(),
            overflowed: true,
        }
    }

    pub(crate) fn single(value: u64) -> Self {
        Self {
            values: vec![value],
            overflowed: false,
        }
    }

    pub(crate) fn is_known(&self) -> bool {
        !self.overflowed && !self.values.is_empty()
    }

    pub(crate) fn values(&self) -> &[u64] {
        if self.overflowed { &[] } else { &self.values }
    }

    pub(crate) fn singleton(&self) -> Option<u64> {
        if !self.overflowed && self.values.len() == 1 {
            Some(self.values[0])
        } else {
            None
        }
    }

    pub(crate) fn join(&mut self, other: &Self) -> bool {
        if self.overflowed {
            return false;
        }
        if other.overflowed {
            self.values.clear();
            self.overflowed = true;
            return true;
        }
        let mut changed = false;
        for &val in &other.values {
            if !self.values.contains(&val) {
                if self.values.len() >= MAX_CONST_VALUES {
                    self.values.clear();
                    self.overflowed = true;
                    return true;
                }
                self.values.push(val);
                changed = true;
            }
        }
        changed
    }

    fn add_offset(&self, delta: i64) -> Self {
        if !self.is_known() {
            return Self::unknown();
        }
        Self {
            values: self
                .values
                .iter()
                .map(|&v| v.wrapping_add_signed(delta))
                .collect(),
            overflowed: false,
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct RegisterState {
    regs: [Option<ConstSet>; 16],
    stack: BTreeMap<(bool, i64), ConstSet>,
}

impl RegisterState {
    pub(crate) fn get_reg(&self, reg: Register) -> Option<&ConstSet> {
        let idx = gpr_index(reg)?;
        self.regs[idx].as_ref().filter(|s| s.is_known())
    }

    fn set_reg(&mut self, reg: Register, val: ConstSet) {
        let Some(idx) = gpr_index(reg) else {
            return;
        };
        self.regs[idx] = val.is_known().then_some(val);
    }

    fn clear_reg(&mut self, reg: Register) {
        if let Some(idx) = gpr_index(reg) {
            self.regs[idx] = None;
        }
    }

    fn clear_caller_saved(&mut self) {
        // SysV AMD64 caller-saved GPRs.
        for reg in [
            Register::RAX,
            Register::RCX,
            Register::RDX,
            Register::RSI,
            Register::RDI,
            Register::R8,
            Register::R9,
            Register::R10,
            Register::R11,
        ] {
            self.clear_reg(reg);
        }
    }

    fn join(&mut self, incoming: &Self) -> bool {
        let mut changed = false;
        for idx in 0..16 {
            match (&mut self.regs[idx], &incoming.regs[idx]) {
                (Some(cur), Some(inc)) => {
                    if cur.join(inc) {
                        changed = true;
                    }
                    if !cur.is_known() {
                        self.regs[idx] = None;
                    }
                }
                (Some(_), None) => {
                    self.regs[idx] = None;
                    changed = true;
                }
                _ => {}
            }
        }
        let keys: Vec<(bool, i64)> = self.stack.keys().copied().collect();
        for key in keys {
            match incoming.stack.get(&key) {
                Some(inc) => {
                    let cur = self.stack.get_mut(&key).unwrap();
                    if cur.join(inc) {
                        changed = true;
                    }
                    if !cur.is_known() {
                        self.stack.remove(&key);
                    }
                }
                None => {
                    self.stack.remove(&key);
                    changed = true;
                }
            }
        }
        changed
    }
}

#[derive(Default)]
pub(crate) struct PropagationResult {
    pub strings: HashMap<u64, Vec<String>>,
    pub computed_calls: Vec<(u64, u64)>,
    pub indirect_branch_states: HashMap<u64, RegisterState>,
}

pub(crate) struct ConstantPropagator<'a> {
    elf: &'a ElfImage,
    string_cache: HashMap<u64, Option<String>>,
}

impl<'a> ConstantPropagator<'a> {
    pub(crate) fn new(elf: &'a ElfImage) -> Self {
        Self {
            elf,
            string_cache: HashMap::new(),
        }
    }

    pub(crate) fn run(&mut self, function: &DecodedFunction) -> PropagationResult {
        let decoded = function.instructions();
        if decoded.is_empty() {
            return PropagationResult::default();
        }

        let addr_to_idx: HashMap<u64, usize> = decoded
            .iter()
            .enumerate()
            .map(|(i, insn)| (insn.ip(), i))
            .collect();
        let block_starts = Self::build_block_starts(function, &addr_to_idx);
        let num_blocks = block_starts.len() - 1;
        let idx_to_block: HashMap<usize, usize> = block_starts[..num_blocks]
            .iter()
            .enumerate()
            .map(|(b, &start)| (start, b))
            .collect();
        let Some(&entry_block) = idx_to_block.get(&function.entry_index()) else {
            return PropagationResult::default();
        };

        let mut entry_states: Vec<Option<RegisterState>> = vec![None; num_blocks];
        let mut visits: Vec<u8> = vec![0; num_blocks];
        let mut work = VecDeque::from([entry_block]);
        entry_states[entry_block] = Some(RegisterState::default());

        let mut out = PropagationResult::default();
        while let Some(block_id) = work.pop_front() {
            if visits[block_id] >= MAX_BLOCK_VISITS {
                continue;
            }
            visits[block_id] += 1;
            let Some(mut state) = entry_states[block_id].clone() else {
                continue;
            };

            let start = block_starts[block_id];
            let end = block_starts[block_id + 1];
            for insn in &decoded[start..end] {
                if insn.flow_control() == FlowControl::IndirectBranch {
                    out.indirect_branch_states.insert(insn.ip(), state.clone());
                }
                self.step_instruction(insn, &mut state, &mut out);
            }

            let last = &decoded[end - 1];
            let falls_through = function.runs_into_next(end - 1);
            let mut enqueue = |target_idx: usize, st: &RegisterState| {
                let Some(&succ) = idx_to_block.get(&target_idx) else {
                    return;
                };
                match &mut entry_states[succ] {
                    None => {
                        entry_states[succ] = Some(st.clone());
                        work.push_back(succ);
                    }
                    Some(existing) => {
                        if existing.join(st) && visits[succ] < MAX_BLOCK_VISITS {
                            work.push_back(succ);
                        }
                    }
                }
            };

            match last.flow_control() {
                FlowControl::ConditionalBranch => {
                    if let Some(&t) = addr_to_idx.get(&last.near_branch_target()) {
                        enqueue(t, &state);
                    }
                    if falls_through {
                        enqueue(end, &state);
                    }
                }
                FlowControl::UnconditionalBranch => {
                    if let Some(&t) = addr_to_idx.get(&last.near_branch_target()) {
                        enqueue(t, &state);
                    }
                }
                FlowControl::Return
                | FlowControl::IndirectBranch
                | FlowControl::Exception
                | FlowControl::Interrupt => {}
                _ => {
                    if falls_through {
                        enqueue(end, &state);
                    }
                }
            }
        }

        out.computed_calls.sort_unstable();
        out.computed_calls.dedup();
        out
    }

    fn build_block_starts(
        function: &DecodedFunction,
        addr_to_idx: &HashMap<u64, usize>,
    ) -> Vec<usize> {
        let decoded = function.instructions();
        let mut is_leader = vec![false; decoded.len()];
        is_leader[0] = true;
        if let Some(entry) = is_leader.get_mut(function.entry_index()) {
            *entry = true;
        }
        for (i, insn) in decoded.iter().enumerate() {
            if i + 1 < decoded.len() && !function.runs_into_next(i) {
                is_leader[i + 1] = true;
            }
            match insn.flow_control() {
                FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch => {
                    if let Some(&t) = addr_to_idx.get(&insn.near_branch_target()) {
                        is_leader[t] = true;
                    }
                    if i + 1 < decoded.len() {
                        is_leader[i + 1] = true;
                    }
                }
                FlowControl::Return
                | FlowControl::IndirectBranch
                | FlowControl::Exception
                | FlowControl::Interrupt
                    if i + 1 < decoded.len() =>
                {
                    is_leader[i + 1] = true;
                }
                _ => {}
            }
        }
        let mut starts: Vec<usize> = is_leader
            .iter()
            .enumerate()
            .filter_map(|(i, &leader)| leader.then_some(i))
            .collect();
        starts.push(decoded.len());
        starts
    }

    fn step_instruction(
        &mut self,
        insn: &IcedInstruction,
        state: &mut RegisterState,
        out: &mut PropagationResult,
    ) {
        let mnem = insn.mnemonic();

        if matches!(
            mnem,
            Mnemonic::Movsb | Mnemonic::Movsw | Mnemonic::Movsd | Mnemonic::Movsq
        ) && (insn.has_rep_prefix() || insn.has_repe_prefix())
        {
            if let Some(src_vals) = state.get_reg(Register::RSI).cloned() {
                self.record_strings(insn.ip(), &src_vals, out);
            }
            state.clear_reg(Register::RSI);
            state.clear_reg(Register::RDI);
            state.clear_reg(Register::RCX);
            return;
        }

        match insn.flow_control() {
            FlowControl::Call => {
                state.clear_caller_saved();
                return;
            }
            FlowControl::IndirectCall => {
                if insn.op0_kind() == OpKind::Register
                    && let Some(targets) = state.get_reg(insn.op0_register())
                {
                    for &target in targets.values() {
                        if self.elf.is_executable(target) {
                            out.computed_calls.push((insn.ip(), target));
                        }
                    }
                }
                state.clear_caller_saved();
                return;
            }
            _ => {}
        }

        let op_count = insn.op_count();
        if op_count == 0 {
            return;
        }

        match mnem {
            Mnemonic::Mov if op_count == 2 => {
                let src_val = self.eval_source(insn, 1, state);
                match insn.op0_kind() {
                    OpKind::Register => {
                        let dst = insn.op0_register();
                        if matches!(insn.op1_kind(), OpKind::Register | OpKind::Memory)
                            && insn.memory_base() != Register::RIP
                            && let Some(vals) = &src_val
                        {
                            self.record_strings(insn.ip(), vals, out);
                        }
                        if let Some(vals) = src_val {
                            state.set_reg(dst, vals);
                        } else {
                            state.clear_reg(dst);
                        }
                    }
                    OpKind::Memory => {
                        if let Some(slot) = stack_slot(insn) {
                            if let Some(vals) = src_val {
                                state.stack.insert(slot, vals);
                            } else {
                                state.stack.remove(&slot);
                            }
                        } else if insn.op1_kind() == OpKind::Register
                            && let Some(vals) = &src_val
                        {
                            self.record_strings(insn.ip(), vals, out);
                        }
                    }
                    _ => {}
                }
            }
            Mnemonic::Lea if op_count == 2 && insn.op0_kind() == OpKind::Register => {
                let dst = insn.op0_register();
                if insn.memory_base() == Register::RIP {
                    state.set_reg(dst, ConstSet::single(insn.ip_rel_memory_address()));
                } else if insn.memory_index() == Register::None {
                    if insn.memory_base() == Register::None {
                        state.set_reg(dst, ConstSet::single(insn.memory_displacement64()));
                    } else if let Some(base) = state.get_reg(insn.memory_base()).cloned() {
                        let shifted = base.add_offset(insn.memory_displacement64() as i64);
                        self.record_strings(insn.ip(), &shifted, out);
                        state.set_reg(dst, shifted);
                    } else {
                        state.clear_reg(dst);
                    }
                } else {
                    state.clear_reg(dst);
                }
            }
            Mnemonic::Cmove
            | Mnemonic::Cmovne
            | Mnemonic::Cmova
            | Mnemonic::Cmovae
            | Mnemonic::Cmovb
            | Mnemonic::Cmovbe
            | Mnemonic::Cmovg
            | Mnemonic::Cmovge
            | Mnemonic::Cmovl
            | Mnemonic::Cmovle
            | Mnemonic::Cmovo
            | Mnemonic::Cmovno
            | Mnemonic::Cmovp
            | Mnemonic::Cmovnp
            | Mnemonic::Cmovs
            | Mnemonic::Cmovns
                if op_count == 2 && insn.op0_kind() == OpKind::Register =>
            {
                let dst = insn.op0_register();
                let src_val = self.eval_source(insn, 1, state);
                if let Some(vals) = &src_val {
                    self.record_strings(insn.ip(), vals, out);
                }
                match (state.get_reg(dst).cloned(), src_val) {
                    (Some(mut existing), Some(incoming)) => {
                        existing.join(&incoming);
                        state.set_reg(dst, existing);
                    }
                    _ => state.clear_reg(dst),
                }
            }
            Mnemonic::Xor => {
                if op_count == 2
                    && insn.op0_kind() == OpKind::Register
                    && insn.op1_kind() == OpKind::Register
                    && gpr_index(insn.op0_register()) == gpr_index(insn.op1_register())
                {
                    state.set_reg(insn.op0_register(), ConstSet::single(0));
                } else if insn.op0_kind() == OpKind::Register {
                    state.clear_reg(insn.op0_register());
                }
            }
            Mnemonic::Add | Mnemonic::Sub
                if op_count == 2 && insn.op0_kind() == OpKind::Register =>
            {
                let dst = insn.op0_register();
                if let Some(imm) = immediate_i64(insn, 1)
                    && let Some(cur) = state.get_reg(dst).cloned()
                {
                    let delta = if mnem == Mnemonic::Add {
                        imm
                    } else {
                        imm.wrapping_neg()
                    };
                    state.set_reg(dst, cur.add_offset(delta));
                } else {
                    state.clear_reg(dst);
                }
            }
            Mnemonic::Push => {
                if insn.op0_kind() == OpKind::Register
                    && let Some(vals) = state.get_reg(insn.op0_register()).cloned()
                {
                    self.record_strings(insn.ip(), &vals, out);
                }
            }
            Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Nop | Mnemonic::Prefetcht0 => {}
            _ => {
                match insn.op0_kind() {
                    OpKind::Register => state.clear_reg(insn.op0_register()),
                    OpKind::Memory => {
                        if let Some(slot) = stack_slot(insn) {
                            state.stack.remove(&slot);
                        }
                    }
                    _ => {}
                }
                if matches!(
                    mnem,
                    Mnemonic::Mul | Mnemonic::Imul | Mnemonic::Div | Mnemonic::Idiv
                ) {
                    state.clear_reg(Register::RAX);
                    state.clear_reg(Register::RDX);
                } else if mnem == Mnemonic::Cdq || mnem == Mnemonic::Cqo {
                    state.clear_reg(Register::RDX);
                }
            }
        }
    }

    fn eval_source(
        &self,
        insn: &IcedInstruction,
        op_idx: u32,
        state: &RegisterState,
    ) -> Option<ConstSet> {
        match insn.op_kind(op_idx) {
            OpKind::Immediate8
            | OpKind::Immediate8_2nd
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate64
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32to64 => Some(ConstSet::single(insn.immediate(op_idx))),
            OpKind::Register => state.get_reg(insn.op_register(op_idx)).cloned(),
            OpKind::Memory => {
                if let Some(slot) = stack_slot(insn) {
                    return state.stack.get(&slot).cloned();
                }
                if insn.memory_base() == Register::RIP {
                    let target = insn.ip_rel_memory_address();
                    if self.elf.is_readable_data(target)
                        && self.elf.section_at(target).is_some_and(|s| !s.write)
                        && let Some(val) = self.elf.read_u64(target)
                    {
                        return Some(ConstSet::single(val));
                    }
                }
                None
            }
            _ => None,
        }
    }

    fn record_strings(&mut self, ip: u64, set: &ConstSet, out: &mut PropagationResult) {
        let scanner = StringScanner::new(self.elf);
        for &addr in set.values() {
            if addr < 0x10000 {
                continue;
            }
            let preview = self
                .string_cache
                .entry(addr)
                .or_insert_with(|| scanner.preview(addr))
                .clone();
            if let Some(preview) = preview {
                let entry = out.strings.entry(ip).or_default();
                if !entry.contains(&preview) {
                    entry.push(preview);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn const_set_joins_multiple_values_up_to_cap() {
        let mut a = ConstSet::single(0x401000);
        assert!(a.join(&ConstSet::single(0x402000)));
        assert!(!a.join(&ConstSet::single(0x401000)));
        assert_eq!(a.values(), &[0x401000, 0x402000]);

        for i in 0..MAX_CONST_VALUES as u64 {
            a.join(&ConstSet::single(0x500000 + i));
        }
        assert!(!a.is_known());
        assert!(a.values().is_empty());
    }
}
