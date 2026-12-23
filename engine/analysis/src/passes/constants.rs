use std::collections::{HashMap, VecDeque};

use iced_x86::{
    FlowControl, Instruction as IcedInstruction, InstructionInfoFactory, Mnemonic, OpAccess,
    OpKind, Register,
};
use reve_model::{Reference, Site};

use crate::{
    elf::ElfImage,
    passes::{decoded_function::DecodedFunction, stack_frame::StackFrame, strings::StringScanner},
    x86::registers::{gpr_index, immediate_i64},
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
    stack: StackFrame,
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
        self.stack.join(&incoming.stack) || changed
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
    instruction_info: InstructionInfoFactory,
}

impl<'a> ConstantPropagator<'a> {
    pub(crate) fn new(elf: &'a ElfImage) -> Self {
        Self {
            elf,
            string_cache: HashMap::new(),
            instruction_info: InstructionInfoFactory::new(),
        }
    }

    /// `cases` holds the switch cases known so far, which are where indirect jumps go on.
    pub(crate) fn run(
        &mut self,
        function: &DecodedFunction,
        cases: &[Reference],
    ) -> PropagationResult {
        let decoded = function.instructions();
        if decoded.is_empty() {
            return PropagationResult::default();
        }

        let addr_to_idx: HashMap<u64, usize> = decoded
            .iter()
            .enumerate()
            .map(|(i, insn)| (insn.ip(), i))
            .collect();
        let mut cases_of: HashMap<u64, Vec<usize>> = HashMap::new();
        for case in cases {
            if let (Site::Memory(jump), Some(&idx)) = (case.from, addr_to_idx.get(&case.to.0)) {
                cases_of.entry(jump.0).or_default().push(idx);
            }
        }
        let block_starts =
            Self::build_block_starts(function, &addr_to_idx, cases_of.values().flatten());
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
        entry_states[entry_block] = Some(RegisterState {
            stack: StackFrame::at_entry(),
            ..Default::default()
        });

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
                state.stack.step(insn);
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
                FlowControl::IndirectBranch => {
                    for &case in cases_of.get(&last.ip()).into_iter().flatten() {
                        enqueue(case, &state);
                    }
                }
                FlowControl::Return | FlowControl::Exception | FlowControl::Interrupt => {}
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

    fn build_block_starts<'c>(
        function: &DecodedFunction,
        addr_to_idx: &HashMap<u64, usize>,
        cases: impl Iterator<Item = &'c usize>,
    ) -> Vec<usize> {
        let decoded = function.instructions();
        let mut is_leader = vec![false; decoded.len()];
        is_leader[0] = true;
        if let Some(entry) = is_leader.get_mut(function.entry_index()) {
            *entry = true;
        }
        for &case in cases {
            is_leader[case] = true;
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
                        if let Some(offset) = state.stack.offset(insn) {
                            state
                                .stack
                                .store(offset, insn.memory_size().size(), src_val);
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
                if insn.op0_kind() == OpKind::Memory
                    && let Some(offset) = state.stack.offset(insn)
                {
                    state.stack.store(offset, insn.memory_size().size(), None);
                }
                for used in self.instruction_info.info(insn).used_registers() {
                    if matches!(
                        used.access(),
                        OpAccess::Write
                            | OpAccess::CondWrite
                            | OpAccess::ReadWrite
                            | OpAccess::ReadCondWrite
                    ) {
                        state.clear_reg(used.register());
                    }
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
                if let Some(offset) = state.stack.offset(insn) {
                    return state.stack.load(offset).cloned();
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
pub(crate) mod tests {
    use iced_x86::{Decoder, DecoderOptions};

    use super::*;
    use crate::elf::MemorySegment;

    /// Targets of the computed calls in `code`, which loads the address 0x4000 with
    /// `mov eax, 0x4000`.
    pub(crate) fn computed_call_targets(code: &[u8]) -> Vec<u64> {
        const BASE: u64 = 0x1000;
        let elf = ElfImage {
            segments: vec![MemorySegment {
                vaddr: BASE,
                mem_size: 0x4000,
                data: vec![0xcc; 0x4000],
                read: true,
                write: false,
                exec: true,
            }],
            ..Default::default()
        };
        let instructions = Decoder::with_ip(64, code, BASE, DecoderOptions::NONE)
            .into_iter()
            .collect();
        let function = DecodedFunction::new(instructions, BASE, BASE + code.len() as u64);
        ConstantPropagator::new(&elf)
            .run(&function, &[])
            .computed_calls
            .into_iter()
            .map(|(_, target)| target)
            .collect()
    }

    #[test]
    fn a_register_an_instruction_writes_without_naming_it_loses_its_constant() {
        let cases: [(&str, &[u8]); 4] = [
            (
                "mov eax, 0x4000; cpuid; call rax",
                &[0xb8, 0x00, 0x40, 0x00, 0x00, 0x0f, 0xa2, 0xff, 0xd0],
            ),
            (
                "mov eax, 0x4000; xchg rcx, rax; call rax",
                &[0xb8, 0x00, 0x40, 0x00, 0x00, 0x48, 0x87, 0xc1, 0xff, 0xd0],
            ),
            (
                "mov eax, 0x4000; xadd rcx, rax; call rax",
                &[
                    0xb8, 0x00, 0x40, 0x00, 0x00, 0x48, 0x0f, 0xc1, 0xc1, 0xff, 0xd0,
                ],
            ),
            (
                "mov edi, 0x4000; rep stosq; call rdi",
                &[0xbf, 0x00, 0x40, 0x00, 0x00, 0xf3, 0x48, 0xab, 0xff, 0xd7],
            ),
        ];
        for (name, code) in cases {
            assert_eq!(computed_call_targets(code), [0u64; 0], "{name}");
        }
    }

    #[test]
    fn a_two_operand_multiply_leaves_rax_alone() {
        // mov eax, 0x4000; imul rcx, rdx; call rax
        let code = [
            0xb8, 0x00, 0x40, 0x00, 0x00, 0x48, 0x0f, 0xaf, 0xca, 0xff, 0xd0,
        ];
        assert_eq!(computed_call_targets(&code), [0x4000]);
    }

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
