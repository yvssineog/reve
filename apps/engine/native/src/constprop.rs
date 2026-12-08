//! Per-function intra-procedural constant propagation for x86-64.
//!
//! Replaces Ghidra's `x86 Constant Reference Analyzer` and `SymbolicPropogator` for recovering
//! propagated constant addresses (strings loaded into registers or spilled to the stack across
//! branches, indirect call targets, and hoisted jump-table bases) in parallel with zero lock
//! contention.

use std::collections::{BTreeMap, HashMap, VecDeque};

use iced_x86::{FlowControl, Instruction as IcedInstruction, Mnemonic, OpKind, Register};

use crate::{elf::LoadedElf, strings::string_preview};

const MAX_CONST_VALUES: usize = 8;
const MAX_BLOCK_VISITS: u8 = 2;

/// Bounded set of possible constant values held by one register or stack slot.
///
/// Tracking a small set (rather than collapsing immediately to Top on join) lets branch joins and
/// `CMOVcc` preserve multiple string literals just like Ghidra's `SymbolicPropogator`
/// (e.g., `["= \"'Read\"", "= \"'Write\"", "= \"'Input\"", "= \"'Output\""]`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ConstSet {
    values: Vec<u64>,
    overflowed: bool,
}

impl ConstSet {
    pub fn unknown() -> Self {
        Self {
            values: Vec::new(),
            overflowed: true,
        }
    }

    pub fn single(value: u64) -> Self {
        Self {
            values: vec![value],
            overflowed: false,
        }
    }

    pub fn is_known(&self) -> bool {
        !self.overflowed && !self.values.is_empty()
    }

    pub fn values(&self) -> &[u64] {
        if self.overflowed { &[] } else { &self.values }
    }

    pub fn singleton(&self) -> Option<u64> {
        if !self.overflowed && self.values.len() == 1 {
            Some(self.values[0])
        } else {
            None
        }
    }

    /// Merge `other` into `self`. Returns `true` if `self` grew.
    pub fn join(&mut self, other: &Self) -> bool {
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

/// Abstract register + local stack-slot state at one program point.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RegState {
    regs: [Option<ConstSet>; 16],
    /// Local stack slots keyed by `(is_rbp, displacement)`.
    stack: BTreeMap<(bool, i64), ConstSet>,
}

impl RegState {
    pub fn get_reg(&self, reg: Register) -> Option<&ConstSet> {
        let idx = gpr_index(reg)?;
        self.regs[idx].as_ref().filter(|s| s.is_known())
    }

    fn set_reg(&mut self, reg: Register, val: ConstSet) {
        let Some(idx) = gpr_index(reg) else {
            return;
        };
        if val.is_known() {
            self.regs[idx] = Some(val);
        } else {
            self.regs[idx] = None;
        }
    }

    fn clear_reg(&mut self, reg: Register) {
        if let Some(idx) = gpr_index(reg) {
            self.regs[idx] = None;
        }
    }

    fn clear_caller_saved(&mut self) {
        // SysV AMD64 caller-saved GPRs: RAX, RCX, RDX, RSI, RDI, R8, R9, R10, R11.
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

    /// Join `incoming` into `self`. Returns `true` if any register or slot changed.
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
                (None, Some(inc)) if inc.is_known() => {
                    // First visit from this predecessor shouldn't overwrite an already-Top reg,
                    // so callers only call `join` on already-initialized block entry states.
                    let _ = inc;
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

/// Output of constant propagation across one function's decoded instructions.
#[derive(Default)]
pub struct PropagationResult {
    /// Propagated EOL string previews by instruction address (for instructions without a direct
    /// immediate/RIP-relative operand referencing that string).
    pub strings: HashMap<u64, Vec<String>>,
    /// Resolved indirect `CALL reg` targets `(call_addr, target_addr)`.
    pub computed_calls: Vec<(u64, u64)>,
    /// Register states right before each `IndirectBranch` (`JMP reg` / `JMP [mem]`), used by
    /// `switch.rs` when table base registers are hoisted earlier in the function.
    pub indirect_branch_states: HashMap<u64, RegState>,
}

/// Run fast intra-procedural constant propagation over one function's decoded instructions.
pub fn propagate_constants(elf: &LoadedElf, decoded: &[IcedInstruction]) -> PropagationResult {
    if decoded.is_empty() {
        return PropagationResult::default();
    }

    let addr_to_idx: HashMap<u64, usize> = decoded
        .iter()
        .enumerate()
        .map(|(i, insn)| (insn.ip(), i))
        .collect();

    // Identify basic block leaders: function entry, branch targets inside the function, and
    // instructions immediately following a branch/terminator.
    let mut is_leader = vec![false; decoded.len()];
    is_leader[0] = true;
    for (i, insn) in decoded.iter().enumerate() {
        match insn.flow_control() {
            FlowControl::ConditionalBranch => {
                if let Some(&t) = addr_to_idx.get(&insn.near_branch_target()) {
                    is_leader[t] = true;
                }
                if i + 1 < decoded.len() {
                    is_leader[i + 1] = true;
                }
            }
            FlowControl::UnconditionalBranch => {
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

    let mut block_starts: Vec<usize> = is_leader
        .iter()
        .enumerate()
        .filter_map(|(i, &leader)| leader.then_some(i))
        .collect();
    let num_blocks = block_starts.len();
    let mut idx_to_block: HashMap<usize, usize> = HashMap::with_capacity(num_blocks);
    for (b, &start) in block_starts.iter().enumerate() {
        idx_to_block.insert(start, b);
    }
    block_starts.push(decoded.len());

    let mut entry_states: Vec<Option<RegState>> = vec![None; num_blocks];
    let mut visits: Vec<u8> = vec![0; num_blocks];
    let mut work: VecDeque<usize> = VecDeque::new();
    entry_states[0] = Some(RegState::default());
    work.push_back(0);

    let mut out = PropagationResult::default();
    let mut string_cache: HashMap<u64, Option<String>> = HashMap::new();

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
            step_instruction(elf, insn, &mut state, &mut out, &mut string_cache);
        }

        let last = &decoded[end - 1];
        let mut enqueue = |target_idx: usize, st: &RegState| {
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
                if end < decoded.len() {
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
                if end < decoded.len() {
                    enqueue(end, &state);
                }
            }
        }
    }

    // Dedup computed calls.
    out.computed_calls.sort_unstable();
    out.computed_calls.dedup();
    out
}

fn step_instruction(
    elf: &LoadedElf,
    insn: &IcedInstruction,
    state: &mut RegState,
    out: &mut PropagationResult,
    string_cache: &mut HashMap<u64, Option<String>>,
) {
    let mnem = insn.mnemonic();

    // Record string previews for `REP MOVS*` (`RSI` holds source string pointer).
    if matches!(
        mnem,
        Mnemonic::Movsb | Mnemonic::Movsw | Mnemonic::Movsd | Mnemonic::Movsq
    ) && (insn.has_rep_prefix() || insn.has_repe_prefix())
    {
        if let Some(src_vals) = state.get_reg(Register::RSI).cloned() {
            record_strings_for_set(elf, insn.ip(), &src_vals, out, string_cache);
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
                    if elf.is_executable(target) {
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
        Mnemonic::Mov => {
            if op_count == 2 {
                let src_val = eval_source(elf, insn, 1, state);
                match insn.op0_kind() {
                    OpKind::Register => {
                        let dst = insn.op0_register();
                        // Propagated string preview when copying a non-immediate constant
                        // (register-to-register or stack-slot load).
                        if matches!(insn.op1_kind(), OpKind::Register | OpKind::Memory)
                            && insn.memory_base() != Register::RIP
                            && let Some(vals) = &src_val
                        {
                            record_strings_for_set(elf, insn.ip(), vals, out, string_cache);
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
                            record_strings_for_set(elf, insn.ip(), vals, out, string_cache);
                        }
                    }
                    _ => {}
                }
            }
        }
        Mnemonic::Lea => {
            if op_count == 2 && insn.op0_kind() == OpKind::Register {
                let dst = insn.op0_register();
                if insn.memory_base() == Register::RIP {
                    let addr = insn.ip_rel_memory_address();
                    state.set_reg(dst, ConstSet::single(addr));
                } else if insn.memory_index() == Register::None {
                    if insn.memory_base() == Register::None {
                        state.set_reg(dst, ConstSet::single(insn.memory_displacement64()));
                    } else if let Some(base) = state.get_reg(insn.memory_base()).cloned() {
                        let disp = insn.memory_displacement64() as i64;
                        let shifted = base.add_offset(disp);
                        record_strings_for_set(elf, insn.ip(), &shifted, out, string_cache);
                        state.set_reg(dst, shifted);
                    } else {
                        state.clear_reg(dst);
                    }
                } else {
                    state.clear_reg(dst);
                }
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
        | Mnemonic::Cmovns => {
            if op_count == 2 && insn.op0_kind() == OpKind::Register {
                let dst = insn.op0_register();
                let src_val = eval_source(elf, insn, 1, state);
                if let Some(vals) = &src_val {
                    record_strings_for_set(elf, insn.ip(), vals, out, string_cache);
                }
                match (state.get_reg(dst).cloned(), src_val) {
                    (Some(mut existing), Some(incoming)) => {
                        existing.join(&incoming);
                        state.set_reg(dst, existing);
                    }
                    _ => state.clear_reg(dst),
                }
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
        Mnemonic::Add | Mnemonic::Sub => {
            if op_count == 2 && insn.op0_kind() == OpKind::Register {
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
        }
        Mnemonic::Push => {
            if insn.op0_kind() == OpKind::Register
                && let Some(vals) = state.get_reg(insn.op0_register()).cloned()
            {
                record_strings_for_set(elf, insn.ip(), &vals, out, string_cache);
            }
        }
        Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Nop | Mnemonic::Prefetcht0 => {}
        _ => {
            // Conservatively clear the written destination register / stack slot for any other
            // instruction.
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
    elf: &LoadedElf,
    insn: &IcedInstruction,
    op_idx: u32,
    state: &RegState,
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
                // Read pointer from read-only memory (e.g. `.rodata` or `.data.rel.ro` pointer
                // table) when loading a 64-bit value.
                if elf.is_readable_data(target)
                    && elf.section_at(target).is_some_and(|s| !s.write)
                    && let Some(val) = elf.read_u64(target)
                {
                    return Some(ConstSet::single(val));
                }
            }
            None
        }
        _ => Option::None,
    }
}

fn stack_slot(insn: &IcedInstruction) -> Option<(bool, i64)> {
    if insn.memory_index() != Register::None {
        return None;
    }
    match insn.memory_base() {
        Register::RBP => Some((true, insn.memory_displacement64() as i64)),
        Register::RSP => Some((false, insn.memory_displacement64() as i64)),
        _ => Option::None,
    }
}

fn immediate_i64(insn: &IcedInstruction, op_idx: u32) -> Option<i64> {
    match insn.op_kind(op_idx) {
        OpKind::Immediate8to64 => Some(insn.immediate8to64()),
        OpKind::Immediate32to64 => Some(insn.immediate32to64()),
        OpKind::Immediate32 => Some(insn.immediate32() as i32 as i64),
        OpKind::Immediate64 => Some(insn.immediate64() as i64),
        OpKind::Immediate8 => Some(insn.immediate8() as i8 as i64),
        _ => Option::None,
    }
}

fn record_strings_for_set(
    elf: &LoadedElf,
    ip: u64,
    set: &ConstSet,
    out: &mut PropagationResult,
    cache: &mut HashMap<u64, Option<String>>,
) {
    for &addr in set.values() {
        if addr < 0x10000 {
            continue;
        }
        let preview = cache
            .entry(addr)
            .or_insert_with(|| string_preview(elf, addr))
            .clone();
        if let Some(preview) = preview {
            let entry = out.strings.entry(ip).or_default();
            if !entry.contains(&preview) {
                entry.push(preview);
            }
        }
    }
}

/// Map any x86-64 general-purpose register (8/16/32/64-bit) to its canonical 0..16 GPR slot.
pub fn gpr_index(reg: Register) -> Option<usize> {
    use Register::*;
    match reg {
        RAX | EAX | AX | AL | AH => Some(0),
        RCX | ECX | CX | CL | CH => Some(1),
        RDX | EDX | DX | DL | DH => Some(2),
        RBX | EBX | BX | BL | BH => Some(3),
        RSP | ESP | SP | SPL => Some(4),
        RBP | EBP | BP | BPL => Some(5),
        RSI | ESI | SI | SIL => Some(6),
        RDI | EDI | DI | DIL => Some(7),
        R8 | R8D | R8W | R8L => Some(8),
        R9 | R9D | R9W | R9L => Some(9),
        R10 | R10D | R10W | R10L => Some(10),
        R11 | R11D | R11W | R11L => Some(11),
        R12 | R12D | R12W | R12L => Some(12),
        R13 | R13D | R13W | R13L => Some(13),
        R14 | R14D | R14W | R14L => Some(14),
        R15 | R15D | R15W | R15L => Some(15),
        _ => Option::None,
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
