use std::collections::{BTreeMap, BTreeSet, VecDeque};

use iced_x86::{Code, Decoder, DecoderOptions, FlowControl, Instruction as IcedInstruction};
use reve_model::Address;

use crate::{
    elf::{ElfImage, MemorySegment},
    passes::{decoded_function::DecodedFunction, in_ranges, noreturn::Noreturn},
};

struct DecodeState {
    entry: u64,
    bound_end: u64,
    by_addr: BTreeMap<u64, IcedInstruction>,
    cold_work: VecDeque<u64>,
    cold_seen: BTreeSet<u64>,
}

impl DecodeState {
    fn new(entry: u64, bound_end: u64) -> Self {
        Self {
            entry,
            bound_end,
            by_addr: BTreeMap::new(),
            cold_work: VecDeque::new(),
            cold_seen: BTreeSet::new(),
        }
    }

    fn queue_cold(&mut self, target: u64) {
        if self.cold_seen.insert(target) {
            self.cold_work.push_back(target);
        }
    }
}

pub(crate) struct FunctionDecoder<'a> {
    elf: &'a ElfImage,
    all_entries: &'a BTreeSet<Address>,
    sized_ranges: &'a [(u64, u64)],
    noreturn: &'a Noreturn,
}

impl<'a> FunctionDecoder<'a> {
    pub(crate) fn new(
        elf: &'a ElfImage,
        all_entries: &'a BTreeSet<Address>,
        sized_ranges: &'a [(u64, u64)],
        noreturn: &'a Noreturn,
    ) -> Self {
        Self {
            elf,
            all_entries,
            sized_ranges,
            noreturn,
        }
    }

    /// `cases` are switch targets to decode as well as what direct branches reach.
    pub(crate) fn decode(
        &self,
        seg: &MemorySegment,
        entry: u64,
        bound_end: u64,
        has_known_size: bool,
        cases: &BTreeSet<u64>,
    ) -> DecodedFunction {
        if entry >= bound_end {
            return DecodedFunction::default();
        }
        let start_off = usize::try_from(entry.saturating_sub(seg.vaddr)).unwrap_or(seg.data.len());
        let end_off = usize::try_from(bound_end.saturating_sub(seg.vaddr))
            .unwrap_or(seg.data.len())
            .min(seg.data.len());
        if start_off >= end_off {
            return DecodedFunction::default();
        }

        let mut state = DecodeState::new(entry, bound_end);
        if has_known_size {
            self.decode_sized_body(&seg.data[start_off..end_off], &mut state);
        } else {
            self.decode_unsized_body(seg, end_off, cases, &mut state);
        }
        for &case in cases {
            if self.is_unowned_cold(&state, case) {
                state.queue_cold(case);
            }
        }
        self.decode_cold_blocks(&mut state);
        DecodedFunction::new(state.by_addr.into_values().collect(), entry, bound_end)
    }

    pub(crate) fn falls_through(&self, instr: &IcedInstruction) -> bool {
        match instr.flow_control() {
            FlowControl::Call | FlowControl::IndirectCall => !self.noreturn.is_dead_call(instr),
            FlowControl::Return
            | FlowControl::UnconditionalBranch
            | FlowControl::IndirectBranch
            | FlowControl::Exception
            | FlowControl::Interrupt => false,
            _ => true,
        }
    }

    fn is_unowned_cold(&self, state: &DecodeState, target: u64) -> bool {
        target != 0
            && (target < state.entry || target >= state.bound_end)
            && self.elf.is_executable(target)
            && !self.all_entries.contains(&Address(target))
            && !in_ranges(self.sized_ranges, target)
    }

    fn decode_sized_body(&self, bytes: &[u8], state: &mut DecodeState) {
        let mut decoder = Decoder::with_ip(64, bytes, state.entry, DecoderOptions::NONE);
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
                if self.is_unowned_cold(state, target) {
                    state.queue_cold(target);
                }
            }
            state.by_addr.insert(instr.ip(), instr);
        }
    }

    fn decode_unsized_body(
        &self,
        seg: &MemorySegment,
        end_off: usize,
        cases: &BTreeSet<u64>,
        state: &mut DecodeState,
    ) {
        let mut work = VecDeque::from([state.entry]);
        work.extend(cases.range(state.entry..state.bound_end));
        let mut queued: BTreeSet<u64> = work.iter().copied().collect();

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
                if instr.code() == Code::INVALID || state.by_addr.contains_key(&ip) {
                    break;
                }
                if ip != state.entry && self.all_entries.contains(&Address(ip)) {
                    break;
                }
                let flow = instr.flow_control();
                let target = instr.near_branch_target();
                state.by_addr.insert(ip, instr);
                match flow {
                    FlowControl::Call | FlowControl::IndirectCall
                        if self.noreturn.is_dead_call(&instr) =>
                    {
                        break;
                    }
                    FlowControl::ConditionalBranch => {
                        if target >= state.entry && target < state.bound_end {
                            if queued.insert(target) {
                                work.push_back(target);
                            }
                        } else if self.is_unowned_cold(state, target) {
                            state.queue_cold(target);
                        }
                    }
                    FlowControl::UnconditionalBranch => {
                        if target >= state.entry && target < state.bound_end {
                            if queued.insert(target) {
                                work.push_back(target);
                            }
                        } else if self.is_unowned_cold(state, target) {
                            state.queue_cold(target);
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

    fn decode_cold_blocks(&self, state: &mut DecodeState) {
        while let Some(cold_ip) = state.cold_work.pop_front() {
            let Some(cold_seg) = self.elf.segment_at(cold_ip) else {
                continue;
            };
            let Some(off) =
                usize::try_from(cold_ip.checked_sub(cold_seg.vaddr).unwrap_or(u64::MAX)).ok()
            else {
                continue;
            };
            let Some(bytes) = cold_seg.data.get(off..) else {
                continue;
            };
            let mut decoder = Decoder::with_ip(64, bytes, cold_ip, DecoderOptions::NONE);
            while decoder.can_decode() {
                let instr = decoder.decode();
                let ip = instr.ip();
                if instr.code() == Code::INVALID || state.by_addr.contains_key(&ip) {
                    break;
                }
                if !self.elf.is_executable(ip)
                    || self.all_entries.contains(&Address(ip))
                    || in_ranges(self.sized_ranges, ip)
                {
                    break;
                }
                let flow = instr.flow_control();
                let target = instr.near_branch_target();
                state.by_addr.insert(ip, instr);
                match flow {
                    FlowControl::Call | FlowControl::IndirectCall
                        if self.noreturn.is_dead_call(&instr) =>
                    {
                        break;
                    }
                    FlowControl::ConditionalBranch => {
                        if self.is_unowned_cold(state, target) {
                            state.queue_cold(target);
                        }
                    }
                    FlowControl::UnconditionalBranch => {
                        if self.is_unowned_cold(state, target) {
                            state.queue_cold(target);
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cold_branch_past_the_file_bytes_decodes_nothing() {
        let elf = ElfImage {
            segments: vec![MemorySegment {
                vaddr: 0x1000,
                mem_size: 0x2000,
                data: vec![0xe9, 0xfb, 0x0f, 0x00, 0x00],
                read: true,
                write: false,
                exec: true,
            }],
            ..Default::default()
        };
        let (entries, noreturn) = (BTreeSet::new(), Noreturn::default());
        let decoder = FunctionDecoder::new(&elf, &entries, &[], &noreturn);

        let decoded = decoder.decode(&elf.segments[0], 0x1000, 0x1005, true, &BTreeSet::new());

        assert_eq!(decoded.instructions().len(), 1);
        assert_eq!(decoded.instructions()[0].near_branch_target(), 0x2000);
    }
}
