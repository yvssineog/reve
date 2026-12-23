use std::collections::BTreeSet;

use iced_x86::{Code, Decoder, DecoderOptions, FlowControl, Mnemonic};
use reve_model::{Address, Reference, ReferenceKind};

use crate::{elf::ElfImage, passes::in_ranges};

const ENDBR64: &[u8] = &[0xf3, 0x0f, 0x1e, 0xfa];
/// How compilers start a function: saving registers, or making room on the stack after one save.
const PROLOGUES: &[&[u8]] = &[
    &[0x55, 0x48, 0x89, 0xe5],
    &[0x55, 0x48, 0x89, 0xfd],
    &[0x55, 0x53, 0x48],
    &[0x53, 0x48, 0x89, 0xfb],
    &[0x53, 0x48, 0x83, 0xec],
    &[0x53, 0x48, 0x81, 0xec],
    &[0x41, 0x54, 0x55],
    &[0x41, 0x55, 0x41, 0x54],
    &[0x41, 0x56, 0x41, 0x55],
    &[0x41, 0x57, 0x41, 0x56],
];
/// What the code before a function can end with: `ret`, `int3` or a padding `nop`.
const ENDS: &[&[u8]] = &[
    &[0xc3],
    &[0xcc],
    &[0x90],
    &[0x0f, 0x1f, 0x00],
    &[0x0f, 0x1f, 0x40, 0x00],
    &[0x0f, 0x1f, 0x44, 0x00, 0x00],
    &[0x0f, 0x1f, 0x80, 0x00, 0x00, 0x00, 0x00],
    &[0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
];
/// Instructions that have to decode before an address counts as code.
const MIN_VALID_INSTRUCTIONS: usize = 5;

/// Finds functions in code that no symbol, unwind entry or direct call leads to.
pub(crate) struct UncoveredCode<'a> {
    elf: &'a ElfImage,
    covered: &'a [(u64, u64)],
}

impl<'a> UncoveredCode<'a> {
    /// `covered` holds the merged, sorted ranges of the functions known so far.
    pub(crate) fn new(elf: &'a ElfImage, covered: &'a [(u64, u64)]) -> Self {
        Self { elf, covered }
    }

    /// Entries that code or data refers to, and those that start like a function.
    pub(crate) fn entries(&self, references: &[Reference]) -> BTreeSet<Address> {
        let referenced = references
            .iter()
            .filter(|r| r.kind.is_call() || r.kind == ReferenceKind::Data)
            .map(|r| r.to.0);
        let mut entries: BTreeSet<Address> = referenced
            .chain(self.data_pointers())
            .filter(|&at| self.is_uncovered(at) && self.can_start_here(at))
            .map(Address)
            .collect();
        entries.extend(self.starts_by_pattern().map(Address));
        entries
    }

    fn is_uncovered(&self, at: u64) -> bool {
        !in_ranges(self.covered, at)
            && self
                .elf
                .section_at(at)
                .is_some_and(|section| section.exec && !section.name.starts_with(".plt"))
    }

    fn data_pointers(&self) -> impl Iterator<Item = u64> {
        self.elf
            .sections
            .iter()
            .filter(|section| !section.exec)
            .flat_map(|section| {
                section.data.as_chunks::<8>().0.iter().filter_map(|&slot| {
                    let pointer = u64::from_le_bytes(slot);
                    self.elf.is_executable(pointer).then_some(pointer)
                })
            })
    }

    fn starts_by_pattern(&self) -> impl Iterator<Item = u64> {
        self.elf
            .sections
            .iter()
            .filter(|section| section.exec)
            .flat_map(|section| {
                (section.vaddr..)
                    .zip(section.data.windows(ENDBR64.len()))
                    .filter(|(_, bytes)| {
                        bytes.starts_with(ENDBR64)
                            || PROLOGUES.iter().any(|start| bytes.starts_with(start))
                    })
                    .map(|(at, _)| at)
            })
            .filter(|&at| self.is_uncovered(at) && self.can_start_here(at))
    }

    /// Whether the code before `at` ends there and the code at `at` decodes.
    fn can_start_here(&self, at: u64) -> bool {
        self.follows_an_end(at) && self.decodes(at)
    }

    fn follows_an_end(&self, at: u64) -> bool {
        let ix = self.covered.partition_point(|&(start, _)| start < at);
        if ix > 0 && self.covered[ix - 1].1 == at {
            return true;
        }
        let Some(section) = self.elf.section_at(at).filter(|section| section.exec) else {
            return false;
        };
        let Some(before) = usize::try_from(at - section.vaddr)
            .ok()
            .and_then(|offset| section.data.get(..offset))
        else {
            return false;
        };
        let ends_with_jump =
            |opcode: u8, size: usize| before.len() >= size && before[before.len() - size] == opcode;
        before.is_empty()
            || ENDS.iter().any(|end| before.ends_with(end))
            || ends_with_jump(0xe9, 5)
            || ends_with_jump(0xeb, 2)
    }

    fn decodes(&self, at: u64) -> bool {
        let Some(bytes) = self.elf.segment_at(at).and_then(|segment| {
            let offset = usize::try_from(at - segment.vaddr).ok()?;
            segment.data.get(offset..)
        }) else {
            return false;
        };
        if bytes.starts_with(&[0, 0]) {
            return false;
        }
        for instr in &mut Decoder::with_ip(64, bytes, at, DecoderOptions::NONE)
            .into_iter()
            .take(MIN_VALID_INSTRUCTIONS)
        {
            if instr.code() == Code::INVALID
                || (instr.ip() == at && instr.mnemonic() == Mnemonic::Nop)
            {
                return false;
            }
            if matches!(
                instr.flow_control(),
                FlowControl::Return
                    | FlowControl::UnconditionalBranch
                    | FlowControl::IndirectBranch
            ) {
                return true;
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        BinaryAnalyzer,
        analyzer::tests::{code_segment, data_segment, function_symbol},
        elf::{MemorySegment, Section},
    };

    fn section(name: &str, segment: &MemorySegment) -> Section {
        Section {
            name: name.into(),
            vaddr: segment.vaddr,
            size: segment.mem_size,
            entsize: 0,
            exec: segment.exec,
            write: false,
            data: segment.data.clone(),
        }
    }

    #[test]
    fn finds_functions_by_their_first_bytes_and_by_pointers_to_them() {
        let text = code_segment(
            0x1000,
            0x60,
            &[
                (0x1000, &[0xc3]),
                // endbr64; call 0x1050; ret
                (
                    0x1010,
                    &[0xf3, 0x0f, 0x1e, 0xfa, 0xe8, 0x37, 0x00, 0x00, 0x00, 0xc3],
                ),
                // xor eax, eax; ret, twice: only the first has a pointer to it
                (0x1020, &[0x31, 0xc0, 0xc3]),
                (0x1030, &[0x31, 0xc0, 0xc3]),
                // mov eax, 0xfa1e0ff3; ret: the bytes of endbr64 inside an instruction
                (0x1040, &[0xb8, 0xf3, 0x0f, 0x1e, 0xfa, 0xc3]),
                (0x1050, &[0xc3]),
            ],
        );
        let data = data_segment(0x5000, 0x1020u64.to_le_bytes().to_vec());
        let elf = ElfImage {
            sections: vec![section(".text", &text), section(".data", &data)],
            segments: vec![text, data],
            symbols: vec![function_symbol("main", 0x1000, 1)],
            ..Default::default()
        };

        let entries: Vec<u64> = BinaryAnalyzer::analyze_image(&elf)
            .functions
            .iter()
            .map(|function| function.entry.0)
            .collect();

        assert_eq!(entries, [0x1000, 0x1010, 0x1020, 0x1050]);
    }
}
