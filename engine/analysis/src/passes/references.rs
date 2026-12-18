use std::collections::BTreeSet;

use iced_x86::{FlowControl, Instruction as IcedInstruction, Mnemonic, OpKind, Register};
use reve_model::{Address, Reference, ReferenceKind, Site};

use crate::{elf::ElfImage, x86::registers::is_read_only_dest};

pub(crate) struct ReferenceCollector<'a> {
    elf: &'a ElfImage,
}

impl<'a> ReferenceCollector<'a> {
    pub(crate) fn new(elf: &'a ElfImage) -> Self {
        Self { elf }
    }

    pub(crate) fn collect_instruction(&self, instr: &IcedInstruction) -> Vec<Reference> {
        let from = Site::Memory(Address(instr.ip()));
        let mut refs = Vec::new();

        for op_idx in 0..instr.op_count() {
            match instr.op_kind(op_idx) {
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
                    let kind = match instr.flow_control() {
                        FlowControl::Call => ReferenceKind::UnconditionalCall,
                        FlowControl::UnconditionalBranch => ReferenceKind::UnconditionalJump,
                        FlowControl::ConditionalBranch => ReferenceKind::ConditionalJump,
                        _ => ReferenceKind::Flow,
                    };
                    refs.push(Reference {
                        from,
                        operand: op_idx as i32,
                        to: Address(instr.near_branch_target()),
                        kind,
                    });
                }
                OpKind::Memory => {
                    if instr.memory_base() == Register::RIP {
                        let target = instr.ip_rel_memory_address();
                        if self.elf.contains(target) {
                            let kind = match instr.mnemonic() {
                                Mnemonic::Lea | Mnemonic::Jmp => ReferenceKind::Data,
                                Mnemonic::Call => ReferenceKind::Read,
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
                        if target >= 0x1000 && self.elf.contains(target) {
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
                    if imm >= 0x10000 && self.elf.contains(imm) {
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

    pub(crate) fn collect_data_and_entry_refs(
        &self,
        func_entries: &BTreeSet<Address>,
        out: &mut Vec<Reference>,
    ) {
        // ELF64 header `e_entry` field sits at `load_base + 0x18`.
        if let Some(first_seg) = self.elf.segments.first()
            && first_seg.slice(first_seg.vaddr, 4) == Some(b"\x7fELF")
            && func_entries.contains(&self.elf.entry_point)
            && let Some(e_entry_field) = first_seg.vaddr.checked_add(0x18)
        {
            out.push(Reference {
                from: Site::Memory(Address(e_entry_field)),
                operand: 0,
                to: self.elf.entry_point,
                kind: ReferenceKind::Data,
            });
        }

        for sec in &self.elf.sections {
            if !matches!(
                sec.name.as_str(),
                ".rodata" | ".data.rel.ro" | ".data" | ".init_array" | ".fini_array"
            ) {
                continue;
            }
            let align_pad = ((8 - (sec.vaddr % 8)) % 8) as usize;
            if align_pad >= sec.data.len() || sec.vaddr.checked_add(sec.data.len() as u64).is_none()
            {
                continue;
            }
            let aligned_vaddr = sec.vaddr + align_pad as u64;
            for (idx, chunk) in sec.data[align_pad..].as_chunks::<8>().0.iter().enumerate() {
                let raw = u64::from_le_bytes(*chunk);
                let target = if self.elf.base != 0 && raw != 0 && raw < self.elf.base {
                    raw.wrapping_add(self.elf.base)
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

        if func_entries.contains(&self.elf.entry_point) {
            out.push(Reference {
                from: Site::EntryPoint,
                operand: 0,
                to: self.elf.entry_point,
                kind: ReferenceKind::External,
            });
        }
        for sym in &self.elf.symbols {
            if sym.is_dynamic && sym.is_function && func_entries.contains(&sym.address) {
                out.push(Reference {
                    from: Site::EntryPoint,
                    operand: 0,
                    to: sym.address,
                    kind: ReferenceKind::External,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::{MemorySegment, Section};

    const ENTRY: Address = Address(0x1000);

    fn data_and_entry_refs(elf: &ElfImage) -> Vec<Reference> {
        let mut refs = Vec::new();
        ReferenceCollector::new(elf)
            .collect_data_and_entry_refs(&BTreeSet::from([ENTRY]), &mut refs);
        refs
    }

    fn data_section(vaddr: u64, words: usize) -> Section {
        Section {
            name: ".data".into(),
            vaddr,
            size: (words * 8) as u64,
            entsize: 0,
            exec: false,
            write: true,
            data: ENTRY.0.to_le_bytes().repeat(words),
        }
    }

    #[test]
    fn header_at_the_top_of_the_address_space_yields_no_header_reference() {
        let elf = ElfImage {
            entry_point: ENTRY,
            segments: vec![MemorySegment {
                vaddr: u64::MAX - 7,
                mem_size: 8,
                data: b"\x7fELF\0\0\0\0".to_vec(),
                read: true,
                write: false,
                exec: false,
            }],
            ..Default::default()
        };
        let refs = data_and_entry_refs(&elf);
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].from, Site::EntryPoint);
    }

    #[test]
    fn sections_that_wrap_the_address_space_are_skipped() {
        for vaddr in [u64::MAX - 3, u64::MAX - 15] {
            let elf = ElfImage {
                sections: vec![data_section(vaddr, 3)],
                ..Default::default()
            };
            assert!(data_and_entry_refs(&elf).is_empty(), "{vaddr:#x}");
        }
    }

    #[test]
    fn pointers_in_data_sections_become_data_references() {
        let elf = ElfImage {
            sections: vec![data_section(0x4000, 2)],
            ..Default::default()
        };
        let froms: Vec<Site> = data_and_entry_refs(&elf).iter().map(|r| r.from).collect();
        assert_eq!(
            froms,
            [Site::Memory(Address(0x4000)), Site::Memory(Address(0x4008))]
        );
    }
}
