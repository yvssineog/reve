use std::collections::{BTreeMap, BTreeSet};

use iced_x86::{FlowControl, Instruction as IcedInstruction, Mnemonic, Register};

use crate::{
    passes::constants::ConstSet,
    x86::registers::{immediate_i64, is_read_only_dest},
};

/// The constants in one function's stack frame. Offsets count from the stack pointer at function
/// entry, so a slot keeps its offset when RSP or RBP moves.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct StackFrame {
    rsp: Option<i64>,
    rbp: Option<i64>,
    slots: BTreeMap<i64, ConstSet>,
    /// Offsets whose address the function took, so a callee may write there. The size of the
    /// object is unknown: later fields of a struct passed by address keep their constants.
    exposed: BTreeSet<i64>,
}

impl StackFrame {
    pub(crate) fn at_entry() -> Self {
        Self {
            rsp: Some(0),
            ..Self::default()
        }
    }

    /// Where `insn`'s memory operand points, if that is a known place in the frame.
    pub(crate) fn offset(&self, insn: &IcedInstruction) -> Option<i64> {
        if insn.memory_index() != Register::None {
            return None;
        }
        self.address(insn.memory_base(), insn.memory_displacement64() as i64)
    }

    pub(crate) fn load(&self, offset: i64) -> Option<&ConstSet> {
        self.slots.get(&offset)
    }

    pub(crate) fn store(&mut self, offset: i64, size: usize, value: Option<ConstSet>) {
        let end = offset.saturating_add_unsigned(size as u64);
        while let Some((&overwritten, _)) = self.slots.range(offset..end).next() {
            self.slots.remove(&overwritten);
        }
        if let Some(value) = value {
            self.slots.insert(offset, value);
        }
    }

    /// Moves RSP and RBP the way `insn` does, once its own reads and writes of slots are done.
    pub(crate) fn step(&mut self, insn: &IcedInstruction) {
        if matches!(
            insn.flow_control(),
            FlowControl::Call | FlowControl::IndirectCall
        ) {
            self.clobber_for_call();
            return;
        }

        let target = insn.op0_register();
        match insn.mnemonic() {
            Mnemonic::Mov => self.set_or_expose(target, self.address(insn.op1_register(), 0)),
            Mnemonic::Lea => {
                let base = self.address(insn.memory_base(), insn.memory_displacement64() as i64);
                self.set_or_expose(target, base);
                if insn.memory_index() != Register::None {
                    self.forget(target);
                }
            }
            Mnemonic::Add | Mnemonic::Sub => {
                let moved = immediate_i64(insn, 1).and_then(|delta| match insn.mnemonic() {
                    Mnemonic::Add => self.address(target, delta),
                    _ => self.address(target, delta.wrapping_neg()),
                });
                self.set_or_expose(target, moved);
            }
            Mnemonic::Leave => {
                self.rsp = self.address(Register::RBP, 8);
                self.rbp = None;
            }
            mnemonic => {
                if !is_read_only_dest(mnemonic) {
                    self.forget(target);
                }
                if matches!(mnemonic, Mnemonic::Xchg | Mnemonic::Xadd | Mnemonic::Mulx) {
                    self.forget(insn.op1_register());
                }
                if mnemonic == Mnemonic::Enter {
                    self.rbp = None;
                }
                let increment = insn.stack_pointer_increment();
                self.rsp = self.address(Register::RSP, i64::from(increment));
                if increment < 0
                    && let Some(rsp) = self.rsp
                {
                    self.store(rsp, increment.unsigned_abs() as usize, None);
                }
            }
        }
    }

    /// Keeps what holds in both frames. Returns whether a slot changed: a pointer that differs is
    /// only forgotten, because a revisit for it would use up the visits register values need.
    pub(crate) fn join(&mut self, incoming: &Self) -> bool {
        let before = self.slots.len();
        self.rsp = self.rsp.filter(|_| self.rsp == incoming.rsp);
        self.rbp = self.rbp.filter(|_| self.rbp == incoming.rbp);
        self.exposed.extend(&incoming.exposed);
        let mut widened = false;
        self.slots.retain(|offset, values| {
            let Some(other) = incoming.slots.get(offset) else {
                return false;
            };
            widened |= values.join(other);
            values.is_known()
        });
        widened || before != self.slots.len()
    }

    fn address(&self, base: Register, displacement: i64) -> Option<i64> {
        let pointer = match base {
            Register::RSP => self.rsp,
            Register::RBP => self.rbp,
            _ => None,
        };
        pointer.map(|pointer| pointer.wrapping_add(displacement))
    }

    /// Writes `address` to `target`. Anywhere but RSP and RBP, a callee may get hold of it.
    fn set_or_expose(&mut self, target: Register, address: Option<i64>) {
        match target.full_register() {
            Register::RSP => self.rsp = address,
            Register::RBP => self.rbp = address,
            _ => self.exposed.extend(address),
        }
    }

    fn forget(&mut self, register: Register) {
        match register.full_register() {
            Register::RSP => self.rsp = None,
            Register::RBP => self.rbp = None,
            _ => {}
        }
    }

    /// The callee owns everything below RSP and may write through any address it can reach. It
    /// returns with RSP and RBP as they were.
    fn clobber_for_call(&mut self) {
        if let Some(rsp) = self.rsp {
            self.slots = self.slots.split_off(&rsp);
        }
        for offset in &self.exposed {
            self.slots.remove(offset);
        }
    }
}

#[cfg(test)]
mod tests {
    use iced_x86::{Decoder, DecoderOptions};

    use crate::{
        elf::{ElfImage, MemorySegment},
        passes::{constants::ConstantPropagator, decoded_function::DecodedFunction},
    };

    /// Targets of the computed calls in `code`, which loads the address 0x4000 with
    /// `mov eax, 0x4000`.
    fn computed_call_targets(code: &[u8]) -> Vec<u64> {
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
            .run(&function)
            .computed_calls
            .into_iter()
            .map(|(_, target)| target)
            .collect()
    }

    #[test]
    fn slot_that_moved_or_was_written_is_not_read_as_its_old_constant() {
        let cases: [(&str, &[u8]); 19] = [
            (
                "mov rbp, rdi; mov eax, 0x4000; mov [rbp+0x10], rax; mov rbp, rsi; mov rdx, [rbp+0x10]; call rdx",
                &[
                    0x48, 0x89, 0xfd, 0xb8, 0x00, 0x40, 0x00, 0x00, 0x48, 0x89, 0x45, 0x10, 0x48,
                    0x89, 0xf5, 0x48, 0x8b, 0x55, 0x10, 0xff, 0xd2,
                ],
            ),
            (
                "push rbp; mov rbp, rsp; mov eax, 0x4000; mov [rbp-8], rax; mov rbp, rsi; mov rdx, [rbp-8]; call rdx",
                &[
                    0x55, 0x48, 0x89, 0xe5, 0xb8, 0x00, 0x40, 0x00, 0x00, 0x48, 0x89, 0x45, 0xf8,
                    0x48, 0x89, 0xf5, 0x48, 0x8b, 0x55, 0xf8, 0xff, 0xd2,
                ],
            ),
            (
                "push rbp; mov rbp, rsp; mov eax, 0x4000; mov [rbp-8], rax; xchg rsi, rbp; mov rdx, [rbp-8]; call rdx",
                &[
                    0x55, 0x48, 0x89, 0xe5, 0xb8, 0x00, 0x40, 0x00, 0x00, 0x48, 0x89, 0x45, 0xf8,
                    0x48, 0x87, 0xf5, 0x48, 0x8b, 0x55, 0xf8, 0xff, 0xd2,
                ],
            ),
            (
                "push rbp; mov rbp, rsp; mov eax, 0x4000; mov [rbp-8], rax; mov ebp, esp; mov rdx, [rbp-8]; call rdx",
                &[
                    0x55, 0x48, 0x89, 0xe5, 0xb8, 0x00, 0x40, 0x00, 0x00, 0x48, 0x89, 0x45, 0xf8,
                    0x89, 0xe5, 0x48, 0x8b, 0x55, 0xf8, 0xff, 0xd2,
                ],
            ),
            (
                "push rbp; mov rbp, rsp; mov eax, 0x4000; mov [rbp-8], rax; leave; mov rdx, [rbp-8]; call rdx",
                &[
                    0x55, 0x48, 0x89, 0xe5, 0xb8, 0x00, 0x40, 0x00, 0x00, 0x48, 0x89, 0x45, 0xf8,
                    0xc9, 0x48, 0x8b, 0x55, 0xf8, 0xff, 0xd2,
                ],
            ),
            (
                "mov eax, 0x4000; mov [rsp+8], rax; push rbx; mov rdx, [rsp+8]; call rdx",
                &[
                    0xb8, 0x00, 0x40, 0x00, 0x00, 0x48, 0x89, 0x44, 0x24, 0x08, 0x53, 0x48, 0x8b,
                    0x54, 0x24, 0x08, 0xff, 0xd2,
                ],
            ),
            (
                "mov eax, 0x4000; mov [rsp+8], rax; sub rsp, 0x20; mov rdx, [rsp+8]; call rdx",
                &[
                    0xb8, 0x00, 0x40, 0x00, 0x00, 0x48, 0x89, 0x44, 0x24, 0x08, 0x48, 0x83, 0xec,
                    0x20, 0x48, 0x8b, 0x54, 0x24, 0x08, 0xff, 0xd2,
                ],
            ),
            (
                "mov eax, 0x4000; mov [rsp+8], rax; sub rsp, rdi; mov rdx, [rsp+8]; call rdx",
                &[
                    0xb8, 0x00, 0x40, 0x00, 0x00, 0x48, 0x89, 0x44, 0x24, 0x08, 0x48, 0x29, 0xfc,
                    0x48, 0x8b, 0x54, 0x24, 0x08, 0xff, 0xd2,
                ],
            ),
            (
                "mov eax, 0x4000; mov [rsp+8], rax; lea rsp, [rsp+rdi*8]; mov rdx, [rsp+8]; call rdx",
                &[
                    0xb8, 0x00, 0x40, 0x00, 0x00, 0x48, 0x89, 0x44, 0x24, 0x08, 0x48, 0x8d, 0x24,
                    0xfc, 0x48, 0x8b, 0x54, 0x24, 0x08, 0xff, 0xd2,
                ],
            ),
            (
                "mov eax, 0x4000; mov [rsp+8], rax; and rsp, -16; mov rdx, [rsp+8]; call rdx",
                &[
                    0xb8, 0x00, 0x40, 0x00, 0x00, 0x48, 0x89, 0x44, 0x24, 0x08, 0x48, 0x83, 0xe4,
                    0xf0, 0x48, 0x8b, 0x54, 0x24, 0x08, 0xff, 0xd2,
                ],
            ),
            (
                "mov eax, 0x4000; mov [rsp+8], rax; pop rsp; mov rdx, [rsp+8]; call rdx",
                &[
                    0xb8, 0x00, 0x40, 0x00, 0x00, 0x48, 0x89, 0x44, 0x24, 0x08, 0x5c, 0x48, 0x8b,
                    0x54, 0x24, 0x08, 0xff, 0xd2,
                ],
            ),
            (
                "mov eax, 0x4000; mov [rsp+8], rax; 1: push rbx; mov rdx, [rsp+8]; call rdx; jmp 1b",
                &[
                    0xb8, 0x00, 0x40, 0x00, 0x00, 0x48, 0x89, 0x44, 0x24, 0x08, 0x53, 0x48, 0x8b,
                    0x54, 0x24, 0x08, 0xff, 0xd2, 0xeb, 0xf6,
                ],
            ),
            (
                "mov eax, 0x4000; mov [rsp-8], rax; push rcx; mov rdx, [rsp]; call rdx",
                &[
                    0xb8, 0x00, 0x40, 0x00, 0x00, 0x48, 0x89, 0x44, 0x24, 0xf8, 0x51, 0x48, 0x8b,
                    0x14, 0x24, 0xff, 0xd2,
                ],
            ),
            (
                "mov eax, 0x4000; mov [rsp+8], rax; movaps [rsp], xmm0; mov rdx, [rsp+8]; call rdx",
                &[
                    0xb8, 0x00, 0x40, 0x00, 0x00, 0x48, 0x89, 0x44, 0x24, 0x08, 0x0f, 0x29, 0x04,
                    0x24, 0x48, 0x8b, 0x54, 0x24, 0x08, 0xff, 0xd2,
                ],
            ),
            (
                "mov rbp, rdi; mov eax, 0x4000; mov [rbp+0x10], rax; call rsi; mov rdx, [rbp+0x10]; call rdx",
                &[
                    0x48, 0x89, 0xfd, 0xb8, 0x00, 0x40, 0x00, 0x00, 0x48, 0x89, 0x45, 0x10, 0xff,
                    0xd6, 0x48, 0x8b, 0x55, 0x10, 0xff, 0xd2,
                ],
            ),
            (
                "mov eax, 0x4000; mov [rsp-0x10], rax; call rsi; mov rdx, [rsp-0x10]; call rdx",
                &[
                    0xb8, 0x00, 0x40, 0x00, 0x00, 0x48, 0x89, 0x44, 0x24, 0xf0, 0xff, 0xd6, 0x48,
                    0x8b, 0x54, 0x24, 0xf0, 0xff, 0xd2,
                ],
            ),
            (
                "mov eax, 0x4000; mov [rsp+8], rax; lea rdi, [rsp+8]; call rsi; mov rdx, [rsp+8]; call rdx",
                &[
                    0xb8, 0x00, 0x40, 0x00, 0x00, 0x48, 0x89, 0x44, 0x24, 0x08, 0x48, 0x8d, 0x7c,
                    0x24, 0x08, 0xff, 0xd6, 0x48, 0x8b, 0x54, 0x24, 0x08, 0xff, 0xd2,
                ],
            ),
            (
                "mov eax, 0x4000; mov [rsp], rax; mov rdi, rsp; call rsi; mov rdx, [rsp]; call rdx",
                &[
                    0xb8, 0x00, 0x40, 0x00, 0x00, 0x48, 0x89, 0x04, 0x24, 0x48, 0x89, 0xe7, 0xff,
                    0xd6, 0x48, 0x8b, 0x14, 0x24, 0xff, 0xd2,
                ],
            ),
            (
                "mov eax, 0x4000; mov [rsp], rax; mov [rsp+0x10], rsp; call rsi; mov rdx, [rsp]; call rdx",
                &[
                    0xb8, 0x00, 0x40, 0x00, 0x00, 0x48, 0x89, 0x04, 0x24, 0x48, 0x89, 0x64, 0x24,
                    0x10, 0xff, 0xd6, 0x48, 0x8b, 0x14, 0x24, 0xff, 0xd2,
                ],
            ),
        ];

        let stale: Vec<&str> = cases
            .into_iter()
            .filter(|(_, code)| !computed_call_targets(code).is_empty())
            .map(|(assembly, _)| assembly)
            .collect();
        assert_eq!(stale, [""; 0]);
    }

    #[test]
    fn untouched_slot_keeps_its_constant_across_calls_and_pointer_moves() {
        let cases: [(&str, &[u8]); 6] = [
            (
                "mov eax, 0x4000; mov [rsp+8], rax; push rbx; mov rdx, [rsp+0x10]; call rdx",
                &[
                    0xb8, 0x00, 0x40, 0x00, 0x00, 0x48, 0x89, 0x44, 0x24, 0x08, 0x53, 0x48, 0x8b,
                    0x54, 0x24, 0x10, 0xff, 0xd2,
                ],
            ),
            (
                "mov eax, 0x4000; mov [rsp-0x10], rax; push rbp; mov rbp, rsp; sub rsp, 0x20; mov rdx, [rbp-8]; call rdx",
                &[
                    0xb8, 0x00, 0x40, 0x00, 0x00, 0x48, 0x89, 0x44, 0x24, 0xf0, 0x55, 0x48, 0x89,
                    0xe5, 0x48, 0x83, 0xec, 0x20, 0x48, 0x8b, 0x55, 0xf8, 0xff, 0xd2,
                ],
            ),
            (
                "mov eax, 0x4000; mov [rsp+8], rax; call rsi; mov rdx, [rsp+8]; call rdx",
                &[
                    0xb8, 0x00, 0x40, 0x00, 0x00, 0x48, 0x89, 0x44, 0x24, 0x08, 0xff, 0xd6, 0x48,
                    0x8b, 0x54, 0x24, 0x08, 0xff, 0xd2,
                ],
            ),
            (
                "push rbp; mov rbp, rsp; sub rsp, 0x10; mov eax, 0x4000; mov [rbp-8], rax; call rsi; mov rdx, [rbp-8]; call rdx",
                &[
                    0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x10, 0xb8, 0x00, 0x40, 0x00, 0x00,
                    0x48, 0x89, 0x45, 0xf8, 0xff, 0xd6, 0x48, 0x8b, 0x55, 0xf8, 0xff, 0xd2,
                ],
            ),
            (
                "mov eax, 0x4000; mov [rsp+8], rax; mov rdi, rsp; call rsi; mov rdx, [rsp+8]; call rdx",
                &[
                    0xb8, 0x00, 0x40, 0x00, 0x00, 0x48, 0x89, 0x44, 0x24, 0x08, 0x48, 0x89, 0xe7,
                    0xff, 0xd6, 0x48, 0x8b, 0x54, 0x24, 0x08, 0xff, 0xd2,
                ],
            ),
            (
                "mov eax, 0x4000; mov [rsp+8], rax; test edi, edi; je 1f; push rbx; call rsi; pop rbx; 1: mov rdx, [rsp+8]; call rdx",
                &[
                    0xb8, 0x00, 0x40, 0x00, 0x00, 0x48, 0x89, 0x44, 0x24, 0x08, 0x85, 0xff, 0x74,
                    0x04, 0x53, 0xff, 0xd6, 0x5b, 0x48, 0x8b, 0x54, 0x24, 0x08, 0xff, 0xd2,
                ],
            ),
        ];

        for (assembly, code) in cases {
            assert_eq!(computed_call_targets(code), [0x4000], "{assembly}");
        }
    }
}
