use std::{collections::BTreeSet, ops::Range};

use iced_x86::{FlowControl, Instruction as IcedInstruction, Mnemonic};

/// One function's instructions in address order: cold blocks below the entry, the body the entry
/// starts, then cold blocks above it.
#[derive(Default)]
pub(crate) struct DecodedFunction {
    instructions: Vec<IcedInstruction>,
    body: Range<usize>,
}

impl DecodedFunction {
    /// `instructions` must be sorted by address; the body is the part inside `entry..bound_end`.
    pub(crate) fn new(instructions: Vec<IcedInstruction>, entry: u64, bound_end: u64) -> Self {
        let start = instructions.partition_point(|insn| insn.ip() < entry);
        let end = instructions.partition_point(|insn| insn.ip() < bound_end);
        Self {
            instructions,
            body: start..end,
        }
    }

    pub(crate) fn instructions(&self) -> &[IcedInstruction] {
        &self.instructions
    }

    pub(crate) fn body(&self) -> &[IcedInstruction] {
        &self.instructions[self.body.clone()]
    }

    pub(crate) fn entry_index(&self) -> usize {
        self.body.start
    }

    pub(crate) fn contains(&self, address: u64) -> bool {
        self.instructions
            .binary_search_by_key(&address, |insn| insn.ip())
            .is_ok()
    }

    /// Drops the nops and traps that align code, which nothing runs into: not the instruction
    /// before them, a branch, or one of the switch `cases`.
    pub(crate) fn drop_padding(
        &mut self,
        cases: impl IntoIterator<Item = u64>,
        falls_through: impl Fn(&IcedInstruction) -> bool,
    ) {
        let (Some(first), Some(last)) = (self.body().first(), self.body().last()) else {
            return;
        };
        let (entry, body_end) = (first.ip(), last.next_ip());
        let mut reached: BTreeSet<u64> = self
            .instructions
            .iter()
            .filter(|insn| {
                matches!(
                    insn.flow_control(),
                    FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch
                )
            })
            .map(IcedInstruction::near_branch_target)
            .chain(cases)
            .collect();
        reached.insert(entry);

        let mut next = None;
        self.instructions.retain(|insn| {
            let padding = matches!(insn.mnemonic(), Mnemonic::Nop | Mnemonic::Int3)
                && next != Some(insn.ip())
                && !reached.contains(&insn.ip());
            if !padding {
                next = falls_through(insn).then(|| insn.next_ip());
            }
            !padding
        });
        *self = Self::new(std::mem::take(&mut self.instructions), entry, body_end);
    }

    /// Whether instruction `index` is directly followed in memory by the next one in the list.
    pub(crate) fn runs_into_next(&self, index: usize) -> bool {
        self.instructions
            .get(index + 1)
            .is_some_and(|next| next.ip() == self.instructions[index].next_ip())
    }
}
