use std::ops::Range;

use reve_model::{Address, Program};

/// Compilers align code with less padding than this, which no function owns.
const ALIGNMENT: u64 = 16;

#[derive(Debug, PartialEq)]
pub enum ListingRow {
    Gap,
    /// Says whose code follows where it does not start at an entry.
    Part(usize),
    Plate(usize),
    Signature(usize),
    Label(usize),
    Code(usize, usize),
}

pub struct ListingLayout {
    rows: Vec<ListingRow>,
    /// The address and the row of each instruction; both only go up.
    instructions: Vec<(Address, usize)>,
}

impl ListingLayout {
    /// Lays out `code`: every instruction in address order, with the indexes that find it in `program`.
    pub fn build(program: &Program, code: &[(Address, usize, usize)]) -> Self {
        let mut rows = Vec::new();
        let mut instructions = Vec::with_capacity(code.len());
        let mut follows = None;
        for &(address, f_ix, i_ix) in code {
            let function = &program.functions[f_ix];
            let continues = follows.is_some_and(|(before, end): (usize, u64)| {
                before == f_ix && address.0.wrapping_sub(end) < ALIGNMENT
            });
            if !continues {
                if !rows.is_empty() {
                    rows.push(ListingRow::Gap);
                }
                if address != function.entry {
                    rows.push(ListingRow::Part(f_ix));
                }
            }
            if address == function.entry {
                if function.plate.is_some() {
                    rows.push(ListingRow::Plate(f_ix));
                }
                if function.signature.is_some() {
                    rows.push(ListingRow::Signature(f_ix));
                }
                rows.push(ListingRow::Label(f_ix));
            }
            instructions.push((address, rows.len()));
            rows.push(ListingRow::Code(f_ix, i_ix));
            let size = u64::from(function.instructions[i_ix].size);
            follows = Some((f_ix, address.0.wrapping_add(size)));
        }
        Self { rows, instructions }
    }

    pub fn rows(&self) -> &[ListingRow] {
        &self.rows
    }

    /// The row of the instruction at `address`, else of the next one, else of the first.
    pub fn cursor_row(&self, address: Address) -> usize {
        let ix = self.instructions.partition_point(|&(at, _)| at < address);
        let found = self.instructions.get(ix).or(self.instructions.first());
        found.map_or(0, |&(_, row)| row)
    }

    pub fn step_from(&self, row: usize, by: isize) -> usize {
        let at = self
            .instructions
            .binary_search_by_key(&row, |&(_, row)| row);
        let last = self.instructions.len().saturating_sub(1);
        let to = at.unwrap_or(0).saturating_add_signed(by).min(last);
        self.instructions.get(to).map_or(0, |&(_, row)| row)
    }

    pub fn instruction_address(&self, row: usize) -> Option<Address> {
        let at = self
            .instructions
            .binary_search_by_key(&row, |&(_, row)| row);
        Some(self.instructions[at.ok()?].0)
    }

    pub fn visible_entries(&self, program: &Program, range: Range<usize>) -> Vec<Address> {
        self.rows[range]
            .iter()
            .filter_map(|row| match *row {
                ListingRow::Gap => None,
                ListingRow::Part(ix)
                | ListingRow::Plate(ix)
                | ListingRow::Signature(ix)
                | ListingRow::Label(ix)
                | ListingRow::Code(ix, _) => Some(program.functions[ix].entry),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use reve_model::{
        Address, Decompilation, Function, Imports, Instruction, Program, References, Signature,
    };

    use super::{ListingLayout, ListingRow};
    use crate::state::{Document, format};

    fn function(name: &str, entry: u64, count: usize) -> Function {
        let instructions = (0..count)
            .map(|ix| Instruction {
                address: Address(entry + 4 * ix as u64),
                size: 4,
                mnemonic: "nop".into(),
                operands: String::new(),
                bytes: vec![0; 4],
                comment: None,
                strings: Vec::new(),
            })
            .collect();
        Function {
            name: name.into(),
            entry: Address(entry),
            size: 4 * count as u64,
            instructions,
            namespace: Vec::new(),
            plate: None,
            signature: None,
            decompilation: None,
        }
    }

    fn demo_program() -> Program {
        Program {
            name: "demo".into(),
            architecture: "AARCH64:LE:64:v8A".into(),
            functions: vec![
                function("main", 0x1000, 3),
                function("helper", 0x1010, 2),
                function("dispatch", 0x1020, 1),
            ],
            bookmarks: Vec::new(),
            references: References::default(),
            imports: Imports::default(),
            sha256: [0; 32],
            start: None,
            history: Vec::new(),
            strings: Vec::new(),
            call_returns: Vec::new(),
            unbounded_switches: Vec::new(),
        }
    }

    fn build(program: &Program) -> ListingLayout {
        ListingLayout::build(program, &Document::build_address_index(program))
    }

    #[test]
    fn split_functions_find_every_instruction() {
        let mut program = demo_program();
        program.functions[0].instructions[2].address = Address(0x1030);
        let layout = build(&program);
        assert_eq!(
            layout.instructions,
            [
                (Address(0x1000), 1),
                (Address(0x1004), 2),
                (Address(0x1010), 5),
                (Address(0x1014), 6),
                (Address(0x1020), 9),
                (Address(0x1030), 12),
            ]
        );
        for &(address, row) in &layout.instructions {
            assert_eq!(layout.cursor_row(address), row, "{:x}", address.0);
            assert_eq!(layout.instruction_address(row), Some(address));
        }
        assert_eq!(layout.instruction_address(0), None);
        assert_eq!(layout.cursor_row(Address(0x1002)), 2);
        assert_eq!(layout.cursor_row(Address(0x1008)), 5);
        assert_eq!(layout.cursor_row(Address(0x1031)), 1);
        assert_eq!(layout.step_from(2, 1), 5);
        assert_eq!(layout.step_from(9, 5), 12);
        assert_eq!(layout.step_from(5, -9), 1);
    }

    #[test]
    fn a_function_is_headed_at_its_entry_and_not_at_a_cold_block_below_it() {
        use ListingRow::*;
        let mut program = demo_program();
        let cold = function("dispatch", 0x0ff0, 1).instructions;
        program.functions[2].instructions.splice(0..0, cold);
        program.functions[2].plate = Some("dispatch".into());
        assert_eq!(
            build(&program).rows(),
            [
                Part(2),
                Code(2, 0),
                Gap,
                Label(0),
                Code(0, 0),
                Code(0, 1),
                Code(0, 2),
                Gap,
                Label(1),
                Code(1, 0),
                Code(1, 1),
                Gap,
                Plate(2),
                Label(2),
                Code(2, 1),
            ]
        );
    }

    #[test]
    fn padding_inside_a_function_does_not_divide_it() {
        use ListingRow::*;
        let mut program = demo_program();
        program.functions.truncate(1);
        program.functions[0].instructions[1].address = Address(0x1010);
        program.functions[0].instructions[2].address = Address(0x1024);
        assert_eq!(
            build(&program).rows(),
            [Label(0), Code(0, 0), Code(0, 1), Gap, Part(0), Code(0, 2)]
        );
    }

    #[test]
    fn signature_rows_ignore_decompilations() {
        let mut program = demo_program();
        program.functions[1].plate = Some("helper".into());
        program.functions[1].signature = Some(Signature {
            thunk: false,
            noreturn: false,
            declared: false,
            return_type: Some("void".into()),
            convention: None,
            parameters: None,
        });
        let layout = build(&program);
        assert_eq!(
            layout.rows()[4..8],
            [
                ListingRow::Gap,
                ListingRow::Plate(1),
                ListingRow::Signature(1),
                ListingRow::Label(1),
            ]
        );
        for function in &mut program.functions {
            function.decompilation = Some(Decompilation::Succeeded {
                signature: "void f(void)".into(),
                lines: Vec::new(),
            });
        }
        assert_eq!(build(&program).rows(), layout.rows());
        assert_eq!(format::signature(&program.functions[0]), "");
    }
}
