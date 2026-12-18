use std::ops::Range;

use reve_model::{Address, Program};

#[derive(Debug, PartialEq)]
pub enum ListingRow {
    Gap,
    Plate(usize),
    Signature(usize),
    Label(usize),
    Code(usize, usize),
}

pub struct ListingLayout {
    rows: Vec<ListingRow>,
    instructions: Vec<usize>,
    addresses: Vec<(Address, usize)>,
}

impl ListingLayout {
    pub fn build(program: &Program) -> Self {
        let mut rows = Vec::new();
        for (ix, function) in program.functions.iter().enumerate() {
            if ix > 0 {
                rows.push(ListingRow::Gap);
            }
            if function.plate.is_some() {
                rows.push(ListingRow::Plate(ix));
            }
            if function.signature.is_some() {
                rows.push(ListingRow::Signature(ix));
            }
            rows.push(ListingRow::Label(ix));
            rows.extend((0..function.instructions.len()).map(|insn| ListingRow::Code(ix, insn)));
        }

        let mut addresses: Vec<_> = rows
            .iter()
            .enumerate()
            .filter_map(|(ix, row)| match *row {
                ListingRow::Code(f_ix, i_ix) => {
                    Some((program.functions[f_ix].instructions[i_ix].address, ix))
                }
                _ => None,
            })
            .collect();
        let instructions = addresses.iter().map(|&(_, row)| row).collect();
        addresses.sort_unstable();

        Self {
            rows,
            instructions,
            addresses,
        }
    }

    pub fn rows(&self) -> &[ListingRow] {
        &self.rows
    }

    pub fn row_of(&self, address: Address) -> Option<usize> {
        let ix = self
            .addresses
            .binary_search_by_key(&address, |&(addr, _)| addr)
            .ok()?;
        Some(self.addresses[ix].1)
    }

    pub fn row_from(&self, address: Address) -> Option<usize> {
        let ix = self.addresses.partition_point(|&(at, _)| at < address);
        self.addresses.get(ix).map(|&(_, row)| row)
    }

    pub fn first_instruction_row(&self) -> usize {
        self.instructions.first().copied().unwrap_or(0)
    }

    pub fn step_from(&self, row: usize, by: isize) -> usize {
        if self.instructions.is_empty() {
            return 0;
        }
        let at = self.instructions.binary_search(&row).unwrap_or(0);
        let next = at
            .saturating_add_signed(by)
            .min(self.instructions.len() - 1);
        self.instructions[next]
    }

    pub fn instruction_address(&self, program: &Program, row: usize) -> Option<Address> {
        let ListingRow::Code(f_ix, i_ix) = *self.rows.get(row)? else {
            return None;
        };
        Some(program.functions[f_ix].instructions[i_ix].address)
    }

    pub fn visible_entries(&self, program: &Program, range: Range<usize>) -> Vec<Address> {
        self.rows[range]
            .iter()
            .filter_map(|row| match *row {
                ListingRow::Gap => None,
                ListingRow::Plate(ix)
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
    use crate::state::format::CodeFormatter;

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
        }
    }

    #[test]
    fn split_functions_find_every_instruction() {
        let mut program = demo_program();
        program.functions[0].instructions[2].address = Address(0x1030);
        let layout = ListingLayout::build(&program);
        for &(address, row) in &layout.addresses {
            assert_eq!(layout.row_of(address), Some(row), "{:x}", address.0);
        }
        assert_eq!(layout.instructions, [1, 2, 3, 6, 7, 10]);
        assert_eq!(layout.row_from(Address(0x1002)), Some(2));
        assert_eq!(layout.row_from(Address(0x1008)), Some(6));
        assert_eq!(layout.row_from(Address(0x1031)), None);
    }

    #[test]
    fn signature_rows_ignore_decompilations() {
        let mut program = demo_program();
        program.functions[1].plate = Some("helper".into());
        program.functions[1].signature = Some(Signature {
            thunk: false,
            noreturn: false,
            return_type: Some("void".into()),
            convention: None,
            parameters: None,
        });
        let layout = ListingLayout::build(&program);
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
        assert_eq!(ListingLayout::build(&program).rows(), layout.rows());
        assert_eq!(CodeFormatter::signature(&program.functions[0]), "");
    }
}
