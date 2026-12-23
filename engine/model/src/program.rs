use crate::{
    Address, Changes, Decompilation, HistoryChange, HistoryEntry, Import, Imports, Reference,
    References, Signature,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Program {
    pub name: String,
    pub architecture: String,
    pub functions: Vec<Function>,
    pub bookmarks: Vec<Address>,
    /// The edits made so far, in order.
    pub history: Vec<HistoryEntry>,
    pub references: References,
    /// The text in the program's data, in address order.
    pub strings: Vec<ProgramString>,
    pub imports: Imports,
    pub start: Option<Address>,
    /// Calls and jumps to other functions after which their function is over, in order.
    pub call_returns: Vec<Address>,
    /// Jumps through tables whose size the code does not check, in order.
    pub unbounded_switches: Vec<Address>,
    pub sha256: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProgramString {
    pub address: Address,
    pub text: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Function {
    pub name: String,
    pub namespace: Vec<String>,
    pub entry: Address,
    pub size: u64,
    pub instructions: Vec<Instruction>,
    pub plate: Option<String>,
    pub signature: Option<Signature>,
    pub decompilation: Option<Decompilation>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Instruction {
    pub address: Address,
    pub size: u32,
    pub mnemonic: String,
    pub operands: String,
    pub bytes: Vec<u8>,
    pub comment: Option<String>,
    pub strings: Vec<String>,
}

impl Program {
    /// Resolves an import to its primary call-target thunk (preferring one with code).
    pub fn import_target(&self, import: &Import) -> Option<Address> {
        let mut functions = import.thunks.iter().filter_map(|&entry| {
            let ix = self
                .functions
                .binary_search_by_key(&entry, |function| function.entry)
                .ok()?;
            Some(&self.functions[ix])
        });
        functions
            .clone()
            .find(|function| !function.instructions.is_empty())
            .or_else(|| functions.next())
            .map(|function| function.entry)
    }

    /// The references to a string, also those into the middle of it.
    pub fn string_uses(&self, string: &ProgramString) -> impl Iterator<Item = &Reference> {
        let len = string.text.len() as u64;
        self.references.to_unit(string.address, len)
    }

    pub fn string_at(&self, address: Address) -> Option<&ProgramString> {
        let found = self.strings.binary_search_by_key(&address, |s| s.address);
        Some(&self.strings[found.ok()?])
    }

    /// Applies incremental edits produced by an engine session.
    pub fn apply(&mut self, changes: &Changes) {
        for change in &changes.functions {
            let index = self
                .functions
                .binary_search_by_key(&change.entry, |function| function.entry)
                .ok()
                .or_else(|| {
                    self.functions
                        .iter()
                        .position(|function| function.entry == change.entry)
                });
            if let Some(ix) = index {
                let function = &mut self.functions[ix];
                function.name.clone_from(&change.name);
                if change.signature.is_some() {
                    function.signature.clone_from(&change.signature);
                }
                function.decompilation.clone_from(&change.decompilation);
            }
        }
        for (address, comment) in &changes.comments {
            if let Some(instruction) = self.instruction_mut(*address) {
                instruction.comment.clone_from(comment);
            }
        }
        for (address, strings) in &changes.strings {
            if let Some(instruction) = self.instruction_mut(*address) {
                instruction.strings.clone_from(strings);
            }
        }
        match &changes.history {
            Some(HistoryChange::Made(entry)) => self.history.push(entry.clone()),
            Some(HistoryChange::Undone(id)) => self.history.retain(|entry| entry.id != *id),
            None => {}
        }
        for &(address, on) in &changes.bookmarks {
            match (self.bookmarks.binary_search(&address), on) {
                (Err(ix), true) => self.bookmarks.insert(ix, address),
                (Ok(ix), false) => {
                    self.bookmarks.remove(ix);
                }
                _ => {}
            }
        }
    }

    /// Populates streamed decompilations without overwriting newer edit results.
    pub fn fill(&mut self, decompiled: impl IntoIterator<Item = (Address, Decompilation)>) {
        for (entry, decompilation) in decompiled {
            if let Ok(ix) = self
                .functions
                .binary_search_by_key(&entry, |function| function.entry)
            {
                self.functions[ix]
                    .decompilation
                    .get_or_insert(decompilation);
            }
        }
    }

    fn instruction_mut(&mut self, address: Address) -> Option<&mut Instruction> {
        self.functions
            .iter_mut()
            .flat_map(|function| &mut function.instructions)
            .find(|instruction| instruction.address == address)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FunctionChange;

    fn function(name: &str, entry: u64) -> Function {
        Function {
            name: name.into(),
            entry: Address(entry),
            size: 4,
            instructions: vec![Instruction {
                address: Address(entry),
                size: 4,
                mnemonic: "ret".into(),
                operands: String::new(),
                bytes: vec![0; 4],
                comment: None,
                strings: Vec::new(),
            }],
            namespace: Vec::new(),
            plate: None,
            signature: None,
            decompilation: None,
        }
    }

    fn program() -> Program {
        Program {
            name: "demo".into(),
            architecture: "x86:LE:64:default".into(),
            functions: vec![function("FUN_1000", 0x1000), function("FUN_2000", 0x2000)],
            bookmarks: vec![Address(0x1000)],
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

    #[test]
    fn fill_never_replaces_a_decompilation() {
        let decompilation = |signature: &str| Decompilation::Succeeded {
            signature: signature.into(),
            lines: Vec::new(),
        };
        let mut program = program();

        program.fill([
            (Address(0x2000), decompilation("void FUN_2000(void)")),
            (Address(0x3000), decompilation("void elsewhere(void)")),
        ]);
        program.apply(&Changes {
            functions: vec![FunctionChange {
                entry: Address(0x1000),
                name: "parse".into(),
                signature: None,
                decompilation: Some(decompilation("void parse(void)")),
            }],
            ..Changes::default()
        });
        program.fill([
            (Address(0x1000), decompilation("void FUN_1000(void)")),
            (Address(0x2000), decompilation("void stale(void)")),
        ]);

        let decompilations: Vec<_> = program
            .functions
            .iter()
            .map(|function| function.decompilation.clone())
            .collect();
        assert_eq!(
            decompilations,
            ["void parse(void)", "void FUN_2000(void)"]
                .map(|signature| Some(decompilation(signature)))
        );
        assert_eq!(program.functions.len(), 2);
    }

    #[test]
    fn apply_updates_inline_strings_on_comment_edit() {
        let mut program = Program {
            name: "demo".into(),
            architecture: "x86:LE:64:default".into(),
            functions: vec![function("FUN_1000", 0x1000)],
            bookmarks: Vec::new(),
            references: References::default(),
            imports: Imports::default(),
            sha256: [0; 32],
            start: None,
            history: Vec::new(),
            strings: Vec::new(),
            call_returns: Vec::new(),
            unbounded_switches: Vec::new(),
        };
        program.functions[0].instructions[0].strings = vec!["= \"Error: \"".into()];

        program.apply(&Changes {
            comments: vec![(Address(0x1000), Some("checks the magic".into()))],
            strings: vec![(Address(0x1000), Vec::new()), (Address(0x3000), Vec::new())],
            ..Changes::default()
        });
        let instruction = &program.functions[0].instructions[0];
        assert_eq!(instruction.comment.as_deref(), Some("checks the magic"));
        assert!(instruction.strings.is_empty());

        program.apply(&Changes {
            comments: vec![(Address(0x1000), None)],
            strings: vec![(Address(0x1000), vec!["= \"Error: \"".into()])],
            ..Changes::default()
        });
        assert_eq!(
            program.functions[0].instructions[0].strings,
            ["= \"Error: \""]
        );
    }

    #[test]
    fn apply_updates_functions_comments_and_bookmarks() {
        let mut program = program();
        let decompilation = Decompilation::Succeeded {
            signature: "void parse(void)".into(),
            lines: Vec::new(),
        };

        program.apply(&Changes {
            functions: vec![
                FunctionChange {
                    entry: Address(0x2000),
                    name: "parse".into(),
                    signature: None,
                    decompilation: Some(decompilation.clone()),
                },
                FunctionChange {
                    entry: Address(0x3000),
                    name: "elsewhere".into(),
                    signature: None,
                    decompilation: None,
                },
            ],
            comments: vec![(Address(0x1000), Some("checks the magic".into()))],
            bookmarks: vec![(Address(0x1000), false), (Address(0x2000), true)],
            strings: Vec::new(),
            history: None,
        });

        assert_eq!(program.functions[0].name, "FUN_1000");
        assert_eq!(program.functions[1].name, "parse");
        assert_eq!(program.functions[1].decompilation, Some(decompilation));
        assert_eq!(program.functions.len(), 2);
        assert_eq!(
            program.functions[0].instructions[0].comment.as_deref(),
            Some("checks the magic")
        );
        assert_eq!(program.bookmarks, [Address(0x2000)]);

        program.apply(&Changes {
            comments: vec![(Address(0x1000), None)],
            bookmarks: vec![(Address(0x2000), true)],
            ..Changes::default()
        });
        assert_eq!(program.functions[0].instructions[0].comment, None);
        assert_eq!(program.bookmarks, [Address(0x2000)]);
    }

    #[test]
    fn import_target_prefers_thunk_with_code() {
        let make_fn = |entry, code: bool| Function {
            name: "strlen".into(),
            namespace: vec!["<EXTERNAL>".into()],
            entry: Address(entry),
            size: 0,
            instructions: if code {
                vec![Instruction {
                    address: Address(entry),
                    size: 6,
                    mnemonic: "JMP".into(),
                    operands: "qword ptr [0x006b9018]".into(),
                    bytes: vec![0; 6],
                    comment: None,
                    strings: Vec::new(),
                }]
            } else {
                Vec::new()
            },
            plate: None,
            signature: None,
            decompilation: None,
        };
        let program = Program {
            name: "demo".into(),
            architecture: "x86:LE:64:default".into(),
            functions: vec![
                make_fn(0x401000, false),
                make_fn(0x4047a0, true),
                make_fn(0x6be120, false),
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
        };
        let target = |thunks: &[u64]| {
            program.import_target(&Import {
                name: "strlen".into(),
                original: None,
                thunks: thunks.iter().copied().map(Address).collect(),
            })
        };

        assert_eq!(target(&[0x4047a0, 0x6be120]), Some(Address(0x4047a0)));
        assert_eq!(target(&[0x401000, 0x4047a0]), Some(Address(0x4047a0)));
        assert_eq!(target(&[0x6be120]), Some(Address(0x6be120)));
        assert_eq!(target(&[0x9000, 0x6be120]), Some(Address(0x6be120)));
        assert_eq!(target(&[0x9000]), None);
        assert_eq!(target(&[]), None);
    }
}
