//! Shared data types exchanged by the rêve engine and user interface.

mod engine;
mod imports;
mod references;

pub use engine::{
    CancellationToken, EditError, EngineSession, ProgramStream, ProgramUpdate, Steer, Stopper,
    StreamOutcome,
};
pub use imports::{Import, Imports, Library, LibraryEntry};
pub use references::{Reference, ReferenceKind, References, Site, Space, XrefField};

/// An address in the analyzed program's address space.
///
/// This is distinct from a file offset: for ELF files it normally represents
/// the virtual address reported by Ghidra.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Address(pub u64);

/// Metadata and analysis results for one loaded binary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Program {
    /// Display name, usually the input file name.
    pub name: String,
    /// Container format, for example `ELF`.
    pub format: String,
    /// Processor/language identifier, for example `x86:LE:64:default`.
    pub architecture: String,
    /// Width of addresses in bits.
    pub address_size_bits: u32,
    /// Functions discovered or imported by the analysis engine, in entry order.
    pub functions: Vec<Function>,
    /// The user's bookmarks, ascending.
    pub bookmarks: Vec<Address>,
    pub references: References,
    /// Ghidra's Imports, from the export or the latest rename.
    pub imports: Imports,
    /// Where Ghidra's Listing puts the cursor in a program it has no last location for: the
    /// first of Ghidra's starting symbols the program has, `main` first, else its lowest
    /// executable address, else its lowest address. A rename can move it. `None` for a program
    /// with no memory.
    pub start: Option<Address>,
    /// SHA-256 of the binary's bytes Ghidra analyzed, which names the Ghidra
    /// project its edits go to. Zero until the analysis that read them sets it.
    pub sha256: [u8; 32],
}

/// A function recognized by the analysis engine.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Function {
    pub name: String,
    /// The Ghidra namespace it's in, as the names from the global namespace down, outermost
    /// first: `["<EXTERNAL>", "std", "__cxx11", "string"]`. Empty in the global namespace. No
    /// edit changes it.
    pub namespace: Vec<String>,
    pub entry: Address,
    /// Function size in bytes when known.
    pub size: u64,
    pub instructions: Vec<Instruction>,
    /// Ghidra's plate comment at the entry, when it has one. No edit changes it.
    pub plate: Option<String>,
    /// Ghidra's Listing signature around the function's name, absent from older exports. No edit
    /// changes it.
    pub signature: Option<Signature>,
    /// Decompilation outcome and pseudocode, when reported by the analysis engine.
    pub decompilation: Option<Decompilation>,
}

/// A function's signature as Ghidra's Listing writes it: `head`, the function's name, then
/// `parameters` in parentheses, as in `int __stdcall _init(EVP_PKEY_CTX * ctx)`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Signature {
    /// Everything before the name, trailing space included: `thunk `, `inline ` and `noreturn `,
    /// the return type, and the calling convention unless it's unknown, as in `int __stdcall `.
    pub head: String,
    /// Everything between the parentheses: `EVP_PKEY_CTX * ctx`, `void`, or empty.
    pub parameters: String,
}

/// C-like pseudocode produced by the analysis engine for one function.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Decompilation {
    /// Outcome of the decompilation attempt.
    pub status: DecompilationStatus,
    /// Decompiled function signature, when available.
    pub signature: String,
    /// C-like pseudocode; empty when decompilation did not succeed.
    pub c_code: String,
    /// Diagnostic from the decompiler on failure or timeout.
    pub error_message: Option<String>,
    /// The same pseudocode as the decompiler's markup, one entry per line.
    pub lines: Vec<Line>,
}

/// One line of decompiled C.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Line {
    /// The line's text in order, indentation first.
    pub tokens: Vec<Token>,
    /// Ascending addresses of the instructions this line's tokens came from.
    pub addresses: Vec<Address>,
}

/// A run of decompiled C and its syntax class.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Token {
    pub text: String,
    pub kind: TokenKind,
}

/// The decompiler's syntax class for a token, the one Ghidra colors it by.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum TokenKind {
    /// Punctuation, operators and whitespace.
    #[default]
    Plain,
    Keyword,
    Comment,
    Type,
    Function,
    Variable,
    Constant,
    Parameter,
    Global,
    Error,
    /// Decompiler annotations such as `<unknown>` or bit-range markers.
    Special,
}

/// Outcome of a function's decompilation attempt.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DecompilationStatus {
    /// No recognized status was supplied, for example by an older or malformed export.
    #[default]
    Unspecified,
    /// The decompiler produced C-like pseudocode.
    Succeeded,
    /// The decompiler failed to produce pseudocode.
    Failed,
    /// The decompilation exceeded its time limit.
    TimedOut,
    /// Decompilation was deliberately skipped.
    NotAttempted,
}

/// A decoded machine instruction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Instruction {
    pub address: Address,
    pub size: u32,
    pub mnemonic: String,
    /// Human-readable operands as rendered by the disassembler.
    pub operands: String,
    /// Original instruction bytes.
    pub bytes: Vec<u8>,
    /// End-of-line comment, when the instruction has one.
    pub comment: Option<String>,
    /// The lines of Ghidra's automatic end-of-line comment that show a string the instruction
    /// refers to, in Ghidra's order, each as Ghidra writes it: `= "Error: "`. Ghidra shows none
    /// while the instruction has a comment, so a comment edit changes them.
    pub strings: Vec<String>,
}

/// A change the user asks the analysis engine to make to the program.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Edit {
    /// Names the function at `entry`. An empty name restores the engine's default.
    Rename { entry: Address, name: String },
    /// Sets the end-of-line comment at the instruction at `address`. Empty text removes it.
    Comment { address: Address, text: String },
    /// Adds or removes the user's bookmark at `address`.
    Bookmark { address: Address, on: bool },
}

/// What an edit changed in the program.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Changes {
    /// Functions whose name or decompilation changed.
    pub functions: Vec<FunctionChange>,
    /// Instructions whose end-of-line comment changed, with the comment they have now.
    pub comments: Vec<(Address, Option<String>)>,
    /// Addresses now bookmarked, or no longer.
    pub bookmarks: Vec<(Address, bool)>,
    /// Ghidra's Imports after a rename, which can change what they hold. None for other edits.
    pub imports: Option<Imports>,
    /// Instructions whose comment changed, with the strings they show now.
    pub strings: Vec<(Address, Vec<String>)>,
    /// The program's start now, when the edit could move it.
    pub start: Option<Address>,
}

/// A function's name and decompilation after an edit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FunctionChange {
    pub entry: Address,
    pub name: String,
    pub decompilation: Option<Decompilation>,
}

impl Program {
    /// Takes in what an edit changed. Changes to functions or instructions the program doesn't
    /// hold are left out.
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
        for &(address, on) in &changes.bookmarks {
            match (self.bookmarks.binary_search(&address), on) {
                (Err(ix), true) => self.bookmarks.insert(ix, address),
                (Ok(ix), false) => {
                    self.bookmarks.remove(ix);
                }
                _ => {}
            }
        }
        if let Some(imports) = &changes.imports {
            self.imports.clone_from(imports);
        }
        if changes.start.is_some() {
            self.start = changes.start;
        }
    }

    fn instruction_mut(&mut self, address: Address) -> Option<&mut Instruction> {
        self.functions
            .iter_mut()
            .flat_map(|function| &mut function.instructions)
            .find(|instruction| instruction.address == address)
    }

    /// Takes in decompilations as the analysis engine streams them. One fills only a function
    /// that has none: a function that has one got it from an edit, which is newer. Entries the
    /// program doesn't hold are left out.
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
}

#[cfg(test)]
mod tests {
    use super::*;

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
            format: "ELF".into(),
            architecture: "x86:LE:64:default".into(),
            address_size_bits: 64,
            functions: vec![function("FUN_1000", 0x1000), function("FUN_2000", 0x2000)],
            bookmarks: vec![Address(0x1000)],
            references: References::default(),
            imports: Imports::default(),
            sha256: [0; 32],
            start: None,
        }
    }

    #[test]
    fn fill_never_replaces_a_decompilation() {
        let decompilation = |signature: &str| Decompilation {
            status: DecompilationStatus::Succeeded,
            signature: signature.into(),
            ..Decompilation::default()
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
                decompilation: Some(decompilation("void parse(void)")),
            }],
            ..Changes::default()
        });
        program.fill([
            (Address(0x1000), decompilation("void FUN_1000(void)")),
            (Address(0x2000), decompilation("void stale(void)")),
        ]);

        let signatures: Vec<_> = program
            .functions
            .iter()
            .map(|function| function.decompilation.as_ref().unwrap().signature.as_str())
            .collect();
        assert_eq!(
            signatures,
            ["void parse(void)", "void FUN_2000(void)"],
            "an edit's decompilation and the first one streamed both stay"
        );
        assert_eq!(program.functions.len(), 2, "unknown functions stay out");
    }

    #[test]
    fn apply_takes_the_strings_ghidra_shows_now() {
        let mut program = Program {
            name: "demo".into(),
            format: "ELF".into(),
            architecture: "x86:LE:64:default".into(),
            address_size_bits: 64,
            functions: vec![function("FUN_1000", 0x1000)],
            bookmarks: Vec::new(),
            references: References::default(),
            imports: Imports::default(),
            sha256: [0; 32],
            start: None,
        };
        program.functions[0].instructions[0].strings = vec!["= \"Error: \"".into()];

        program.apply(&Changes {
            comments: vec![(Address(0x1000), Some("checks the magic".into()))],
            strings: vec![(Address(0x1000), Vec::new()), (Address(0x3000), Vec::new())],
            ..Changes::default()
        });
        let instruction = &program.functions[0].instructions[0];
        assert_eq!(instruction.comment.as_deref(), Some("checks the magic"));
        assert!(instruction.strings.is_empty(), "a comment hides them");

        program.apply(&Changes {
            comments: vec![(Address(0x1000), None)],
            strings: vec![(Address(0x1000), vec!["= \"Error: \"".into()])],
            ..Changes::default()
        });
        assert_eq!(
            program.functions[0].instructions[0].strings,
            ["= \"Error: \""],
            "removing the comment brings them back"
        );
    }

    #[test]
    fn apply_moves_the_start_only_when_told() {
        let mut program = Program {
            name: "demo".into(),
            format: "ELF".into(),
            architecture: "x86:LE:64:default".into(),
            address_size_bits: 64,
            functions: Vec::new(),
            bookmarks: Vec::new(),
            references: References::default(),
            imports: Imports::default(),
            sha256: [0; 32],
            start: Some(Address(0x1000)),
        };
        program.apply(&Changes::default());
        assert_eq!(
            program.start,
            Some(Address(0x1000)),
            "no start is no change"
        );
        program.apply(&Changes {
            start: Some(Address(0x2000)),
            ..Changes::default()
        });
        assert_eq!(program.start, Some(Address(0x2000)));
    }

    #[test]
    fn apply_takes_names_decompilations_comments_bookmarks_and_imports() {
        let mut program = program();
        let decompilation = Decompilation {
            status: DecompilationStatus::Succeeded,
            signature: "void parse(void)".into(),
            ..Decompilation::default()
        };
        let imports = Imports::new(vec![Library {
            name: "<EXTERNAL>".into(),
            entries: vec![LibraryEntry::Symbol {
                name: "parse".into(),
                address: Address(0x2000),
            }],
        }]);

        program.apply(&Changes {
            functions: vec![
                FunctionChange {
                    entry: Address(0x2000),
                    name: "parse".into(),
                    decompilation: Some(decompilation.clone()),
                },
                FunctionChange {
                    entry: Address(0x3000),
                    name: "elsewhere".into(),
                    decompilation: None,
                },
            ],
            comments: vec![(Address(0x1000), Some("checks the magic".into()))],
            bookmarks: vec![(Address(0x1000), false), (Address(0x2000), true)],
            imports: Some(imports.clone()),
            strings: Vec::new(),
            start: None,
        });

        assert_eq!(program.functions[0].name, "FUN_1000");
        assert_eq!(program.functions[1].name, "parse");
        assert_eq!(program.functions[1].decompilation, Some(decompilation));
        assert_eq!(program.functions.len(), 2, "unknown functions stay out");
        assert_eq!(
            program.functions[0].instructions[0].comment.as_deref(),
            Some("checks the magic")
        );
        assert_eq!(program.bookmarks, [Address(0x2000)]);
        assert_eq!(program.imports, imports);

        program.apply(&Changes {
            comments: vec![(Address(0x1000), None)],
            bookmarks: vec![(Address(0x2000), true)],
            ..Changes::default()
        });
        assert_eq!(program.functions[0].instructions[0].comment, None);
        assert_eq!(
            program.bookmarks,
            [Address(0x2000)],
            "no duplicate bookmarks"
        );
        assert_eq!(
            program.imports, imports,
            "an edit without Imports keeps them"
        );
    }
}
