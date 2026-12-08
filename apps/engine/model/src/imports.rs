//! Ghidra's Imports: the libraries a program imports from, and what it imports.

use std::collections::BTreeSet;

use crate::{Address, Program};

/// Ghidra's Imports, as its Symbol Tree lists them: each library in the global namespace, holding
/// its namespaces, classes, external locations and any other symbols, nested and ordered as the
/// tree shows them.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Imports {
    libraries: Vec<Library>,
    thunks: BTreeSet<Address>,
}

/// A library, or a namespace or class in one: `<EXTERNAL>`, `std`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Library {
    /// Its own name, not qualified.
    pub name: String,
    /// What it holds, in the order Ghidra's Symbol Tree lists it: namespaces among imports.
    pub entries: Vec<LibraryEntry>,
}

/// What a library, namespace or class holds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LibraryEntry {
    Namespace(Library),
    Import(Import),
    /// Any other symbol, such as a thunk renamed from its default name, which joins the namespace
    /// of what it thunks.
    Symbol {
        /// What Ghidra's Symbol Tree writes for it.
        name: String,
        address: Address,
    },
}

/// An external location: a function or data the program imports.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Import {
    /// Ghidra's name for it, not qualified: `compare`, `operator.delete`.
    pub name: String,
    /// The name Ghidra imported it by, when analysis has renamed it since: `_ZdlPv`.
    pub original: Option<String>,
    /// Ascending entries of the functions whose thunk chain ends at it: on ELF its PLT entry,
    /// and the code-less function Ghidra makes for it in its EXTERNAL block. Empty for data.
    pub thunks: Vec<Address>,
}

impl Imports {
    /// Ghidra's Imports from its libraries, kept in the order given.
    pub fn new(libraries: Vec<Library>) -> Self {
        let mut imports = Self {
            libraries,
            thunks: BTreeSet::new(),
        };
        imports.thunks = imports
            .iter()
            .flat_map(|import| import.thunks.iter().copied())
            .collect();
        imports
    }

    /// Each library, in Ghidra's order.
    pub fn libraries(&self) -> &[Library] {
        &self.libraries
    }

    /// Every import, depth first in the tree's order.
    pub fn iter(&self) -> impl Iterator<Item = &Import> {
        let mut folders: Vec<_> = self
            .libraries
            .iter()
            .rev()
            .map(|library| library.entries.iter())
            .collect();
        std::iter::from_fn(move || {
            loop {
                match folders.last_mut()?.next() {
                    None => {
                        folders.pop();
                    }
                    Some(LibraryEntry::Namespace(inner)) => folders.push(inner.entries.iter()),
                    Some(LibraryEntry::Import(import)) => return Some(import),
                    Some(LibraryEntry::Symbol { .. }) => {}
                }
            }
        })
    }

    /// Whether the function at `entry` is a thunk whose chain ends at an import, which Ghidra
    /// draws as an external reference (`SymbolInspector.getFunctionScreenElement`).
    pub fn is_import_thunk(&self, entry: Address) -> bool {
        self.thunks.contains(&entry)
    }
}

impl Program {
    /// Where the References tab lists `import`'s calls: the first of its thunks that is a
    /// function with instructions, where direct calls to it go (on ELF its PLT entry), else its
    /// first thunk that is a function, where Ghidra's Go To lands. Always a function's entry, so
    /// its references are complete. None when no function here thunks it.
    // ponytail: several thunks with code would each hold some of the calls; this lists the
    // first's. Neither sample has one; list every thunk's calls together if a binary does.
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Function, Instruction, References};

    fn import(name: &str, thunks: &[u64]) -> LibraryEntry {
        LibraryEntry::Import(Import {
            name: name.into(),
            original: None,
            thunks: thunks.iter().copied().map(Address).collect(),
        })
    }

    fn folder(name: &str, entries: Vec<LibraryEntry>) -> Library {
        Library {
            name: name.into(),
            entries,
        }
    }

    #[test]
    fn imports_keep_ghidras_order_and_know_their_thunks() {
        let imports = Imports::new(vec![
            folder(
                "<EXTERNAL>",
                vec![
                    import("sqrt", &[0x4047a0, 0x6be120]),
                    LibraryEntry::Namespace(folder(
                        "std",
                        vec![import("compare", &[0x4047b0, 0x6be128])],
                    )),
                    import("strlen", &[0x4047c0, 0x6be130, 0x4047a0]),
                    LibraryEntry::Symbol {
                        name: "probe_name".into(),
                        address: Address(0x4047d0),
                    },
                    import("stderr", &[]),
                ],
            ),
            folder("libc.so.6", Vec::new()),
        ]);

        let libraries: Vec<_> = imports.libraries().iter().map(|l| &l.name).collect();
        assert_eq!(libraries, ["<EXTERNAL>", "libc.so.6"], "an empty one stays");
        assert!(matches!(
            &imports.libraries()[0].entries[1],
            LibraryEntry::Namespace(std) if std.name == "std"
        ));
        let names: Vec<_> = imports.iter().map(|import| &import.name).collect();
        assert_eq!(
            names,
            ["sqrt", "compare", "strlen", "stderr"],
            "depth first, imports only"
        );

        assert!(imports.is_import_thunk(Address(0x4047b0)), "a PLT entry");
        assert!(
            imports.is_import_thunk(Address(0x6be128)),
            "an EXTERNAL block function"
        );
        assert!(
            imports.is_import_thunk(Address(0x4047a0)),
            "a thunk listed twice"
        );
        assert!(
            !imports.is_import_thunk(Address(0x401000)),
            "a plain function"
        );
        assert!(!Imports::default().is_import_thunk(Address(0x4047a0)));
    }

    #[test]
    fn an_import_is_reached_at_a_thunk_with_code_else_at_any_thunk() {
        let function = |entry, code: bool| Function {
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
            format: "ELF".into(),
            architecture: "x86:LE:64:default".into(),
            address_size_bits: 64,
            functions: vec![
                function(0x401000, false),
                function(0x4047a0, true),
                function(0x6be120, false),
            ],
            bookmarks: Vec::new(),
            references: References::default(),
            imports: Imports::default(),
            sha256: [0; 32],
            start: None,
        };
        let target = |thunks: &[u64]| {
            program.import_target(&Import {
                name: "strlen".into(),
                original: None,
                thunks: thunks.iter().copied().map(Address).collect(),
            })
        };

        assert_eq!(target(&[0x4047a0, 0x6be120]), Some(Address(0x4047a0)));
        assert_eq!(
            target(&[0x401000, 0x4047a0]),
            Some(Address(0x4047a0)),
            "code wins over an earlier thunk without"
        );
        assert_eq!(target(&[0x6be120]), Some(Address(0x6be120)));
        assert_eq!(
            target(&[0x9000, 0x6be120]),
            Some(Address(0x6be120)),
            "an address no function starts at is skipped"
        );
        assert_eq!(target(&[0x9000]), None);
        assert_eq!(target(&[]), None);
    }
}
