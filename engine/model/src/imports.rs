use std::collections::BTreeSet;

use crate::Address;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Imports {
    libraries: Vec<Library>,
    thunks: BTreeSet<Address>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Library {
    pub name: String,
    pub entries: Vec<LibraryEntry>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LibraryEntry {
    Namespace(Library),
    Import(Import),
    Symbol { name: String, address: Address },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Import {
    pub name: String,
    pub original: Option<String>,
    pub thunks: Vec<Address>,
}

impl Imports {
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

    pub fn libraries(&self) -> &[Library] {
        &self.libraries
    }

    pub fn is_import_thunk(&self, entry: Address) -> bool {
        self.thunks.contains(&entry)
    }

    /// Iterates every import depth-first in tree order.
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
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn imports_preserve_order_and_index_thunks() {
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
        assert_eq!(libraries, ["<EXTERNAL>", "libc.so.6"]);
        assert!(matches!(
            &imports.libraries()[0].entries[1],
            LibraryEntry::Namespace(std) if std.name == "std"
        ));

        let names: Vec<_> = imports.iter().map(|import| &import.name).collect();
        assert_eq!(names, ["sqrt", "compare", "strlen", "stderr"]);

        assert!(imports.is_import_thunk(Address(0x4047b0)));
        assert!(imports.is_import_thunk(Address(0x6be128)));
        assert!(imports.is_import_thunk(Address(0x4047a0)));
        assert!(!imports.is_import_thunk(Address(0x401000)));
        assert!(!Imports::default().is_import_thunk(Address(0x4047a0)));
    }
}
