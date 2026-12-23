use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet, HashMap},
};

use reve_model::{Address, Import, Imports, Library, LibraryEntry};

use crate::{elf::PltThunk, symbols::Demangler};

#[derive(Default)]
struct NamespaceFolder {
    namespaces: BTreeMap<String, NamespaceFolder>,
    imports: Vec<Import>,
}

impl NamespaceFolder {
    fn insert(&mut self, ns: &[String], import: Import) {
        if let Some((head, tail)) = ns.split_first() {
            self.namespaces
                .entry(head.clone())
                .or_default()
                .insert(tail, import);
        } else {
            self.imports.push(import);
        }
    }

    fn into_library(self, name: String) -> Library {
        let mut entries = Vec::new();
        for (ns_name, sub) in self.namespaces {
            entries.push(LibraryEntry::Namespace(sub.into_library(ns_name)));
        }
        for import in self.imports {
            entries.push(LibraryEntry::Import(import));
        }
        entries.sort_by(|a, b| {
            ImportBuilder::compare_names(
                &ImportBuilder::entry_label(a),
                &ImportBuilder::entry_label(b),
            )
        });
        Library { name, entries }
    }
}

pub(crate) struct ImportBuilder;

impl ImportBuilder {
    pub(crate) fn build(
        external_symbols: &[String],
        plt_thunks: &[PltThunk],
        needed_libraries: &[String],
    ) -> Imports {
        let mut thunks_by_symbol: HashMap<&str, Vec<Address>> = HashMap::new();
        for thunk in plt_thunks {
            thunks_by_symbol
                .entry(thunk.symbol.as_str())
                .or_default()
                .push(thunk.address);
        }

        let mut external = NamespaceFolder::default();
        let mut seen_raw: BTreeSet<&str> = BTreeSet::new();
        for raw in external_symbols {
            if !seen_raw.insert(raw.as_str()) {
                continue;
            }
            let mut thunks = thunks_by_symbol.remove(raw.as_str()).unwrap_or_default();
            thunks.sort_unstable();
            thunks.dedup();
            if let Some(d) = Demangler::demangle(raw) {
                external.insert(
                    &d.namespace,
                    Import {
                        name: d.name,
                        original: Some(raw.clone()),
                        thunks,
                    },
                );
            } else {
                external.insert(
                    &[],
                    Import {
                        name: raw.clone(),
                        original: None,
                        thunks,
                    },
                );
            }
        }

        let mut libraries = vec![external.into_library("<EXTERNAL>".into())];
        let mut seen_libs: BTreeSet<&str> = BTreeSet::new();
        for lib in needed_libraries {
            if seen_libs.insert(lib.as_str()) {
                libraries.push(Library {
                    name: lib.clone(),
                    entries: Vec::new(),
                });
            }
        }
        libraries.sort_by(|a, b| Self::compare_names(&a.name, &b.name));
        Imports::new(libraries)
    }

    fn entry_label(entry: &LibraryEntry) -> String {
        match entry {
            LibraryEntry::Namespace(lib) => lib.name.clone(),
            LibraryEntry::Import(import) => match &import.original {
                Some(orig) => format!("{} / {orig}", import.name),
                None => import.name.clone(),
            },
        }
    }

    /// Case-insensitive ascending, breaking ties in reverse case-sensitive order.
    fn compare_names(a: &str, b: &str) -> Ordering {
        let ci = a.to_lowercase().cmp(&b.to_lowercase());
        if ci != Ordering::Equal {
            return ci;
        }
        b.cmp(a)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symbol_tree_name_sort_orders_case_insensitively() {
        let mut names = vec!["libc.so.6", "<EXTERNAL>", "libm.so.6", "Liba", "liba"];
        names.sort_by(|a, b| ImportBuilder::compare_names(a, b));
        assert_eq!(
            names,
            ["<EXTERNAL>", "liba", "Liba", "libc.so.6", "libm.so.6"]
        );
    }

    #[test]
    fn deeply_namespaced_import_does_not_overflow_the_stack() {
        let path = "1a".repeat(200_000);
        let rust = format!("_ZN{path}17h0123456789abcdefE");
        let cpp = format!("_ZN{path}E");
        let imports = ImportBuilder::build(&[rust, cpp], &[], &[]);
        assert_eq!(imports.iter().count(), 2);
    }
}
