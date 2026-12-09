use std::collections::{BTreeSet, HashMap};

use reve_model::{Address, Program, Site};

use crate::edits::EditStore;

pub(crate) struct ProgramIndex {
    original_names: HashMap<Address, String>,
    current_names: HashMap<Address, String>,
    insn_to_func: HashMap<Address, Address>,
    original_strings: HashMap<Address, Vec<String>>,
    callers_of: HashMap<Address, Vec<Address>>,
}

impl ProgramIndex {
    pub(crate) fn from_program(program: &Program, edits: &EditStore) -> Self {
        let mut original_names = HashMap::with_capacity(program.functions.len());
        let mut current_names = HashMap::with_capacity(program.functions.len());
        let mut insn_to_func = HashMap::new();
        let mut original_strings = HashMap::new();

        for func in &program.functions {
            original_names.insert(func.entry, func.name.clone());
            let current = edits
                .renames
                .get(&func.entry.0)
                .cloned()
                .unwrap_or_else(|| func.name.clone());
            current_names.insert(func.entry, current);
            for insn in &func.instructions {
                insn_to_func.insert(insn.address, func.entry);
                if !insn.strings.is_empty() {
                    original_strings.insert(insn.address, insn.strings.clone());
                }
            }
        }

        let mut caller_sets: HashMap<Address, BTreeSet<Address>> = HashMap::new();
        for r in program.references.iter() {
            if r.kind.is_call()
                && let Site::Memory(from) = r.from
                && let Some(&caller_entry) = insn_to_func.get(&from)
                && caller_entry != r.to
            {
                caller_sets.entry(r.to).or_default().insert(caller_entry);
            }
        }
        let callers_of = caller_sets
            .into_iter()
            .map(|(callee, callers)| (callee, callers.into_iter().collect()))
            .collect();

        Self {
            original_names,
            current_names,
            insn_to_func,
            original_strings,
            callers_of,
        }
    }

    pub(crate) fn original_name(&self, entry: Address) -> Option<&str> {
        self.original_names.get(&entry).map(String::as_str)
    }

    pub(crate) fn current_name(&self, entry: Address) -> Option<&str> {
        self.current_names.get(&entry).map(String::as_str)
    }

    pub(crate) fn function_of(&self, insn: Address) -> Option<Address> {
        self.insn_to_func.get(&insn).copied()
    }

    pub(crate) fn original_strings(&self, insn: Address) -> Vec<String> {
        self.original_strings
            .get(&insn)
            .cloned()
            .unwrap_or_default()
    }

    pub(crate) fn callers_of(&self, entry: Address) -> &[Address] {
        self.callers_of.get(&entry).map_or(&[], Vec::as_slice)
    }

    pub(crate) fn set_current_name(&mut self, entry: Address, name: String) {
        self.current_names.insert(entry, name);
    }
}
