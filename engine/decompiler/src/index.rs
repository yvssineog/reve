use std::collections::{BTreeSet, HashMap};

use reve_model::{Address, Program, Signature, Site};

use crate::{declaration::Prototype, edits::EditStore};

pub(crate) struct ProgramIndex {
    original_names: HashMap<Address, String>,
    current_names: HashMap<Address, String>,
    original_signatures: HashMap<Address, Signature>,
    insn_to_func: HashMap<Address, Address>,
    original_strings: HashMap<Address, Vec<String>>,
    callers_of: HashMap<Address, Vec<Address>>,
}

impl ProgramIndex {
    pub(crate) fn from_program(program: &Program, edits: &EditStore) -> Self {
        let mut original_names = HashMap::with_capacity(program.functions.len());
        let mut current_names = HashMap::with_capacity(program.functions.len());
        let mut original_signatures = HashMap::with_capacity(program.functions.len());
        let mut insn_to_func = HashMap::new();
        let mut original_strings = HashMap::new();

        for func in &program.functions {
            original_names.insert(func.entry, func.name.clone());
            if let Some(signature) = &func.signature {
                original_signatures.insert(func.entry, signature.clone());
            }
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
            if let Site::Memory(from) = r.from
                && (r.kind.is_call() || program.call_returns.binary_search(&from).is_ok())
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
            original_signatures,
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

    pub(crate) fn original_signature(&self, entry: Address) -> Option<&Signature> {
        self.original_signatures.get(&entry)
    }

    /// What the decompiler is told about a function that nobody declared.
    pub(crate) fn original_prototype(&self, entry: Address) -> Option<Prototype> {
        self.original_signature(entry)
            .filter(|signature| signature.thunk || signature.declared)
            .and_then(Prototype::from_signature)
    }

    pub(crate) fn function_of(&self, insn: Address) -> Option<Address> {
        self.insn_to_func.get(&insn).copied()
    }

    pub(crate) fn by_function(&self, insns: &[Address]) -> HashMap<Address, Vec<Address>> {
        let mut by_function: HashMap<Address, Vec<Address>> = HashMap::new();
        for &insn in insns {
            if let Some(entry) = self.function_of(insn) {
                by_function.entry(entry).or_default().push(insn);
            }
        }
        by_function
    }

    /// For each function that jumps into others, all functions whose code the decompiler shows as
    /// part of it. Jumps in `call_returns` are calls instead.
    pub(crate) fn inlined(&self, program: &Program) -> HashMap<Address, BTreeSet<Address>> {
        let mut next: HashMap<Address, BTreeSet<Address>> = HashMap::new();
        for r in program.references.iter().filter(|r| r.kind.is_jump()) {
            if let Site::Memory(from) = r.from
                && program.call_returns.binary_search(&from).is_err()
                && let (Some(source), Some(target)) =
                    (self.function_of(from), self.function_of(r.to))
                && source != target
            {
                next.entry(source).or_default().insert(target);
            }
        }
        next.keys()
            .map(|&entry| {
                let mut inlined = BTreeSet::new();
                let mut work = vec![entry];
                while let Some(targets) = work.pop().map(|function| next.get(&function)) {
                    let targets = targets.into_iter().flatten();
                    work.extend(targets.filter(|&&to| to != entry && inlined.insert(to)));
                }
                (entry, inlined)
            })
            .collect()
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
