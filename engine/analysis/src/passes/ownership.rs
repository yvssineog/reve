use std::collections::HashMap;

use reve_model::{Address, Site};

use crate::passes::analyzed_function::AnalyzedFunction;

/// Gives each instruction that several functions decoded, such as a cold block they share, to one
/// of them: the function with the nearest entry at or below it, else the lowest. `analyzed` must
/// be in entry order.
pub(crate) fn settle(analyzed: &mut [AnalyzedFunction]) {
    let mut owners: HashMap<Address, Address> = HashMap::new();
    let mut shared = false;
    for AnalyzedFunction { function, .. } in &*analyzed {
        for instruction in &function.instructions {
            owners
                .entry(instruction.address)
                .and_modify(|owner| {
                    shared = true;
                    if function.entry <= instruction.address {
                        *owner = function.entry;
                    }
                })
                .or_insert(function.entry);
        }
    }
    if !shared {
        return;
    }
    for AnalyzedFunction {
        function,
        references,
        unbounded_switches,
    } in analyzed
    {
        let entry = function.entry;
        let count = function.instructions.len();
        function
            .instructions
            .retain(|instruction| owners[&instruction.address] == entry);
        if function.instructions.len() == count {
            continue;
        }
        function.size = function
            .instructions
            .iter()
            .map(|instruction| u64::from(instruction.size))
            .sum();
        references.retain(|reference| match reference.from {
            Site::Memory(from) => owners.get(&from) == Some(&entry),
            Site::EntryPoint => true,
        });
        unbounded_switches.retain(|jump| owners.get(jump) == Some(&entry));
    }
}
