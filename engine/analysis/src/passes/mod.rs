pub(crate) mod analyzed_function;
pub(crate) mod constants;
pub(crate) mod control_flow;
pub(crate) mod decoded_function;
pub(crate) mod discovery;
mod libc;
pub(crate) mod noreturn;
pub(crate) mod ownership;
pub(crate) mod references;
pub(crate) mod signatures;
mod stack_frame;
pub(crate) mod start;
pub(crate) mod string_table;
pub(crate) mod strings;
pub(crate) mod switches;
pub(crate) mod uncovered;

use crate::elf::DiscoveredFunction;

/// Extents of the sized functions, in entry order. Merged because sized symbols can nest.
pub(crate) fn sized_ranges<'a>(
    functions: impl Iterator<Item = &'a DiscoveredFunction>,
) -> Vec<(u64, u64)> {
    merge_ranges(
        functions
            .filter(|f| f.size > 0)
            .map(|f| (f.entry.0, f.entry.0.saturating_add(f.size)))
            .collect(),
    )
}

pub(crate) fn in_ranges(merged_ranges: &[(u64, u64)], addr: u64) -> bool {
    let Some(ix) = merged_ranges
        .partition_point(|&(start, _)| start <= addr)
        .checked_sub(1)
    else {
        return false;
    };
    let (start, end) = merged_ranges[ix];
    addr >= start && addr < end
}

pub(crate) fn merge_ranges(sorted: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    let mut out: Vec<(u64, u64)> = Vec::with_capacity(sorted.len());
    for (start, end) in sorted {
        if let Some(last) = out.last_mut()
            && start <= last.1
        {
            last.1 = last.1.max(end);
        } else {
            out.push((start, end));
        }
    }
    out
}
