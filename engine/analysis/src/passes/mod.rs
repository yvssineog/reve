pub(crate) mod constants;
pub(crate) mod control_flow;
pub(crate) mod discovery;
mod libc;
pub(crate) mod references;
pub(crate) mod signatures;
pub(crate) mod start;
pub(crate) mod strings;
pub(crate) mod switches;

pub(crate) fn in_ranges(sorted_ranges: &[(u64, u64)], addr: u64) -> bool {
    let Some(ix) = sorted_ranges
        .partition_point(|&(start, _)| start <= addr)
        .checked_sub(1)
    else {
        return false;
    };
    let (start, end) = sorted_ranges[ix];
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
