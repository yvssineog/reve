use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use iced_x86::{Code, Decoder, DecoderOptions, FlowControl, Instruction as IcedInstruction};
use rayon::prelude::*;
use reve_model::Address;

use crate::{
    elf::{DiscoveredFunction, ElfImage, Symbol, default_function_name},
    passes::{in_ranges, noreturn::Noreturn, sized_ranges},
    symbols::Demangler,
};

/// Each round can shorten functions whose size is unknown, which can show more dead calls.
const MAX_NORETURN_ROUNDS: usize = 4;

#[derive(Default)]
struct RegionFlows {
    calls: Vec<Address>,
    conds: Vec<Address>,
    unconds: Vec<(Address, Address)>,
    fallthroughs: Vec<Address>,
}

struct FlowScanner<'a> {
    elf: &'a ElfImage,
    entry: u64,
    bound_end: u64,
    flows: RegionFlows,
    work: VecDeque<u64>,
    seen: BTreeSet<u64>,
}

impl<'a> FlowScanner<'a> {
    fn new(elf: &'a ElfImage, entry: u64, bound_end: u64) -> Self {
        Self {
            elf,
            entry,
            bound_end,
            flows: RegionFlows::default(),
            work: VecDeque::new(),
            seen: BTreeSet::new(),
        }
    }

    fn record(&mut self, instr: &IcedInstruction) -> bool {
        match instr.flow_control() {
            FlowControl::Call => {
                let target = instr.near_branch_target();
                if target != 0 && self.elf.is_executable(target) {
                    self.flows.calls.push(Address(target));
                }
                false
            }
            FlowControl::ConditionalBranch => {
                let target = instr.near_branch_target();
                if target != 0 && self.elf.is_executable(target) {
                    self.flows.conds.push(Address(target));
                    if self.seen.insert(target) {
                        self.work.push_back(target);
                    }
                }
                false
            }
            FlowControl::UnconditionalBranch => {
                let target = instr.near_branch_target();
                if target != 0 && self.elf.is_executable(target) {
                    self.flows
                        .unconds
                        .push((Address(instr.ip()), Address(target)));
                    if target >= self.entry && target < self.bound_end && self.seen.insert(target) {
                        self.work.push_back(target);
                    }
                }
                true
            }
            FlowControl::Return
            | FlowControl::IndirectBranch
            | FlowControl::Exception
            | FlowControl::Interrupt => true,
            _ => false,
        }
    }
}

pub(crate) struct FunctionDiscoverer<'a> {
    elf: &'a ElfImage,
}

impl<'a> FunctionDiscoverer<'a> {
    pub(crate) fn new(elf: &'a ElfImage) -> Self {
        Self { elf }
    }

    /// Finds the functions that metadata names and calls reach, along with those at `entries`.
    pub(crate) fn discover(
        &self,
        entries: &BTreeSet<Address>,
    ) -> (BTreeMap<Address, DiscoveredFunction>, Noreturn) {
        let cold_addresses = self.cold_addresses();
        let mut seeds = self.seed_functions(&cold_addresses);
        for &entry in entries {
            seeds
                .entry(entry)
                .or_insert_with(|| Self::unnamed_function(entry));
        }
        let mut noreturn = Noreturn::named(&seeds);
        for _ in 0..MAX_NORETURN_ROUNDS {
            let mut functions = seeds.clone();
            self.expand_calls_and_shared_returns(&mut functions, &cold_addresses, &noreturn);
            let found = Noreturn::from_code(self.elf, &functions);
            // Only a function without a size grows into what follows a call that never returns.
            let settled = found == noreturn || functions.values().all(|f| f.size > 0);
            noreturn = found;
            if settled {
                return (functions, noreturn);
            }
        }
        let mut functions = seeds;
        self.expand_calls_and_shared_returns(&mut functions, &cold_addresses, &noreturn);
        (functions, noreturn)
    }

    fn cold_addresses(&self) -> BTreeSet<Address> {
        self.elf
            .symbols
            .iter()
            .filter(|sym| sym.is_function && Demangler::is_cold_symbol(&sym.raw_name))
            .map(|sym| sym.address)
            .collect()
    }

    fn seed_functions(
        &self,
        cold_addresses: &BTreeSet<Address>,
    ) -> BTreeMap<Address, DiscoveredFunction> {
        let mut by_entry = BTreeMap::new();
        self.seed_plt_thunks(&mut by_entry);
        self.seed_function_symbols(&mut by_entry);
        self.seed_go_functions(&mut by_entry);
        self.seed_eh_frame_fdes(&mut by_entry, cold_addresses);
        self.seed_entry_and_init_arrays(&mut by_entry);
        by_entry
    }

    fn seed_plt_thunks(&self, by_entry: &mut BTreeMap<Address, DiscoveredFunction>) {
        for thunk in &self.elf.plt_thunks {
            let (mut namespace, name, raw_name) = match &thunk.demangled {
                Some(d) => (
                    d.namespace.clone(),
                    d.name.clone(),
                    Some(thunk.symbol.clone()),
                ),
                None => (Vec::new(), thunk.symbol.clone(), None),
            };
            namespace.insert(0, "<EXTERNAL>".into());
            by_entry.insert(
                thunk.address,
                DiscoveredFunction {
                    entry: thunk.address,
                    size: thunk.size,
                    name,
                    raw_name,
                    namespace,
                    demangled: thunk.demangled.clone(),
                    is_thunk: true,
                },
            );
        }
    }

    fn seed_function_symbols(&self, by_entry: &mut BTreeMap<Address, DiscoveredFunction>) {
        for sym in &self.elf.symbols {
            if !sym.is_function
                || !self.elf.segment_exec(sym.address.0)
                || Demangler::is_cold_symbol(&sym.raw_name)
            {
                continue;
            }
            let (namespace, name, raw_name) = Self::symbol_parts(sym);
            by_entry
                .entry(sym.address)
                .and_modify(|existing| {
                    if existing.size == 0 && sym.size > 0 {
                        existing.size = sym.size;
                    }
                    if existing.name.starts_with("FUN_") && !name.is_empty() {
                        existing.name = name.clone();
                        existing.namespace = namespace.clone();
                        existing.raw_name = raw_name.clone();
                        existing.demangled = sym.demangled.clone();
                    }
                })
                .or_insert(DiscoveredFunction {
                    entry: sym.address,
                    size: sym.size,
                    name,
                    raw_name,
                    namespace,
                    demangled: sym.demangled.clone(),
                    is_thunk: false,
                });
        }
    }

    fn seed_go_functions(&self, by_entry: &mut BTreeMap<Address, DiscoveredFunction>) {
        for function in &self.elf.go_functions {
            by_entry
                .entry(function.entry)
                .or_insert_with(|| DiscoveredFunction {
                    entry: function.entry,
                    size: function.size,
                    name: function.name.replace(char::is_whitespace, "_"),
                    raw_name: Some(function.name.clone()),
                    namespace: function.package().map(str::to_owned).into_iter().collect(),
                    demangled: None,
                    is_thunk: false,
                });
        }
    }

    fn seed_eh_frame_fdes(
        &self,
        by_entry: &mut BTreeMap<Address, DiscoveredFunction>,
        cold_addresses: &BTreeSet<Address>,
    ) {
        for fde in &self.elf.fde_ranges {
            if !self.elf.segment_exec(fde.start.0) || cold_addresses.contains(&fde.start) {
                continue;
            }
            by_entry
                .entry(fde.start)
                .and_modify(|existing| {
                    if existing.size == 0 {
                        existing.size = fde.len;
                    }
                })
                .or_insert_with(|| DiscoveredFunction {
                    entry: fde.start,
                    size: fde.len,
                    name: default_function_name(fde.start),
                    raw_name: None,
                    namespace: Vec::new(),
                    demangled: None,
                    is_thunk: false,
                });
        }
    }

    fn seed_entry_and_init_arrays(&self, by_entry: &mut BTreeMap<Address, DiscoveredFunction>) {
        // Names Ghidra gives entry points no symbol names. All but the first need a dynamic table.
        let is_dynamic = self.elf.sections.iter().any(|sec| sec.name == ".dynamic");
        let named = |name: String| is_dynamic.then_some(name);
        let mut extra_entries = vec![(self.elf.entry_point, Some("entry".to_owned()))];
        for sec in &self.elf.sections {
            let array = match sec.name.as_str() {
                ".init" => {
                    extra_entries.push((Address(sec.vaddr), named("_DT_INIT".into())));
                    continue;
                }
                ".fini" => {
                    extra_entries.push((Address(sec.vaddr), named("_DT_FINI".into())));
                    continue;
                }
                ".preinit_array" => "_PREINIT_",
                ".init_array" => "_INIT_",
                ".fini_array" => "_FINI_",
                _ => continue,
            };
            for (index, &chunk) in sec.data.as_chunks::<8>().0.iter().enumerate() {
                extra_entries.push((
                    Address(u64::from_le_bytes(chunk)),
                    named(format!("{array}{index}")),
                ));
            }
        }
        for &target in &self.elf.irelative_targets {
            extra_entries.push((target, None));
        }

        let label_names: HashMap<Address, &Symbol> = self
            .elf
            .symbols
            .iter()
            .filter(|s| !s.is_function && self.elf.segment_exec(s.address.0))
            .map(|s| (s.address, s))
            .collect();

        for (entry, fallback) in extra_entries {
            if !self.elf.segment_exec(entry.0) {
                continue;
            }
            let function = by_entry.entry(entry).or_insert_with(|| {
                if let Some(sym) = label_names.get(&entry) {
                    let (namespace, name, raw_name) = Self::symbol_parts(sym);
                    DiscoveredFunction {
                        entry,
                        size: sym.size,
                        name,
                        raw_name,
                        namespace,
                        demangled: sym.demangled.clone(),
                        is_thunk: false,
                    }
                } else {
                    DiscoveredFunction {
                        entry,
                        size: 0,
                        name: default_function_name(entry),
                        raw_name: None,
                        namespace: Vec::new(),
                        demangled: None,
                        is_thunk: false,
                    }
                }
            });
            if let Some(fallback) = fallback
                && !label_names.contains_key(&entry)
                && function.name == default_function_name(entry)
            {
                function.name = fallback;
            }
        }

        for func in by_entry.values_mut() {
            if func.name.starts_with("FUN_")
                && let Some(sym) = label_names.get(&func.entry)
            {
                let (namespace, name, raw_name) = Self::symbol_parts(sym);
                func.namespace = namespace;
                func.name = name;
                func.raw_name = raw_name;
                func.demangled = sym.demangled.clone();
            }
        }
    }

    fn expand_calls_and_shared_returns(
        &self,
        functions: &mut BTreeMap<Address, DiscoveredFunction>,
        cold_addresses: &BTreeSet<Address>,
        noreturn: &Noreturn,
    ) {
        let mut scanned_entries = BTreeSet::new();
        let mut cond_jump_targets = BTreeSet::new();
        let mut fallthrough_targets = BTreeSet::new();
        let mut uncond_jumps = Vec::new();
        let mut all_calls = BTreeSet::new();

        let sized_ranges = sized_ranges(functions.values());

        let mut to_scan: Vec<(Address, u64)> =
            functions.values().map(|f| (f.entry, f.size)).collect();
        for &lp in &self.elf.landing_pads {
            if self.elf.is_executable(lp.0)
                && !functions.contains_key(&lp)
                && !in_ranges(&sized_ranges, lp.0)
            {
                to_scan.push((lp, 0));
            }
        }

        while !to_scan.is_empty() {
            let entries_snapshot: Vec<Address> = functions.keys().copied().collect();
            let batch: Vec<(Address, u64)> = to_scan
                .drain(..)
                .filter(|(addr, _)| scanned_entries.insert(*addr))
                .collect();
            if batch.is_empty() {
                break;
            }

            let scan_results: Vec<RegionFlows> = batch
                .into_par_iter()
                .map(|(entry, size)| self.scan_region(entry, size, &entries_snapshot, noreturn))
                .collect();

            for flows in scan_results {
                for target in flows.calls {
                    if all_calls.insert(target)
                        && !scanned_entries.contains(&target)
                        && !in_ranges(&sized_ranges, target.0)
                    {
                        to_scan.push((target, 0));
                    }
                }
                for target in flows.conds {
                    cond_jump_targets.insert(target);
                    if !scanned_entries.contains(&target) && !in_ranges(&sized_ranges, target.0) {
                        to_scan.push((target, 0));
                    }
                }
                fallthrough_targets.extend(flows.fallthroughs);
                for (src, dest) in flows.unconds {
                    uncond_jumps.push((src, dest));
                    if !scanned_entries.contains(&dest) && !in_ranges(&sized_ranges, dest.0) {
                        to_scan.push((dest, 0));
                    }
                }
            }
        }

        for target in all_calls {
            if !functions.contains_key(&target) && self.elf.is_executable(target.0) {
                functions.insert(target, Self::unnamed_function(target));
            }
        }

        // Promote tail-call jumps crossing another function boundary without conditional/fallthrough entry.
        loop {
            let sorted_entries: Vec<Address> = functions.keys().copied().collect();
            let mut shared_returns = Vec::new();
            for &(src, dest) in &uncond_jumps {
                if functions.contains_key(&dest)
                    || cold_addresses.contains(&dest)
                    || cond_jump_targets.contains(&dest)
                    || fallthrough_targets.contains(&dest)
                    || !self.elf.is_executable(dest.0)
                    || self.is_single_terminator(dest.0)
                {
                    continue;
                }
                if Self::crosses_function(&sorted_entries, src, dest) {
                    shared_returns.push(dest);
                }
            }
            if shared_returns.is_empty() {
                break;
            }
            shared_returns.sort_unstable();
            shared_returns.dedup();
            for dest in shared_returns {
                functions
                    .entry(dest)
                    .or_insert_with(|| Self::unnamed_function(dest));
            }
        }
    }

    fn scan_region(
        &self,
        entry: Address,
        size: u64,
        sorted_entries: &[Address],
        noreturn: &Noreturn,
    ) -> RegionFlows {
        let Some(seg) = self.elf.segment_at(entry.0) else {
            return RegionFlows::default();
        };
        if !self.elf.is_executable(entry.0) {
            return RegionFlows::default();
        }

        let next_entry = {
            let ix = sorted_entries.partition_point(|&e| e <= entry);
            sorted_entries.get(ix).copied()
        };
        let bound_end = if size > 0 {
            let sym_end = entry.0.saturating_add(size);
            match next_entry {
                Some(next) if next.0 > entry.0 => sym_end.min(next.0),
                _ => sym_end,
            }
        } else {
            match next_entry {
                Some(next) if next.0 > entry.0 => next.0,
                _ => seg.end(),
            }
        }
        .min(seg.end());

        let Some(start_off) =
            usize::try_from(entry.0.checked_sub(seg.vaddr).unwrap_or(u64::MAX)).ok()
        else {
            return RegionFlows::default();
        };
        let end_off = usize::try_from(bound_end.saturating_sub(seg.vaddr))
            .unwrap_or(seg.data.len())
            .min(seg.data.len());
        if start_off >= end_off {
            return RegionFlows::default();
        }

        let mut scanner = FlowScanner::new(self.elf, entry.0, bound_end);
        if size > 0 {
            let mut decoder = Decoder::with_ip(
                64,
                &seg.data[start_off..end_off],
                entry.0,
                DecoderOptions::NONE,
            );
            let mut instr = IcedInstruction::default();
            while decoder.can_decode() {
                decoder.decode_out(&mut instr);
                if instr.code() == Code::INVALID {
                    break;
                }
                let stop = scanner.record(&instr);
                let is_noreturn_call = noreturn.is_dead_call(&instr);
                if !stop && !is_noreturn_call {
                    scanner.flows.fallthroughs.push(Address(instr.next_ip()));
                }
            }
        } else {
            scanner.work.push_back(entry.0);
            scanner.seen.insert(entry.0);
        }

        while let Some(block_ip) = scanner.work.pop_front() {
            let Some(bseg) = self.elf.segment_at(block_ip) else {
                continue;
            };
            if !self.elf.is_executable(block_ip) {
                continue;
            }
            let Some(off) =
                usize::try_from(block_ip.checked_sub(bseg.vaddr).unwrap_or(u64::MAX)).ok()
            else {
                continue;
            };
            let b_end = if block_ip >= entry.0 && block_ip < bound_end {
                end_off.min(bseg.data.len())
            } else {
                bseg.data.len()
            };
            if off >= b_end {
                continue;
            }
            let mut decoder =
                Decoder::with_ip(64, &bseg.data[off..b_end], block_ip, DecoderOptions::NONE);
            let mut instr = IcedInstruction::default();
            while decoder.can_decode() {
                decoder.decode_out(&mut instr);
                let ip = instr.ip();
                if instr.code() == Code::INVALID {
                    break;
                }
                if ip != block_ip && scanner.seen.contains(&ip) {
                    break;
                }
                if ip != entry.0 && sorted_entries.binary_search(&Address(ip)).is_ok() {
                    break;
                }
                if !self.elf.is_executable(ip) {
                    break;
                }
                scanner.seen.insert(ip);
                let stop = scanner.record(&instr);
                let is_noreturn_call = noreturn.is_dead_call(&instr);
                if stop || is_noreturn_call {
                    break;
                }
                scanner.flows.fallthroughs.push(Address(instr.next_ip()));
            }
        }

        scanner.flows
    }

    fn is_single_terminator(&self, addr: u64) -> bool {
        let Some(bytes) = self.elf.read_bytes(addr, 15).or_else(|| {
            let seg = self.elf.segment_at(addr)?;
            let off = usize::try_from(addr.checked_sub(seg.vaddr)?).ok()?;
            seg.data.get(off..)
        }) else {
            return true;
        };
        let mut decoder = Decoder::with_ip(64, bytes, addr, DecoderOptions::NONE);
        let instr = decoder.decode();
        matches!(
            instr.flow_control(),
            FlowControl::Return | FlowControl::Exception | FlowControl::Interrupt
        )
    }

    fn crosses_function(sorted_entries: &[Address], src: Address, dest: Address) -> bool {
        if src < dest {
            let ix = sorted_entries.partition_point(|&e| e <= src);
            sorted_entries
                .get(ix)
                .is_some_and(|&next_func| dest >= next_func)
        } else if src > dest {
            let ix = sorted_entries.partition_point(|&e| e <= src);
            ix.checked_sub(1)
                .and_then(|prev| sorted_entries.get(prev))
                .is_some_and(|&prev_func| dest < prev_func)
        } else {
            false
        }
    }

    fn symbol_parts(sym: &Symbol) -> (Vec<String>, String, Option<String>) {
        match &sym.demangled {
            Some(d) => (
                d.namespace.clone(),
                d.name.clone(),
                Some(sym.raw_name.clone()),
            ),
            None => (Vec::new(), sym.raw_name.clone(), None),
        }
    }

    fn unnamed_function(entry: Address) -> DiscoveredFunction {
        DiscoveredFunction {
            entry,
            size: 0,
            name: default_function_name(entry),
            raw_name: None,
            namespace: Vec::new(),
            demangled: None,
            is_thunk: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::MemorySegment;

    fn exec_segment(vaddr: u64, data: Vec<u8>) -> MemorySegment {
        MemorySegment {
            vaddr,
            mem_size: data.len() as u64,
            data,
            read: true,
            write: false,
            exec: true,
        }
    }

    #[test]
    fn block_in_an_overlapping_shorter_segment_is_scanned_within_its_bytes() {
        let mut outer = vec![0x90; 0x3000];
        outer[..5].copy_from_slice(&[0xe9, 0xfb, 0x0f, 0x00, 0x00]);
        let elf = ElfImage {
            entry_point: Address(0x1000),
            segments: vec![
                exec_segment(0x1000, outer),
                exec_segment(0x2000, vec![0xc3; 16]),
            ],
            ..Default::default()
        };

        let (functions, _) = FunctionDiscoverer::new(&elf).discover(&BTreeSet::new());

        assert!(functions.contains_key(&Address(0x1000)));
    }
}
