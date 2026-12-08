//! Benchmark full native Rust ELF load + parallel x86-64 disassembly + xrefs + strings and
//! score 1-1 parity against a Ghidra `.pb` baseline.
//!
//! ```sh
//! cargo run --release -p reve-native --example disasm_parity -- BINARY BASELINE.pb
//! ```

use std::{
    collections::{BTreeMap, BTreeSet},
    process::ExitCode,
    time::Instant,
};

use reve_ghidra_adapter::export::read_export;
use reve_model::{Address, Site};
use reve_native::{disassemble_elf, load_elf};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [binary, baseline_path] = args.as_slice() else {
        eprintln!("usage: disasm_parity BINARY BASELINE.pb");
        return ExitCode::from(2);
    };

    let t0 = Instant::now();
    let elf = match load_elf(binary) {
        Ok(elf) => elf,
        Err(err) => {
            eprintln!("disasm_parity: {err}");
            return ExitCode::FAILURE;
        }
    };
    let t_elf = t0.elapsed();
    let native = disassemble_elf(&elf);
    let t_total = t0.elapsed();

    let baseline = match read_export(baseline_path) {
        Ok(program) => program,
        Err(err) => {
            eprintln!("disasm_parity: {err}");
            return ExitCode::from(2);
        }
    };

    let native_insns: usize = native.functions.iter().map(|f| f.instructions.len()).sum();
    let ghidra_code: BTreeMap<Address, _> = baseline
        .functions
        .iter()
        .filter(|f| !f.instructions.is_empty())
        .map(|f| (f.entry, f))
        .collect();
    let native_map: BTreeMap<Address, _> = native.functions.iter().map(|f| (f.entry, f)).collect();

    let mut fn_matched = 0usize;
    let mut g_insns_total = 0usize;
    let mut insn_addr_matched = 0usize;
    let mut insn_bytes_matched = 0usize;
    let mut insn_mnem_matched = 0usize;
    let mut g_strings_total = 0usize;
    let mut string_matched = 0usize;
    let mut string_extra = 0usize;
    let mut mnem_diff_counts: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut sample_strings = Vec::new();
    let mut sample_extra_strings = Vec::new();

    for (&entry, gf) in &ghidra_code {
        g_insns_total += gf.instructions.len();
        let Some(nf) = native_map.get(&entry) else {
            continue;
        };
        fn_matched += 1;
        let n_insns: BTreeMap<Address, _> =
            nf.instructions.iter().map(|i| (i.address, i)).collect();
        for gi in &gf.instructions {
            if !gi.strings.is_empty() {
                g_strings_total += 1;
            }
            if let Some(ni) = n_insns.get(&gi.address) {
                insn_addr_matched += 1;
                if ni.bytes == gi.bytes {
                    insn_bytes_matched += 1;
                }
                if ni.mnemonic == gi.mnemonic {
                    insn_mnem_matched += 1;
                } else {
                    *mnem_diff_counts
                        .entry((ni.mnemonic.clone(), gi.mnemonic.clone()))
                        .or_default() += 1;
                }
                if !gi.strings.is_empty() {
                    if ni.strings == gi.strings {
                        string_matched += 1;
                    } else if sample_strings.len() < 8 {
                        sample_strings.push(format!(
                            "    {:#x} `{} {}`: native={:?} vs ghidra={:?}",
                            gi.address.0, ni.mnemonic, ni.operands, ni.strings, gi.strings
                        ));
                    }
                } else if !ni.strings.is_empty() {
                    string_extra += 1;
                    if sample_extra_strings.len() < 8 {
                        sample_extra_strings.push(format!(
                            "    {:#x} `{} {}`: native={:?}",
                            gi.address.0, ni.mnemonic, ni.operands, ni.strings
                        ));
                    }
                }
            }
        }
    }

    // Compare direct call/jump xrefs into function code.
    let g_flow: BTreeSet<(Address, Address)> = baseline
        .references
        .iter()
        .filter(|r| r.kind.is_call() || r.kind.is_jump())
        .filter_map(|r| match r.from {
            Site::Memory(from) => Some((from, r.to)),
            _ => None,
        })
        .collect();
    let n_flow: BTreeSet<(Address, Address)> = native
        .references
        .iter()
        .filter(|r| (r.kind.is_call() || r.kind.is_jump()) && ghidra_code.contains_key(&r.to))
        .filter_map(|r| match r.from {
            Site::Memory(from) => Some((from, r.to)),
            _ => None,
        })
        .collect();
    let flow_inter = g_flow.intersection(&n_flow).count();

    println!(
        "{}: total {:.2} ms (elf {:.2} ms + disasm {:.2} ms), {} funcs, {} insns",
        native.name,
        t_total.as_secs_f64() * 1000.0,
        t_elf.as_secs_f64() * 1000.0,
        (t_total - t_elf).as_secs_f64() * 1000.0,
        native.functions.len(),
        native_insns,
    );
    println!(
        "  functions: {fn_matched}/{} ({:.2}%), extra {}",
        ghidra_code.len(),
        fn_matched as f64 / ghidra_code.len().max(1) as f64 * 100.0,
        native_map
            .keys()
            .filter(|k| !ghidra_code.contains_key(k))
            .count(),
    );
    println!(
        "  instructions: addr {insn_addr_matched}/{g_insns_total} ({:.2}%), bytes {insn_bytes_matched}/{insn_addr_matched} ({:.2}%), mnemonic {insn_mnem_matched}/{insn_addr_matched} ({:.2}%)",
        insn_addr_matched as f64 / g_insns_total.max(1) as f64 * 100.0,
        insn_bytes_matched as f64 / insn_addr_matched.max(1) as f64 * 100.0,
        insn_mnem_matched as f64 / insn_addr_matched.max(1) as f64 * 100.0,
    );
    println!(
        "  flow xrefs (to func entries): {flow_inter}/{} ({:.2}%), string previews: {string_matched}/{g_strings_total} ({:.2}%), extra strings: {string_extra}",
        g_flow
            .iter()
            .filter(|(_, to)| ghidra_code.contains_key(to))
            .count(),
        flow_inter as f64
            / g_flow
                .iter()
                .filter(|(_, to)| ghidra_code.contains_key(to))
                .count()
                .max(1) as f64
            * 100.0,
        string_matched as f64 / g_strings_total.max(1) as f64 * 100.0,
    );
    if !mnem_diff_counts.is_empty() {
        let mut sorted: Vec<_> = mnem_diff_counts.into_iter().collect();
        sorted.sort_by_key(|a| std::cmp::Reverse(a.1));
        println!("  top mnemonic diffs:");
        for ((nm, gm), count) in sorted.into_iter().take(15) {
            println!("    {nm} -> {gm}: {count}");
        }
    }
    if !sample_strings.is_empty() {
        println!("  sample string diffs:");
        for s in &sample_strings {
            println!("{s}");
        }
    }
    if !sample_extra_strings.is_empty() {
        println!("  sample extra strings:");
        for s in &sample_extra_strings {
            println!("{s}");
        }
    }
    let missing_fns: Vec<_> = ghidra_code
        .iter()
        .filter(|(k, _)| !native_map.contains_key(k))
        .take(10)
        .collect();
    if !missing_fns.is_empty() {
        println!("  sample missing functions:");
        for (addr, gf) in missing_fns {
            println!(
                "    {:#x} `{}` ({} insns, size={})",
                addr.0,
                gf.name,
                gf.instructions.len(),
                gf.size
            );
        }
    }
    let extra_fns: Vec<_> = native_map
        .iter()
        .filter(|(k, _)| !ghidra_code.contains_key(k))
        .take(10)
        .collect();
    if !extra_fns.is_empty() {
        println!("  sample extra functions:");
        for (addr, nf) in extra_fns {
            println!(
                "    {:#x} `{}` ({} insns, size={})",
                addr.0,
                nf.name,
                nf.instructions.len(),
                nf.size
            );
        }
    }
    ExitCode::SUCCESS
}
