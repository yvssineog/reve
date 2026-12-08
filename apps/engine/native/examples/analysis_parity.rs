//! Benchmark and score PR 6 analysis passes (constant propagation data xrefs, jump-table/switch
//! recovery, and signatures/plates) against a Ghidra `.pb` baseline.
//!
//! ```sh
//! cargo run --release -p reve-native --example analysis_parity -- BINARY BASELINE.pb
//! ```

use std::{
    collections::{BTreeMap, BTreeSet},
    process::ExitCode,
    time::Instant,
};

use reve_ghidra_adapter::export::read_export;
use reve_model::{Address, ReferenceKind, Site};
use reve_native::{disassemble_elf, load_elf};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let inspect = args.iter().any(|a| a == "--inspect");
    let positional: Vec<&String> = args.iter().filter(|a| *a != "--inspect").collect();
    let [binary, baseline_path] = positional.as_slice() else {
        eprintln!("usage: analysis_parity [--inspect] BINARY BASELINE.pb");
        return ExitCode::from(2);
    };

    let t0 = Instant::now();
    let elf = match load_elf(binary) {
        Ok(elf) => elf,
        Err(err) => {
            eprintln!("analysis_parity: {err}");
            return ExitCode::FAILURE;
        }
    };
    let t_elf = t0.elapsed();
    let native = disassemble_elf(&elf);
    let t_total = t0.elapsed();

    let baseline = match read_export(baseline_path) {
        Ok(program) => program,
        Err(err) => {
            eprintln!("analysis_parity: {err}");
            return ExitCode::from(2);
        }
    };

    let ghidra_code: BTreeMap<Address, _> = baseline
        .functions
        .iter()
        .filter(|f| !f.instructions.is_empty())
        .map(|f| (f.entry, f))
        .collect();
    let native_map: BTreeMap<Address, _> = native.functions.iter().map(|f| (f.entry, f)).collect();

    // 1. ComputedJump (switch table) xrefs.
    let collect_refs = |prog: &reve_model::Program, pred: fn(ReferenceKind) -> bool| {
        prog.references
            .iter()
            .filter(|r| pred(r.kind))
            .filter_map(|r| match r.from {
                Site::Memory(from) => Some((from, r.to)),
                _ => None,
            })
            .collect::<BTreeSet<_>>()
    };
    let g_switches = collect_refs(&baseline, |k| k == ReferenceKind::ComputedJump);
    let n_switches = collect_refs(&native, |k| k == ReferenceKind::ComputedJump);
    let sw_hit = g_switches.intersection(&n_switches).count();
    let sw_extra = n_switches.difference(&g_switches).count();

    // 2. Non-flow data/read/write xrefs (from instructions in code functions).
    let code_addrs: BTreeSet<Address> = ghidra_code
        .values()
        .flat_map(|f| f.instructions.iter().map(|i| i.address))
        .collect();
    let is_data = |k: ReferenceKind| {
        matches!(
            k,
            ReferenceKind::Data
                | ReferenceKind::Read
                | ReferenceKind::Write
                | ReferenceKind::ReadWrite
                | ReferenceKind::Param
        )
    };
    let g_data: BTreeSet<(Address, Address)> = baseline
        .references
        .iter()
        .filter(|r| is_data(r.kind))
        .filter_map(|r| match r.from {
            Site::Memory(from) if code_addrs.contains(&from) => Some((from, r.to)),
            _ => None,
        })
        .collect();
    let n_data: BTreeSet<(Address, Address)> = native
        .references
        .iter()
        .filter(|r| is_data(r.kind))
        .filter_map(|r| match r.from {
            Site::Memory(from) if code_addrs.contains(&from) => Some((from, r.to)),
            _ => None,
        })
        .collect();
    let data_hit = g_data.intersection(&n_data).count();
    let data_extra = n_data.difference(&g_data).count();

    // 3. String previews, signatures, and plates.
    let mut g_strings = 0usize;
    let mut str_hit = 0usize;
    let mut sig_total = 0usize;
    let mut sig_present = 0usize;
    let mut sig_head_exact = 0usize;
    let mut sig_exact = 0usize;
    let mut plate_total = 0usize;
    let mut plate_exact = 0usize;
    let mut sample_sigs = Vec::new();
    let mut head_diff_counts: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut sample_plates = Vec::new();
    let mut sample_missing_switches = Vec::new();

    for (&entry, gf) in &ghidra_code {
        let Some(nf) = native_map.get(&entry) else {
            continue;
        };
        let n_insns: BTreeMap<Address, _> =
            nf.instructions.iter().map(|i| (i.address, i)).collect();
        for gi in &gf.instructions {
            if !gi.strings.is_empty() {
                g_strings += 1;
                if n_insns
                    .get(&gi.address)
                    .is_some_and(|ni| ni.strings == gi.strings)
                {
                    str_hit += 1;
                }
            }
        }
        if let Some(gs) = &gf.signature {
            sig_total += 1;
            if let Some(ns) = &nf.signature {
                sig_present += 1;
                if ns.head == gs.head {
                    sig_head_exact += 1;
                } else {
                    *head_diff_counts
                        .entry((ns.head.clone(), gs.head.clone()))
                        .or_default() += 1;
                }
                if ns == gs {
                    sig_exact += 1;
                } else if sample_sigs.len() < 8 {
                    sample_sigs.push(format!(
                        "    {:#x} `{}`: native=`{}({})` vs ghidra=`{}({})`",
                        entry.0, gf.name, ns.head, ns.parameters, gs.head, gs.parameters
                    ));
                }
            } else if sample_sigs.len() < 25 {
                sample_sigs.push(format!(
                    "    {:#x} `{}`: native=None vs ghidra=`{}({})`",
                    entry.0, gf.name, gs.head, gs.parameters
                ));
            }
        }
        if let Some(gp) = &gf.plate {
            plate_total += 1;
            if nf.plate.as_deref() == Some(gp.as_str()) {
                plate_exact += 1;
            } else if sample_plates.len() < 5 {
                sample_plates.push(format!(
                    "    {:#x} `{}`: native={:?} vs ghidra={:?}",
                    entry.0, gf.name, nf.plate, gp
                ));
            }
        }
    }

    for &(from, to) in g_switches.difference(&n_switches).take(10) {
        sample_missing_switches.push(format!("    {:#x} -> {:#x}", from.0, to.0));
    }

    let g_sw_sites: BTreeSet<Address> = g_switches.iter().map(|&(f, _)| f).collect();
    let n_sw_sites: BTreeSet<Address> = n_switches.iter().map(|&(f, _)| f).collect();
    let sw_site_hit = g_sw_sites.intersection(&n_sw_sites).count();

    println!(
        "{}: total {:.2} ms (elf {:.2} ms + analysis {:.2} ms)",
        native.name,
        t_total.as_secs_f64() * 1000.0,
        t_elf.as_secs_f64() * 1000.0,
        (t_total - t_elf).as_secs_f64() * 1000.0,
    );
    println!(
        "  switches: sites {sw_site_hit}/{} ({:.2}%), edges {sw_hit}/{} ({:.2}%), extra edges {sw_extra}",
        g_sw_sites.len(),
        sw_site_hit as f64 / g_sw_sites.len().max(1) as f64 * 100.0,
        g_switches.len(),
        sw_hit as f64 / g_switches.len().max(1) as f64 * 100.0,
    );
    println!(
        "  data xrefs: {data_hit}/{} ({:.2}%), extra {data_extra}",
        g_data.len(),
        data_hit as f64 / g_data.len().max(1) as f64 * 100.0,
    );
    println!(
        "  string previews: {str_hit}/{g_strings} ({:.2}%)",
        str_hit as f64 / g_strings.max(1) as f64 * 100.0,
    );
    println!(
        "  signatures: present {sig_present}/{sig_total}, head exact {sig_head_exact}/{sig_total} ({:.2}%), full exact {sig_exact}/{sig_total} ({:.2}%)",
        sig_head_exact as f64 / sig_total.max(1) as f64 * 100.0,
        sig_exact as f64 / sig_total.max(1) as f64 * 100.0,
    );
    println!(
        "  plates: exact {plate_exact}/{plate_total} ({:.2}%)",
        plate_exact as f64 / plate_total.max(1) as f64 * 100.0,
    );
    if !sample_missing_switches.is_empty() {
        println!("  sample missing switch edges:");
        for s in &sample_missing_switches {
            println!("{s}");
        }
    }
    if !head_diff_counts.is_empty() {
        let mut sorted: Vec<_> = head_diff_counts.into_iter().collect();
        sorted.sort_by_key(|a| std::cmp::Reverse(a.1));
        println!("  top signature head diffs:");
        for ((nh, gh), count) in sorted.into_iter().take(10) {
            println!("    `{nh}` -> `{gh}`: {count}");
        }
    }
    if !sample_sigs.is_empty() {
        println!("  sample signature diffs:");
        for s in &sample_sigs {
            println!("{s}");
        }
    }
    if !sample_plates.is_empty() {
        println!("  sample plate diffs:");
        for s in &sample_plates {
            println!("{s}");
        }
    }
    if inspect {
        println!("  --inspect internal signatures (non-PLT):");
        for f in baseline
            .functions
            .iter()
            .filter(|f| !f.instructions.is_empty() && f.entry.0 >= 0x416000)
            .take(20)
        {
            println!(
                "    {:#x} ns={:?} `{}` sig={:?} plate={:?}",
                f.entry.0, f.namespace, f.name, f.signature, f.plate
            );
        }
        let non_code_refs: Vec<_> = baseline
            .references
            .iter()
            .filter(|r| match r.from {
                Site::Memory(from) => !code_addrs.contains(&from),
                _ => false,
            })
            .collect();
        println!(
            "  --inspect non-code-source refs to code: {}",
            non_code_refs.len()
        );
        for r in non_code_refs.iter().take(10) {
            println!("    {r:?}");
        }
    }
    ExitCode::SUCCESS
}
