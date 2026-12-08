//! Benchmark `reve-native` ELF loading and measure 1-1 parity against a Ghidra `.pb` baseline.
//!
//! ```sh
//! cargo run --release -p reve-native --example elf_parity -- BINARY BASELINE.pb
//! ```

use std::{
    collections::{BTreeMap, BTreeSet},
    process::ExitCode,
    time::Instant,
};

use reve_ghidra_adapter::export::read_export;
use reve_model::Address;
use reve_native::load_elf;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [binary, baseline_path] = args.as_slice() else {
        eprintln!("usage: elf_parity BINARY BASELINE.pb");
        return ExitCode::from(2);
    };

    let t0 = Instant::now();
    let elf = match load_elf(binary) {
        Ok(elf) => elf,
        Err(err) => {
            eprintln!("elf_parity: {err}");
            return ExitCode::FAILURE;
        }
    };
    let elapsed = t0.elapsed();
    let native = elf.to_skeleton_program();
    let baseline = match read_export(baseline_path) {
        Ok(program) => program,
        Err(err) => {
            eprintln!("elf_parity: {err}");
            return ExitCode::from(2);
        }
    };

    println!(
        "{}: loaded in {:.2} ms ({} segments, {} sections, {} FDEs, {} PLT thunks)",
        native.name,
        elapsed.as_secs_f64() * 1000.0,
        elf.segments.len(),
        elf.sections.len(),
        elf.fde_ranges.len(),
        elf.plt_thunks.len(),
    );
    println!(
        "  metadata: format={} arch={} bits={} start={:?} (ghidra: {:?})",
        native.format == baseline.format,
        native.architecture == baseline.architecture,
        native.address_size_bits == baseline.address_size_bits,
        native.start,
        baseline.start,
    );

    // Exclude Ghidra's synthetic code-less EXTERNAL block functions when measuring in-binary
    // function discovery parity, and report them separately.
    let ghidra_code: BTreeMap<Address, _> = baseline
        .functions
        .iter()
        .filter(|f| !f.instructions.is_empty())
        .map(|f| (f.entry, f))
        .collect();
    let ghidra_external = baseline.functions.len() - ghidra_code.len();
    let native_map: BTreeMap<Address, _> = native.functions.iter().map(|f| (f.entry, f)).collect();

    let mut matched = 0usize;
    let mut name_match = 0usize;
    let mut ns_match = 0usize;
    let mut missing = Vec::new();
    let mut name_diffs = Vec::new();
    for (&entry, gf) in &ghidra_code {
        if let Some(nf) = native_map.get(&entry) {
            matched += 1;
            if nf.name == gf.name {
                name_match += 1;
            } else if name_diffs.len() < 15 {
                name_diffs.push(format!(
                    "    {:#x}: native={:?}::{:?} vs ghidra={:?}::{:?}",
                    entry.0, nf.namespace, nf.name, gf.namespace, gf.name
                ));
            }
            if nf.namespace == gf.namespace {
                ns_match += 1;
            }
        } else {
            missing.push((entry, gf.name.as_str(), gf.size));
        }
    }
    let extra: Vec<_> = native_map
        .iter()
        .filter(|(entry, _)| !ghidra_code.contains_key(entry))
        .collect();

    println!(
        "  functions (in-binary): matched {matched}/{} ({:.2}%), extra {}, ghidra EXTERNAL stubs {}",
        ghidra_code.len(),
        matched as f64 / ghidra_code.len().max(1) as f64 * 100.0,
        extra.len(),
        ghidra_external,
    );
    println!(
        "  names: {name_match}/{matched} ({:.2}%), namespaces: {ns_match}/{matched} ({:.2}%)",
        name_match as f64 / matched.max(1) as f64 * 100.0,
        ns_match as f64 / matched.max(1) as f64 * 100.0,
    );

    let g_imports: BTreeSet<&str> = baseline
        .imports
        .iter()
        .map(|i| i.original.as_deref().unwrap_or(&i.name))
        .collect();
    let n_imports: BTreeSet<&str> = native
        .imports
        .iter()
        .map(|i| i.original.as_deref().unwrap_or(&i.name))
        .collect();
    let imp_matched = g_imports.intersection(&n_imports).count();
    let g_libs: Vec<&str> = baseline
        .imports
        .libraries()
        .iter()
        .map(|l| l.name.as_str())
        .collect();
    let n_libs: Vec<&str> = native
        .imports
        .libraries()
        .iter()
        .map(|l| l.name.as_str())
        .collect();
    println!(
        "  imports: matched {imp_matched}/{} (extra {}), libraries match={}",
        g_imports.len(),
        n_imports.difference(&g_imports).count(),
        g_libs == n_libs,
    );
    if g_libs != n_libs {
        println!("    native libs: {n_libs:?}");
        println!("    ghidra libs: {g_libs:?}");
    }
    if !missing.is_empty() {
        println!("  sample missing functions ({} total):", missing.len());
        for (addr, name, size) in missing.iter().take(10) {
            println!("    {:#x} {name} (size={size})", addr.0);
        }
    }
    if !extra.is_empty() {
        println!("  sample extra functions ({} total):", extra.len());
        for (addr, f) in extra.iter().take(10) {
            println!("    {:#x} {} (size={})", addr.0, f.name, f.size);
        }
    }
    if !name_diffs.is_empty() {
        println!("  sample name diffs:");
        for diff in &name_diffs {
            println!("{diff}");
        }
    }
    ExitCode::SUCCESS
}
