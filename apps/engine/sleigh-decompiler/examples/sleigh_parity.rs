//! Benchmark end-to-end ZERO-JVM native ELF load + Rust analysis + parallel C++ Sleigh
//! decompilation and score decompilation parity against a Ghidra `.pb` baseline.
//!
//! ```sh
//! cargo run --release -p reve-sleigh-decompiler --example sleigh_parity -- BINARY BASELINE.pb
//! ```

use std::{collections::BTreeMap, process::ExitCode, time::Instant};

use reve_ghidra_adapter::export::read_export;
use reve_model::{Address, DecompilationStatus, EngineSession as _, ProgramUpdate};
use reve_sleigh_decompiler::SleighEngine;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [binary, baseline_path] = args.as_slice() else {
        eprintln!("usage: sleigh_parity BINARY BASELINE.pb");
        return ExitCode::from(2);
    };

    let Some(engine) = SleighEngine::discover() else {
        eprintln!("sleigh_parity: native reve-decompile-worker or SLEIGH specs not found");
        return ExitCode::FAILURE;
    };

    let t0 = Instant::now();
    let opened = match engine.open(binary) {
        Ok(o) => o,
        Err(err) => {
            eprintln!("sleigh_parity: {err}");
            return ExitCode::FAILURE;
        }
    };
    let t_listing = t0.elapsed();

    let mut program = opened.program;
    let mut session = opened.session;
    let mut t_first_decomp = None;

    if let Some(mut stream) = session.updates() {
        while let Some(update) = stream.next_update() {
            match update {
                ProgramUpdate::Program(next) => program = *next,
                ProgramUpdate::Decompiled(batch) => {
                    if t_first_decomp.is_none() && !batch.is_empty() {
                        t_first_decomp = Some(t0.elapsed());
                    }
                    program.fill(batch);
                }
            }
        }
    }
    let t_total = t0.elapsed();
    let _ = Box::new(session).close();

    let baseline = match read_export(baseline_path) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("sleigh_parity: {err}");
            return ExitCode::from(2);
        }
    };

    let ghidra_map: BTreeMap<Address, _> = baseline
        .functions
        .iter()
        .filter(|f| !f.instructions.is_empty())
        .map(|f| (f.entry, f))
        .collect();
    let native_map: BTreeMap<Address, _> = program.functions.iter().map(|f| (f.entry, f)).collect();

    let mut g_ok = 0usize;
    let mut n_ok = 0usize;
    let mut both_ok = 0usize;
    let mut exact_c = 0usize;
    let mut high_token_overlap = 0usize;
    let mut total_line_ratio = 0.0f64;
    let mut sample_main: Option<(String, String)> = None;

    for (&entry, gf) in &ghidra_map {
        let g_succeeded = gf
            .decompilation
            .as_ref()
            .is_some_and(|d| d.status == DecompilationStatus::Succeeded);
        if g_succeeded {
            g_ok += 1;
        }
        let Some(nf) = native_map.get(&entry) else {
            continue;
        };
        let n_succeeded = nf
            .decompilation
            .as_ref()
            .is_some_and(|d| d.status == DecompilationStatus::Succeeded);
        if n_succeeded {
            n_ok += 1;
        }
        if g_succeeded && n_succeeded {
            both_ok += 1;
            let gd = gf.decompilation.as_ref().unwrap();
            let nd = nf.decompilation.as_ref().unwrap();
            if nd.c_code.trim() == gd.c_code.trim() {
                exact_c += 1;
            }
            let gl = gd.lines.len().max(1) as f64;
            let nl = nd.lines.len().max(1) as f64;
            let ratio = gl.min(nl) / gl.max(nl);
            total_line_ratio += ratio;
            if ratio >= 0.7 {
                high_token_overlap += 1;
            }
            if gf.name == "main" {
                sample_main = Some((nd.c_code.clone(), gd.c_code.clone()));
            }
        }
    }

    println!(
        "{}: total {:.2} s (listing {:.1} ms, first decomp {:.1} ms, {} workers)",
        program.name,
        t_total.as_secs_f64(),
        t_listing.as_secs_f64() * 1000.0,
        t_first_decomp.map_or(0.0, |d| d.as_secs_f64() * 1000.0),
        engine.config().workers,
    );
    println!(
        "  decompiled OK: native {n_ok}/{g_ok} ({:.2}%), both OK {both_ok}, exact C {exact_c}/{both_ok} ({:.2}%), avg line-count similarity {:.1}% (70%+ match: {high_token_overlap}/{both_ok})",
        n_ok as f64 / g_ok.max(1) as f64 * 100.0,
        exact_c as f64 / both_ok.max(1) as f64 * 100.0,
        total_line_ratio / both_ok.max(1) as f64 * 100.0,
    );
    if let Some((nc, gc)) = sample_main {
        println!("  sample `main` first 8 lines (native):");
        for line in nc.lines().take(8) {
            println!("    {line}");
        }
        println!("  sample `main` first 8 lines (ghidra):");
        for line in gc.lines().take(8) {
            println!("    {line}");
        }
    }
    ExitCode::SUCCESS
}
