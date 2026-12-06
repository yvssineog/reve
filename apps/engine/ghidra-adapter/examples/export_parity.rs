//! Whether a candidate export holds an analysis Ghidra alone produces, decoded the way rêve
//! decodes it.
//!
//! ```sh
//! cargo run -p reve-ghidra-adapter --example export_parity -- CANDIDATE.pb BASELINE.pb...
//! ```
//!
//! Each baseline is the export of a Ghidra-only run of the same binary. Ghidra's analysis isn't
//! fully deterministic: across runs, a few functions get a different prototype, so their
//! decompilation differs. A candidate function therefore passes when it equals that function in
//! any baseline; everything else must match exactly. Prints each difference from the first
//! baseline holding the function, and exits 1 when there is one, 2 when an export can't be read.

use std::{collections::BTreeMap, fmt::Debug, process::ExitCode};

use reve_ghidra_adapter::export::read_export;
use reve_model::{Address, Function, Program};

const SHOWN: usize = 40;

fn main() -> ExitCode {
    let paths: Vec<String> = std::env::args().skip(1).collect();
    let [candidate, baselines @ ..] = paths.as_slice() else {
        return usage();
    };
    if baselines.is_empty() {
        return usage();
    }
    let read = |path: &String| {
        read_export(path).map_err(|error| eprintln!("export_parity: {path}: {error}"))
    };
    let (Ok(candidate), Ok(baselines)) = (
        read(candidate),
        baselines.iter().map(read).collect::<Result<Vec<_>, _>>(),
    ) else {
        return ExitCode::from(2);
    };
    let found = differences(&baselines, &candidate);
    for difference in found.iter().take(SHOWN) {
        println!("{difference}");
    }
    if found.is_empty() {
        println!("same: {} functions", candidate.functions.len());
        ExitCode::SUCCESS
    } else {
        println!(
            "{} differences ({} shown)",
            found.len(),
            found.len().min(SHOWN)
        );
        ExitCode::FAILURE
    }
}

fn usage() -> ExitCode {
    eprintln!("usage: export_parity CANDIDATE.pb BASELINE.pb...");
    ExitCode::from(2)
}

fn differences(baselines: &[Program], candidate: &Program) -> Vec<String> {
    let mut found = Vec::new();
    let first = &baselines[0];
    let program = || "program".to_string();
    compare(&mut found, &program, "name", &first.name, &candidate.name);
    compare(
        &mut found,
        &program,
        "format",
        &first.format,
        &candidate.format,
    );
    compare(
        &mut found,
        &program,
        "architecture",
        &first.architecture,
        &candidate.architecture,
    );
    compare(
        &mut found,
        &program,
        "address_size_bits",
        &first.address_size_bits,
        &candidate.address_size_bits,
    );
    compare(
        &mut found,
        &program,
        "bookmarks",
        &first.bookmarks,
        &candidate.bookmarks,
    );

    let indexes: Vec<_> = baselines.iter().map(index).collect();
    let candidates = index(candidate);
    for (entry, function) in &candidates {
        let variants: Vec<&Function> = indexes
            .iter()
            .filter_map(|index| index.get(entry).copied())
            .collect();
        match variants.first() {
            None => found.push(format!(
                "{:#x} {}: function: missing != present",
                entry.0, function.name
            )),
            Some(_) if variants.contains(function) => {}
            Some(baseline) => function_differences(&mut found, baseline, function),
        }
    }
    for (entry, function) in &indexes[0] {
        if !candidates.contains_key(entry) && indexes.iter().all(|index| index.contains_key(entry))
        {
            found.push(format!(
                "{:#x} {}: function: present != missing",
                entry.0, function.name
            ));
        }
    }
    let entries = |program: &Program| {
        program
            .functions
            .iter()
            .map(|f| f.entry)
            .collect::<Vec<_>>()
    };
    if found.is_empty()
        && !baselines
            .iter()
            .any(|baseline| entries(baseline) == entries(candidate))
    {
        found.push("program: function order differs".to_string());
    }
    found
}

fn index(program: &Program) -> BTreeMap<Address, &Function> {
    program
        .functions
        .iter()
        .map(|function| (function.entry, function))
        .collect()
}

fn function_differences(found: &mut Vec<String>, a: &Function, b: &Function) {
    let place = || format!("{:#x} {}", a.entry.0, a.name);
    compare(found, &place, "name", &a.name, &b.name);
    compare(found, &place, "size", &a.size, &b.size);
    compare(
        found,
        &place,
        "instruction count",
        &a.instructions.len(),
        &b.instructions.len(),
    );
    for (x, y) in a.instructions.iter().zip(&b.instructions) {
        let place = || format!("{:#x} {} instruction {:#x}", a.entry.0, a.name, x.address.0);
        compare(found, &place, "instruction", x, y);
    }
    let (Some(x), Some(y)) = (&a.decompilation, &b.decompilation) else {
        compare(
            found,
            &place,
            "decompilation",
            &a.decompilation.is_some(),
            &b.decompilation.is_some(),
        );
        return;
    };
    compare(found, &place, "decompilation status", &x.status, &y.status);
    compare(
        found,
        &place,
        "error message",
        &x.error_message,
        &y.error_message,
    );
    compare(found, &place, "signature", &x.signature, &y.signature);
    compare(found, &place, "c code", &x.c_code, &y.c_code);
    compare(found, &place, "line count", &x.lines.len(), &y.lines.len());
    for (index, (p, q)) in x.lines.iter().zip(&y.lines).enumerate() {
        let place = || format!("{:#x} {} line {}", a.entry.0, a.name, index + 1);
        compare(found, &place, "line", p, q);
    }
}

fn compare(
    found: &mut Vec<String>,
    place: &dyn Fn() -> String,
    field: &str,
    a: &dyn Debug,
    b: &dyn Debug,
) {
    let (a, b) = (format!("{a:?}"), format!("{b:?}"));
    if a != b {
        found.push(format!(
            "{}: {field}: {} != {}",
            place(),
            clip(&a),
            clip(&b)
        ));
    }
}

fn clip(text: &str) -> String {
    const LIMIT: usize = 300;
    match text.char_indices().nth(LIMIT) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text.to_string(),
    }
}
