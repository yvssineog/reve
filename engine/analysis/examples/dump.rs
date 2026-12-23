//! Prints a stable text dump of one ELF's analysis, to diff before and after a change:
//! `cargo run -p reve-analysis --example dump -- <elf> > before.txt`

use std::{env, error::Error, fmt::Write as _};

use reve_analysis::BinaryAnalyzer;

fn main() -> Result<(), Box<dyn Error>> {
    let path = env::args().nth(1).ok_or("usage: dump <elf>")?;
    let program = BinaryAnalyzer::analyze_file(path)?;
    let mut out = String::new();

    writeln!(out, "start {:?}", program.start.map(|at| at.0))?;
    for function in &program.functions {
        let signature = function
            .signature
            .as_ref()
            .map(|signature| format!("{}{}", signature.head(), signature.parameter_text()));
        writeln!(
            out,
            "fn {:08x} size={} name={:?} namespace={:?} signature={:?} plate={:?}",
            function.entry.0,
            function.size,
            function.name,
            function.namespace,
            signature,
            function.plate,
        )?;
        for instruction in &function.instructions {
            writeln!(
                out,
                "  {:08x} {:02x?} {} {} comment={:?} strings={:?}",
                instruction.address.0,
                instruction.bytes,
                instruction.mnemonic,
                instruction.operands,
                instruction.comment,
                instruction.strings,
            )?;
        }
    }
    for reference in program.references.iter() {
        writeln!(
            out,
            "ref {:?} operand={} to={:08x} {}",
            reference.from,
            reference.operand,
            reference.to.0,
            reference.kind.name(),
        )?;
    }
    writeln!(out, "imports {:#?}", program.imports.libraries())?;

    print!("{out}");
    Ok(())
}
