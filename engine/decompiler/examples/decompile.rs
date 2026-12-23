//! Decompiles every function of an ELF and prints how long that took, as one line of JSON.
//!
//! usage: decompile <elf> [<file for the C>]

use std::{
    env,
    error::Error,
    fs::File,
    io::{BufWriter, Write as _},
    thread,
    time::Instant,
};

use reve_decompiler::{Engine, EngineConfig, OpenedProgram};
use reve_model::{Decompilation, EngineSession as _};

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = env::args_os().skip(1);
    let elf = args
        .next()
        .ok_or("usage: decompile <elf> [<file for the C>]")?;
    let not_built = "the decompiler worker is not built here";
    let engine = Engine::new(EngineConfig {
        worker_bin: option_env!("REVE_SLEIGH_WORKER").ok_or(not_built)?.into(),
        sleigh_home: option_env!("REVE_SLEIGH_HOME").ok_or(not_built)?.into(),
        edits_dir: None,
        workers: thread::available_parallelism()?.get().min(8),
    });

    let started = Instant::now();
    let OpenedProgram {
        mut program,
        mut session,
    } = engine.open(elf)?;
    let analyzed = started.elapsed();
    let mut updates = session.updates().ok_or("nothing to decompile")?;
    let mut first = None;
    while let Some(batch) = updates.next_update() {
        first.get_or_insert_with(|| started.elapsed());
        program.fill(batch);
    }
    let decompiled = started.elapsed();

    let mut c = args
        .next()
        .map(File::create)
        .transpose()?
        .map(BufWriter::new);
    let (mut succeeded, mut failed) = (0, 0);
    for function in &program.functions {
        match &function.decompilation {
            Some(Decompilation::Succeeded { lines, .. }) => {
                succeeded += 1;
                if let Some(c) = &mut c {
                    writeln!(c, "// {:08x} {}", function.entry.0, function.name)?;
                    for line in lines {
                        for token in &line.tokens {
                            write!(c, "{}", token.text)?;
                        }
                        writeln!(c)?;
                    }
                }
            }
            Some(Decompilation::Failed(why)) => {
                failed += 1;
                eprintln!("{:08x} {}: {why}", function.entry.0, function.name);
            }
            None => {}
        }
    }
    println!(
        r#"{{"functions": {}, "analyzed": {:.2}, "first": {:.2}, "decompiled": {:.2}, "succeeded": {succeeded}, "failed": {failed}}}"#,
        program.functions.len(),
        analyzed.as_secs_f64(),
        first.unwrap_or(analyzed).as_secs_f64(),
        decompiled.as_secs_f64(),
    );
    Ok(())
}
