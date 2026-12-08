//! Native Rust ELF loader, `.eh_frame` function discovery, PLT/import resolution, in-process
//! C++/Rust demangler, and parallel x86-64 disassembler targeting Linux ELF x86-64 with 1-1
//! Ghidra model parity.

pub mod constprop;
pub mod demangle;
pub mod disasm;
pub mod eh_frame;
pub mod elf;
pub mod signatures;
pub mod start;
pub mod strings;
pub mod switch;

pub use disasm::disassemble_elf;
pub use elf::{ElfError, LoadedElf, MemorySegment, PltThunk, Section, SymbolInfo};

use std::path::Path;

use reve_model::Program;

/// Load and parse a Linux ELF x86-64 binary from disk.
pub fn load_elf(path: impl AsRef<Path>) -> Result<LoadedElf, ElfError> {
    LoadedElf::from_path(path.as_ref())
}

/// Load and disassemble a Linux ELF x86-64 binary into a complete `reve_model::Program`.
pub fn analyze_elf(path: impl AsRef<Path>) -> Result<Program, ElfError> {
    let elf = load_elf(path)?;
    Ok(disassemble_elf(&elf))
}
