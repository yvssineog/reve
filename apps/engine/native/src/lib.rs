//! Native Rust ELF loader, `.eh_frame` function discovery, PLT/import resolution, and in-process
//! C++/Rust demangler targeting Linux ELF x86-64 with 1-1 Ghidra model parity.

pub mod demangle;
pub mod eh_frame;
pub mod elf;
pub mod start;

pub use elf::{ElfError, LoadedElf, MemorySegment, PltThunk, Section, SymbolInfo};

use std::path::Path;

/// Load and parse a Linux ELF x86-64 binary from disk.
pub fn load_elf(path: impl AsRef<Path>) -> Result<LoadedElf, ElfError> {
    LoadedElf::from_path(path.as_ref())
}
