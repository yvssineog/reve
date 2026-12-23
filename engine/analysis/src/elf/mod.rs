pub(crate) mod debug_info;
pub(crate) mod eh_frame;
pub(crate) mod go_functions;
mod loader;
pub(crate) mod plt;

use std::{collections::BTreeMap, error::Error, fmt, io, path::Path};

use reve_model::{Address, Imports};

use crate::symbols::DemangledSymbol;

use self::loader::ElfLoader;
pub(crate) use self::{debug_info::Declaration, eh_frame::FdeRange, go_functions::GoFunction};

pub(crate) const PIE_BASE: u64 = 0x0010_0000;
pub(crate) const X86_64_ARCH_ID: &str = "x86:LE:64:default";

#[derive(Debug)]
pub enum ElfError {
    Io(io::Error),
    Parse(String),
    Unsupported(String),
}

impl fmt::Display for ElfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "could not read ELF: {err}"),
            Self::Parse(msg) => write!(f, "invalid ELF: {msg}"),
            Self::Unsupported(msg) => write!(f, "unsupported ELF: {msg}"),
        }
    }
}

impl Error for ElfError {}

impl From<io::Error> for ElfError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

#[derive(Clone, Debug)]
pub struct MemorySegment {
    pub vaddr: u64,
    pub mem_size: u64,
    pub data: Vec<u8>,
    pub read: bool,
    pub write: bool,
    pub exec: bool,
}

impl MemorySegment {
    pub fn end(&self) -> u64 {
        self.vaddr.saturating_add(self.mem_size)
    }

    pub fn contains(&self, addr: u64) -> bool {
        addr >= self.vaddr && addr < self.end()
    }

    pub fn slice(&self, addr: u64, len: usize) -> Option<&[u8]> {
        let offset = usize::try_from(addr.checked_sub(self.vaddr)?).ok()?;
        let end = offset.checked_add(len)?;
        self.data.get(offset..end)
    }
}

#[derive(Clone, Debug)]
pub struct Section {
    pub name: String,
    pub vaddr: u64,
    pub size: u64,
    pub entsize: u64,
    pub exec: bool,
    pub write: bool,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct Symbol {
    pub address: Address,
    pub size: u64,
    pub raw_name: String,
    pub demangled: Option<DemangledSymbol>,
    pub is_function: bool,
    pub is_dynamic: bool,
}

#[derive(Clone, Debug)]
pub struct PltThunk {
    pub address: Address,
    pub size: u64,
    pub got_slot: Address,
    pub symbol: String,
    pub demangled: Option<DemangledSymbol>,
}

#[derive(Clone, Debug)]
pub(crate) struct DiscoveredFunction {
    pub entry: Address,
    pub size: u64,
    pub name: String,
    pub raw_name: Option<String>,
    pub namespace: Vec<String>,
    pub demangled: Option<DemangledSymbol>,
    pub is_thunk: bool,
}

/// Parsed Linux ELF64 x86-64 binary image ready for static analysis and decompilation.
#[derive(Clone, Debug, Default)]
pub struct ElfImage {
    pub name: String,
    pub sha256: [u8; 32],
    pub base: u64,
    pub entry_point: Address,
    pub segments: Vec<MemorySegment>,
    pub sections: Vec<Section>,
    pub symbols: Vec<Symbol>,
    pub plt_thunks: Vec<PltThunk>,
    pub got_imports: BTreeMap<Address, String>,
    pub imports: Imports,
    pub(crate) fde_ranges: Vec<FdeRange>,
    pub(crate) landing_pads: Vec<Address>,
    pub(crate) go_functions: Vec<GoFunction>,
    /// What debug information says functions take and return.
    pub(crate) declarations: BTreeMap<Address, Declaration>,
    pub(crate) irelative_targets: Vec<Address>,
}

impl ElfImage {
    pub fn load(path: &Path) -> Result<Self, ElfError> {
        ElfLoader::load_file(path)
    }

    pub fn parse(name: String, bytes: &[u8]) -> Result<Self, ElfError> {
        ElfLoader::parse(name, bytes)
    }

    pub fn read_bytes(&self, addr: u64, len: usize) -> Option<&[u8]> {
        self.segment_at(addr)?.slice(addr, len)
    }

    pub fn read_u64(&self, addr: u64) -> Option<u64> {
        let bytes = self.read_bytes(addr, 8)?;
        Some(u64::from_le_bytes(bytes.try_into().ok()?))
    }

    pub fn segment_at(&self, addr: u64) -> Option<&MemorySegment> {
        let ix = self
            .segments
            .partition_point(|s| s.vaddr <= addr)
            .checked_sub(1)?;
        let seg = &self.segments[ix];
        seg.contains(addr).then_some(seg)
    }

    pub fn section_at(&self, addr: u64) -> Option<&Section> {
        let ix = self
            .sections
            .partition_point(|s| s.vaddr <= addr)
            .checked_sub(1)?;
        let sec = &self.sections[ix];
        (addr >= sec.vaddr && addr < sec.vaddr.saturating_add(sec.size)).then_some(sec)
    }

    pub fn contains(&self, addr: u64) -> bool {
        self.segment_at(addr).is_some()
    }

    /// Prefers `SHF_EXECINSTR` section flags because `.rodata` often shares a `PF_R|PF_X` segment.
    pub fn is_executable(&self, addr: u64) -> bool {
        if !self.sections.is_empty() {
            self.section_at(addr).is_some_and(|sec| sec.exec)
        } else {
            self.segment_at(addr).is_some_and(|seg| seg.exec)
        }
    }

    pub fn is_readable_data(&self, addr: u64) -> bool {
        let Some(seg) = self.segment_at(addr) else {
            return false;
        };
        if !seg.read {
            return false;
        }
        if !self.sections.is_empty() {
            self.section_at(addr).is_some_and(|sec| !sec.exec)
        } else {
            !seg.exec
        }
    }

    pub fn lowest_executable(&self) -> Option<Address> {
        self.segments
            .iter()
            .filter(|s| s.exec && s.mem_size > 0)
            .map(|s| Address(s.vaddr))
            .min()
    }

    pub fn lowest_loaded(&self) -> Option<Address> {
        self.segments
            .iter()
            .filter(|s| s.mem_size > 0)
            .map(|s| Address(s.vaddr))
            .min()
    }

    pub(crate) fn segment_exec(&self, addr: u64) -> bool {
        self.segment_at(addr).is_some_and(|seg| seg.exec)
    }
}

pub(crate) fn default_function_name(entry: Address) -> String {
    format!("FUN_{:08x}", entry.0)
}
