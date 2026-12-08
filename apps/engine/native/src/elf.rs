//! Linux ELF x86-64 loader: memory image, sections, symbols, relocations, PLT thunks, `.eh_frame`
//! function discovery, imports, and starting location.

use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet, HashMap},
    error::Error,
    fmt, fs, io,
    path::Path,
};

use object::{
    Architecture, Endianness,
    elf::{
        DT_NEEDED, ET_DYN, PF_R, PF_W, PF_X, PT_DYNAMIC, PT_LOAD, R_X86_64_GLOB_DAT,
        R_X86_64_IRELATIVE, R_X86_64_JUMP_SLOT, R_X86_64_RELATIVE, SHF_ALLOC, SHF_EXECINSTR,
        SHF_WRITE, SHT_DYNSYM, SHT_RELA, SHT_SYMTAB, STT_FUNC, STT_GNU_IFUNC, STT_OBJECT,
    },
    read::elf::{Dyn, ElfFile64, FileHeader, ProgramHeader, Rela, SectionHeader, Sym},
};
use reve_model::{Address, Function, Import, Imports, Library, LibraryEntry, Program, References};
use sha2::{Digest as _, Sha256};

use crate::{
    demangle::{Demangled, demangle_symbol, is_cold_symbol},
    eh_frame::{FdeRange, parse_eh_frame, parse_lsda_landing_pads},
    start::starting_address,
};

/// Base load address Ghidra's `ElfLoader` uses for position-independent (`ET_DYN`) 64-bit ELFs
/// whose lowest `PT_LOAD` segment starts at 0.
pub const PIE_BASE: u64 = 0x0010_0000;

/// Format string Ghidra's `ElfLoader` reports (`ElfLoader.ELF_NAME`).
pub const GHIDRA_ELF_FORMAT: &str = "Executable and Linking Format (ELF)";

/// Language ID Ghidra uses for 64-bit little-endian x86.
pub const GHIDRA_X86_64_ARCH: &str = "x86:LE:64:default";

/// Errors returned while loading an ELF binary.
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

/// One loaded `PT_LOAD` segment mapped in virtual memory.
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

/// One allocated ELF section.
#[derive(Clone, Debug)]
pub struct Section {
    pub name: String,
    pub vaddr: u64,
    pub size: u64,
    pub exec: bool,
    pub write: bool,
    pub data: Vec<u8>,
}

/// A symbol extracted from `.symtab` or `.dynsym`.
#[derive(Clone, Debug)]
pub struct SymbolInfo {
    pub address: Address,
    pub size: u64,
    pub raw_name: String,
    pub demangled: Option<Demangled>,
    pub is_function: bool,
    pub is_dynamic: bool,
    pub is_external: bool,
}

/// A resolved PLT thunk jumping through a GOT slot to an imported dynamic symbol.
#[derive(Clone, Debug)]
pub struct PltThunk {
    pub address: Address,
    pub size: u64,
    pub got_slot: Address,
    pub symbol: String,
    pub demangled: Option<Demangled>,
}

/// A discovered function entry point prior to full disassembly.
#[derive(Clone, Debug)]
pub struct DiscoveredFunction {
    pub entry: Address,
    pub size: u64,
    pub name: String,
    pub raw_name: Option<String>,
    pub namespace: Vec<String>,
    pub demangled: Option<Demangled>,
    pub is_thunk: bool,
}

/// Parsed Linux ELF x86-64 image with symbols, `.eh_frame` ranges, PLT thunks, and imports.
#[derive(Clone, Debug)]
pub struct LoadedElf {
    pub name: String,
    pub sha256: [u8; 32],
    pub base: u64,
    pub entry_point: Address,
    pub segments: Vec<MemorySegment>,
    pub sections: Vec<Section>,
    pub needed_libraries: Vec<String>,
    pub symbols: Vec<SymbolInfo>,
    pub fde_ranges: Vec<FdeRange>,
    pub landing_pads: Vec<Address>,
    pub plt_thunks: Vec<PltThunk>,
    pub got_imports: BTreeMap<Address, String>,
    pub functions: Vec<DiscoveredFunction>,
    pub imports: Imports,
    pub start: Option<Address>,
}

impl LoadedElf {
    /// Read and parse an ELF x86-64 binary from `path`.
    pub fn from_path(path: &Path) -> Result<Self, ElfError> {
        let bytes = fs::read(path)?;
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());
        Self::parse(name, &bytes)
    }

    /// Parse raw ELF bytes.
    pub fn parse(name: String, bytes: &[u8]) -> Result<Self, ElfError> {
        let sha256: [u8; 32] = Sha256::digest(bytes).into();
        let elf = ElfFile64::<Endianness>::parse(bytes)
            .map_err(|err| ElfError::Parse(err.to_string()))?;
        let endian = elf.endian();
        if endian != Endianness::Little {
            return Err(ElfError::Unsupported("expected little-endian ELF".into()));
        }
        let header = elf.elf_header();
        if header.e_machine(endian) != object::elf::EM_X86_64 {
            return Err(ElfError::Unsupported(format!(
                "expected x86-64 ELF, got architecture {:?}",
                Architecture::Unknown
            )));
        }

        let is_pie = header.e_type(endian) == ET_DYN;
        let program_headers = header
            .program_headers(endian, bytes)
            .map_err(|err| ElfError::Parse(err.to_string()))?;

        let min_vaddr = program_headers
            .iter()
            .filter(|ph| ph.p_type(endian) == PT_LOAD)
            .map(|ph| ph.p_vaddr(endian))
            .min()
            .unwrap_or(0);
        let base = if is_pie && min_vaddr == 0 {
            PIE_BASE
        } else {
            0
        };
        let entry_point = Address(header.e_entry(endian).wrapping_add(base));

        // 1. Load PT_LOAD segments into virtual memory map.
        let mut segments = Vec::new();
        for ph in program_headers {
            if ph.p_type(endian) != PT_LOAD {
                continue;
            }
            let vaddr = ph.p_vaddr(endian).wrapping_add(base);
            let mem_size = ph.p_memsz(endian);
            let file_bytes = ph
                .data(endian, bytes)
                .map_err(|()| ElfError::Parse("segment data out of bounds".into()))?;
            let flags = ph.p_flags(endian);
            segments.push(MemorySegment {
                vaddr,
                mem_size,
                data: file_bytes.to_vec(),
                read: flags & PF_R != 0,
                write: flags & PF_W != 0,
                exec: flags & PF_X != 0,
            });
        }
        segments.sort_unstable_by_key(|seg| seg.vaddr);

        // 2. Parse sections and collect `.eh_frame`, `.symtab`, `.dynsym`, `.rela.*`, `.dynamic`.
        let section_table = header
            .sections(endian, bytes)
            .map_err(|err| ElfError::Parse(err.to_string()))?;
        let mut sections = Vec::new();
        let mut eh_frame_info: Option<(&[u8], u64)> = None;
        let mut text_vaddr: Option<u64> = None;

        for sh in section_table.iter() {
            let sname = section_table
                .section_name(endian, sh)
                .ok()
                .and_then(|raw| std::str::from_utf8(raw).ok())
                .unwrap_or("")
                .to_owned();
            let flags = sh.sh_flags(endian);
            let alloc = flags & u64::from(SHF_ALLOC) != 0;
            let raw_vaddr = sh.sh_addr(endian);
            let vaddr = if alloc {
                raw_vaddr.wrapping_add(base)
            } else {
                0
            };
            let size = sh.sh_size(endian);
            let data = sh.data(endian, bytes).unwrap_or(&[]);

            if sname == ".text" && alloc {
                text_vaddr = Some(vaddr);
            }
            if sname == ".eh_frame" && alloc && !data.is_empty() {
                eh_frame_info = Some((data, vaddr));
            }
            if alloc && size > 0 {
                sections.push(Section {
                    name: sname,
                    vaddr,
                    size,
                    exec: flags & u64::from(SHF_EXECINSTR) != 0,
                    write: flags & u64::from(SHF_WRITE) != 0,
                    data: data.to_vec(),
                });
            }
        }
        sections.sort_unstable_by_key(|sec| sec.vaddr);

        // 3. Collect DT_NEEDED library names.
        let needed_libraries =
            parse_needed_libraries(program_headers, &section_table, bytes, endian);

        // 4. Parse `.symtab` and `.dynsym`.
        let mut symbols = Vec::new();
        let mut dynsym_names: Vec<String> = Vec::new();
        let mut external_symbols: Vec<(String, bool)> = Vec::new();
        for (sh_idx, sh) in section_table.iter().enumerate() {
            let sh_type = sh.sh_type(endian);
            if sh_type != SHT_SYMTAB && sh_type != SHT_DYNSYM {
                continue;
            }
            let is_dynamic = sh_type == SHT_DYNSYM;
            let Ok(symtab) =
                section_table.symbol_table_by_index(endian, bytes, object::SectionIndex(sh_idx))
            else {
                continue;
            };
            let strings = symtab.strings();
            for sym in symtab.symbols() {
                let raw_name = sym
                    .name(endian, strings)
                    .ok()
                    .and_then(|s| std::str::from_utf8(s).ok())
                    .unwrap_or("")
                    .to_owned();
                if is_dynamic {
                    dynsym_names.push(raw_name.clone());
                }
                if raw_name.is_empty() {
                    continue;
                }
                let st_type = sym.st_type();
                let st_shndx = sym.st_shndx(endian);
                let is_function = st_type == STT_FUNC || st_type == STT_GNU_IFUNC;
                let is_undef = st_shndx == object::elf::SHN_UNDEF;
                if is_dynamic && is_undef {
                    external_symbols.push((raw_name.clone(), is_function || st_type == 0));
                }
                if is_undef {
                    continue;
                }
                let value = sym.st_value(endian);
                if value == 0 && !is_pie {
                    continue;
                }
                let address = Address(value.wrapping_add(base));
                let size = sym.st_size(endian);
                let demangled = if is_function || st_type == STT_OBJECT {
                    demangle_symbol(&raw_name)
                } else {
                    None
                };
                symbols.push(SymbolInfo {
                    address,
                    size,
                    raw_name,
                    demangled,
                    is_function,
                    is_dynamic,
                    is_external: false,
                });
            }
        }

        // 5. Parse `.rela.plt` / `.rela.dyn` to map GOT slots -> imported symbol names and
        // collect IRELATIVE / RELATIVE function pointers.
        let mut got_imports: BTreeMap<Address, String> = BTreeMap::new();
        let mut irelative_targets: Vec<Address> = Vec::new();
        for sh in section_table.iter() {
            if sh.sh_type(endian) != SHT_RELA {
                continue;
            }
            let Ok(Some((relas, _))) = sh.rela(endian, bytes) else {
                continue;
            };
            for rela in relas {
                let r_type = rela.r_type(endian, false);
                let offset = rela.r_offset(endian).wrapping_add(base);
                let sym_idx = rela.r_sym(endian, false) as usize;
                match r_type {
                    R_X86_64_JUMP_SLOT | R_X86_64_GLOB_DAT => {
                        if let Some(sym_name) = dynsym_names.get(sym_idx)
                            && !sym_name.is_empty()
                        {
                            got_imports.insert(Address(offset), sym_name.clone());
                        }
                    }
                    R_X86_64_IRELATIVE => {
                        let target = (rela.r_addend(endian) as u64).wrapping_add(base);
                        irelative_targets.push(Address(target));
                    }
                    R_X86_64_RELATIVE => {}
                    _ => {}
                }
            }
        }

        // 6. Parse `.eh_frame` FDEs and `.gcc_except_table` LSDA landing pads via `gimli`.
        let fde_ranges = match eh_frame_info {
            Some((eh_bytes, eh_vaddr)) => parse_eh_frame(eh_bytes, eh_vaddr, text_vaddr),
            None => Vec::new(),
        };
        let landing_pads = parse_lsda_landing_pads(&fde_ranges, |addr| {
            let ix = segments
                .partition_point(|s| s.vaddr <= addr)
                .checked_sub(1)?;
            let seg = &segments[ix];
            let off = usize::try_from(addr.checked_sub(seg.vaddr)?).ok()?;
            seg.data.get(off..)
        });

        // 7. Resolve PLT thunks from `.plt`, `.plt.sec`, `.plt.got`.
        let plt_thunks = discover_plt_thunks(&sections, &got_imports);

        // 8. Discover and merge all functions (symbols + `.eh_frame` + PLT + entry + init/fini).
        // `.gcc_except_table` landing pads are retained on `LoadedElf::landing_pads` as disassembly
        // seeds rather than blindly promoted to functions before CFG recovery.
        let functions = discover_functions(
            &segments,
            &sections,
            &symbols,
            &fde_ranges,
            &plt_thunks,
            &irelative_targets,
            entry_point,
            base,
        );

        // 9. Build Ghidra-compatible Imports tree (`<EXTERNAL>` + `DT_NEEDED` libraries).
        let imports = build_imports(&external_symbols, &plt_thunks, &needed_libraries);

        // 10. Compute Ghidra's starting location.
        let lowest_exec = segments
            .iter()
            .filter(|s| s.exec && s.mem_size > 0)
            .map(|s| Address(s.vaddr))
            .min();
        let lowest_loaded = segments
            .iter()
            .filter(|s| s.mem_size > 0)
            .map(|s| Address(s.vaddr))
            .min();
        let mut global_names: Vec<(&str, Address)> = Vec::new();
        for f in &functions {
            if f.namespace.is_empty() {
                global_names.push((f.name.as_str(), f.entry));
            }
        }
        for sym in &symbols {
            if sym
                .demangled
                .as_ref()
                .is_none_or(|d| d.namespace.is_empty())
            {
                global_names.push((sym.raw_name.as_str(), sym.address));
            }
        }
        global_names.push(("entry", entry_point));
        let start = starting_address(global_names, lowest_exec, lowest_loaded);

        Ok(Self {
            name,
            sha256,
            base,
            entry_point,
            segments,
            sections,
            needed_libraries,
            symbols,
            fde_ranges,
            landing_pads,
            plt_thunks,
            got_imports,
            functions,
            imports,
            start,
        })
    }

    /// Read `len` initialized bytes at virtual address `addr`.
    pub fn read_bytes(&self, addr: u64, len: usize) -> Option<&[u8]> {
        let seg = self.segment_at(addr)?;
        seg.slice(addr, len)
    }

    /// Read a little-endian `u64` at virtual address `addr`.
    pub fn read_u64(&self, addr: u64) -> Option<u64> {
        let bytes = self.read_bytes(addr, 8)?;
        Some(u64::from_le_bytes(bytes.try_into().ok()?))
    }

    /// Find the `PT_LOAD` segment containing `addr`.
    pub fn segment_at(&self, addr: u64) -> Option<&MemorySegment> {
        let ix = self
            .segments
            .partition_point(|s| s.vaddr <= addr)
            .checked_sub(1)?;
        let seg = &self.segments[ix];
        seg.contains(addr).then_some(seg)
    }

    /// Find the allocated ELF section containing `addr`.
    pub fn section_at(&self, addr: u64) -> Option<&Section> {
        let ix = self
            .sections
            .partition_point(|s| s.vaddr <= addr)
            .checked_sub(1)?;
        let sec = &self.sections[ix];
        (addr >= sec.vaddr && addr < sec.vaddr.saturating_add(sec.size)).then_some(sec)
    }

    /// Whether `addr` lies in any loaded `PT_LOAD` segment.
    pub fn contains(&self, addr: u64) -> bool {
        self.segment_at(addr).is_some()
    }

    /// Whether `addr` lies in executable code (preferring `SHF_EXECINSTR` section headers over
    /// `PT_LOAD` segment flags because `.rodata` frequently shares the `PF_R|PF_X` segment).
    pub fn is_executable(&self, addr: u64) -> bool {
        if !self.sections.is_empty() {
            self.section_at(addr).is_some_and(|sec| sec.exec)
        } else {
            self.segment_at(addr).is_some_and(|seg| seg.exec)
        }
    }

    /// Whether `addr` lies in readable non-executable data memory (e.g., `.rodata`, `.data`).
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

    /// Find a section by name.
    pub fn section(&self, name: &str) -> Option<&Section> {
        self.sections.iter().find(|sec| sec.name == name)
    }

    /// Convert the ELF loader result (prior to disassembly) into a skeleton `reve_model::Program`.
    pub fn to_skeleton_program(&self) -> Program {
        let functions = self
            .functions
            .iter()
            .map(|f| Function {
                name: f.name.clone(),
                namespace: f.namespace.clone(),
                entry: f.entry,
                size: f.size,
                instructions: Vec::new(),
                plate: None,
                signature: None,
                decompilation: None,
            })
            .collect();
        Program {
            name: self.name.clone(),
            format: GHIDRA_ELF_FORMAT.into(),
            architecture: GHIDRA_X86_64_ARCH.into(),
            address_size_bits: 64,
            functions,
            bookmarks: Vec::new(),
            references: References::default(),
            imports: self.imports.clone(),
            start: self.start,
            sha256: self.sha256,
        }
    }
}

fn parse_needed_libraries(
    program_headers: &[object::elf::ProgramHeader64<Endianness>],
    section_table: &object::read::elf::SectionTable<'_, object::elf::FileHeader64<Endianness>>,
    bytes: &[u8],
    endian: Endianness,
) -> Vec<String> {
    let mut dynstr: Option<&[u8]> = None;
    for sh in section_table.iter() {
        let name = section_table
            .section_name(endian, sh)
            .ok()
            .and_then(|s| std::str::from_utf8(s).ok());
        if name == Some(".dynstr") {
            dynstr = sh.data(endian, bytes).ok();
            break;
        }
    }
    let Some(dynstr) = dynstr else {
        return Vec::new();
    };
    let mut needed = Vec::new();
    for ph in program_headers {
        if ph.p_type(endian) != PT_DYNAMIC {
            continue;
        }
        let Ok(Some(entries)) = ph.dynamic(endian, bytes) else {
            continue;
        };
        for entry in entries {
            if entry.d_tag(endian) == u64::from(DT_NEEDED) {
                let offset = entry.d_val(endian) as usize;
                if let Some(rest) = dynstr.get(offset..)
                    && let Some(end) = rest.iter().position(|&b| b == 0)
                    && let Ok(lib) = std::str::from_utf8(&rest[..end])
                    && !lib.is_empty()
                {
                    needed.push(lib.to_owned());
                }
            }
        }
    }
    needed
}

/// Scan `.plt`, `.plt.sec`, and `.plt.got` for x86-64 indirect GOT jumps (`FF 25 <rel32>`),
/// matching each entry to its `R_X86_64_JUMP_SLOT` or `R_X86_64_GLOB_DAT` dynamic symbol.
fn discover_plt_thunks(
    sections: &[Section],
    got_imports: &BTreeMap<Address, String>,
) -> Vec<PltThunk> {
    let mut thunks = Vec::new();
    let mut seen = BTreeSet::new();
    for section in sections {
        if !matches!(section.name.as_str(), ".plt" | ".plt.sec" | ".plt.got") {
            continue;
        }
        let data = &section.data;
        let stride = if section.name == ".plt.got" { 8 } else { 16 };
        let mut offset = 0usize;
        while offset < data.len() {
            let chunk_end = (offset + stride).min(data.len());
            let chunk = &data[offset..chunk_end];
            if let Some(got_target) = find_rip_jmp_target(section.vaddr + offset as u64, chunk)
                && let Some(symbol) = got_imports.get(&Address(got_target))
            {
                let addr = Address(section.vaddr + offset as u64);
                if seen.insert(addr) {
                    thunks.push(PltThunk {
                        address: addr,
                        size: (chunk_end - offset) as u64,
                        got_slot: Address(got_target),
                        symbol: symbol.clone(),
                        demangled: demangle_symbol(symbol),
                    });
                }
            }
            offset += stride;
        }
    }
    thunks.sort_unstable_by_key(|thunk| thunk.address);
    thunks
}

/// Match `[endbr64]? [bnd]? FF 25 <disp32>` inside one PLT stub and return `rip + disp32`.
fn find_rip_jmp_target(stub_vaddr: u64, bytes: &[u8]) -> Option<u64> {
    let mut i = 0;
    // Optional `endbr64` (F3 0F 1E FA)
    if bytes.get(i..i + 4) == Some(&[0xf3, 0x0f, 0x1e, 0xfa]) {
        i += 4;
    }
    // Optional `bnd` prefix (F2)
    if bytes.get(i) == Some(&0xf2) {
        i += 1;
    }
    if bytes.get(i..i + 2) != Some(&[0xff, 0x25]) {
        return None;
    }
    let disp_bytes: [u8; 4] = bytes.get(i + 2..i + 6)?.try_into().ok()?;
    let disp = i32::from_le_bytes(disp_bytes) as i64;
    let next_rip = stub_vaddr + (i + 6) as u64;
    Some(next_rip.wrapping_add_signed(disp))
}

#[allow(clippy::too_many_arguments)]
fn discover_functions(
    segments: &[MemorySegment],
    sections: &[Section],
    symbols: &[SymbolInfo],
    fde_ranges: &[FdeRange],
    plt_thunks: &[PltThunk],
    irelative_targets: &[Address],
    entry_point: Address,
    base: u64,
) -> Vec<DiscoveredFunction> {
    let is_exec = |addr: u64| {
        let Some(ix) = segments.partition_point(|s| s.vaddr <= addr).checked_sub(1) else {
            return false;
        };
        let seg = &segments[ix];
        seg.contains(addr) && seg.exec
    };

    let mut by_entry: BTreeMap<Address, DiscoveredFunction> = BTreeMap::new();

    // 1. PLT thunks first: in Ghidra, a thunk to an external import joins the `<EXTERNAL>`
    // namespace ahead of any demangled C++ namespace.
    for thunk in plt_thunks {
        let (mut namespace, name, raw_name) = match &thunk.demangled {
            Some(d) => (
                d.namespace.clone(),
                d.name.clone(),
                Some(thunk.symbol.clone()),
            ),
            None => (Vec::new(), thunk.symbol.clone(), None),
        };
        namespace.insert(0, "<EXTERNAL>".into());
        by_entry.insert(
            thunk.address,
            DiscoveredFunction {
                entry: thunk.address,
                size: thunk.size,
                name,
                raw_name,
                namespace,
                demangled: thunk.demangled.clone(),
                is_thunk: true,
            },
        );
    }

    // 2. Defined function symbols from `.symtab` and `.dynsym` (excluding GCC `.cold` fragments,
    // which Ghidra keeps as labels rather than standalone functions).
    let cold_addresses: BTreeSet<Address> = symbols
        .iter()
        .filter(|sym| sym.is_function && is_cold_symbol(&sym.raw_name))
        .map(|sym| sym.address)
        .collect();
    for sym in symbols {
        if !sym.is_function || !is_exec(sym.address.0) || is_cold_symbol(&sym.raw_name) {
            continue;
        }
        let (namespace, name, raw_name) = match &sym.demangled {
            Some(d) => (
                d.namespace.clone(),
                d.name.clone(),
                Some(sym.raw_name.clone()),
            ),
            None => (Vec::new(), sym.raw_name.clone(), None),
        };
        by_entry
            .entry(sym.address)
            .and_modify(|existing| {
                // Prefer non-thunk named symbol with larger/known size, and prefer demangled/local
                // symtab names over generic ones.
                if existing.size == 0 && sym.size > 0 {
                    existing.size = sym.size;
                }
                if existing.name.starts_with("FUN_") && !name.is_empty() {
                    existing.name = name.clone();
                    existing.namespace = namespace.clone();
                    existing.raw_name = raw_name.clone();
                    existing.demangled = sym.demangled.clone();
                }
            })
            .or_insert(DiscoveredFunction {
                entry: sym.address,
                size: sym.size,
                name,
                raw_name,
                namespace,
                demangled: sym.demangled.clone(),
                is_thunk: false,
            });
    }

    // 3. `.eh_frame` FDEs — catches every compiled function even in stripped binaries, and fills
    // sizes for symbols whose `st_size == 0`. Skip cold-fragment FDEs.
    for fde in fde_ranges {
        if !is_exec(fde.start.0) || cold_addresses.contains(&fde.start) {
            continue;
        }
        by_entry
            .entry(fde.start)
            .and_modify(|existing| {
                if existing.size == 0 {
                    existing.size = fde.len;
                }
            })
            .or_insert_with(|| DiscoveredFunction {
                entry: fde.start,
                size: fde.len,
                name: default_function_name(fde.start),
                raw_name: None,
                namespace: Vec::new(),
                demangled: None,
                is_thunk: false,
            });
    }

    // 4. Entry point, `.init`, `.fini`, `.init_array`, `.fini_array`, and IRELATIVE resolvers.
    let mut extra_entries: Vec<(Address, Option<&str>)> = vec![(entry_point, Some("_start"))];
    for sec in sections {
        match sec.name.as_str() {
            ".init" => extra_entries.push((Address(sec.vaddr), Some("_init"))),
            ".fini" => extra_entries.push((Address(sec.vaddr), Some("_fini"))),
            ".init_array" | ".fini_array" => {
                for &chunk in sec.data.as_chunks::<8>().0 {
                    let raw = u64::from_le_bytes(chunk);
                    let ptr = if raw != 0 && raw != u64::MAX {
                        if base != 0 && raw < base {
                            raw.wrapping_add(base)
                        } else {
                            raw
                        }
                    } else {
                        0
                    };
                    if ptr != 0 && is_exec(ptr) {
                        extra_entries.push((Address(ptr), None));
                    }
                }
            }
            _ => {}
        }
    }
    for &target in irelative_targets {
        if is_exec(target.0) {
            extra_entries.push((target, None));
        }
    }

    // Build a quick lookup of non-function labels at exact addresses (e.g. `_start` is often
    // `STT_NOTYPE` in `.symtab`).
    let label_names: HashMap<Address, &SymbolInfo> = symbols
        .iter()
        .filter(|s| !s.is_function && is_exec(s.address.0))
        .map(|s| (s.address, s))
        .collect();

    for (entry, fallback) in extra_entries {
        if !is_exec(entry.0) {
            continue;
        }
        by_entry.entry(entry).or_insert_with(|| {
            if let Some(sym) = label_names.get(&entry) {
                let (namespace, name, raw_name) = match &sym.demangled {
                    Some(d) => (
                        d.namespace.clone(),
                        d.name.clone(),
                        Some(sym.raw_name.clone()),
                    ),
                    None => (Vec::new(), sym.raw_name.clone(), None),
                };
                DiscoveredFunction {
                    entry,
                    size: sym.size,
                    name,
                    raw_name,
                    namespace,
                    demangled: sym.demangled.clone(),
                    is_thunk: false,
                }
            } else {
                DiscoveredFunction {
                    entry,
                    size: 0,
                    name: fallback
                        .map(str::to_owned)
                        .unwrap_or_else(|| default_function_name(entry)),
                    raw_name: None,
                    namespace: Vec::new(),
                    demangled: None,
                    is_thunk: false,
                }
            }
        });
    }

    // Also promote any `STT_NOTYPE` label matching an `.eh_frame` entry (e.g. `_start`, `_init`).
    for func in by_entry.values_mut() {
        if func.name.starts_with("FUN_")
            && let Some(sym) = label_names.get(&func.entry)
        {
            match &sym.demangled {
                Some(d) => {
                    func.namespace = d.namespace.clone();
                    func.name = d.name.clone();
                    func.raw_name = Some(sym.raw_name.clone());
                    func.demangled = Some(d.clone());
                }
                None => {
                    func.name = sym.raw_name.clone();
                }
            }
        }
    }

    by_entry.into_values().collect()
}

pub fn default_function_name(entry: Address) -> String {
    format!("FUN_{:08x}", entry.0)
}

/// Build Ghidra's Imports tree: `<EXTERNAL>` holding nested namespaces and imported symbols in
/// Ghidra's Symbol Tree order, plus `DT_NEEDED` libraries.
fn build_imports(
    external_symbols: &[(String, bool)],
    plt_thunks: &[PltThunk],
    needed_libraries: &[String],
) -> Imports {
    let mut thunks_by_symbol: HashMap<&str, Vec<Address>> = HashMap::new();
    for thunk in plt_thunks {
        thunks_by_symbol
            .entry(thunk.symbol.as_str())
            .or_default()
            .push(thunk.address);
    }

    #[derive(Default)]
    struct Folder {
        namespaces: BTreeMap<String, Folder>,
        imports: Vec<Import>,
    }

    impl Folder {
        fn insert(&mut self, ns: &[String], import: Import) {
            if let Some((head, tail)) = ns.split_first() {
                self.namespaces
                    .entry(head.clone())
                    .or_default()
                    .insert(tail, import);
            } else {
                self.imports.push(import);
            }
        }

        fn into_library(self, name: String) -> Library {
            let mut entries: Vec<LibraryEntry> = Vec::new();
            for (ns_name, sub) in self.namespaces {
                entries.push(LibraryEntry::Namespace(sub.into_library(ns_name)));
            }
            for import in self.imports {
                entries.push(LibraryEntry::Import(import));
            }
            entries.sort_by(|a, b| {
                compare_ghidra_names(&entry_display_name(a), &entry_display_name(b))
            });
            Library { name, entries }
        }
    }

    let mut external = Folder::default();
    let mut seen_raw: BTreeSet<&str> = BTreeSet::new();
    for (raw, _is_func) in external_symbols {
        if !seen_raw.insert(raw.as_str()) {
            continue;
        }
        let mut thunks = thunks_by_symbol.remove(raw.as_str()).unwrap_or_default();
        thunks.sort_unstable();
        thunks.dedup();
        if let Some(d) = demangle_symbol(raw) {
            external.insert(
                &d.namespace,
                Import {
                    name: d.name,
                    original: Some(raw.clone()),
                    thunks,
                },
            );
        } else {
            external.insert(
                &[],
                Import {
                    name: raw.clone(),
                    original: None,
                    thunks,
                },
            );
        }
    }

    let mut libraries = Vec::new();
    libraries.push(external.into_library("<EXTERNAL>".into()));
    let mut seen_libs: BTreeSet<&str> = BTreeSet::new();
    for lib in needed_libraries {
        if seen_libs.insert(lib.as_str()) {
            libraries.push(Library {
                name: lib.clone(),
                entries: Vec::new(),
            });
        }
    }
    libraries.sort_by(|a, b| compare_ghidra_names(&a.name, &b.name));
    Imports::new(libraries)
}

fn entry_display_name(entry: &LibraryEntry) -> String {
    match entry {
        LibraryEntry::Namespace(lib) => lib.name.clone(),
        LibraryEntry::Import(import) => match &import.original {
            Some(orig) => format!("{} / {orig}", import.name),
            None => import.name.clone(),
        },
        LibraryEntry::Symbol { name, .. } => name.clone(),
    }
}

/// Ghidra's `SymbolNode.compareTo` ordering: case-insensitive ascending, then reverse
/// case-sensitive (`Export.java:297-308`).
fn compare_ghidra_names(a: &str, b: &str) -> Ordering {
    let ci = a.to_lowercase().cmp(&b.to_lowercase());
    if ci != Ordering::Equal {
        return ci;
    }
    b.cmp(a)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_classic_and_cet_plt_jumps() {
        // Classic PLT: `ff 25 12 34 00 00` at 0x401000 -> next_rip 0x401006 + 0x3412 = 0x404418
        let classic = [0xff, 0x25, 0x12, 0x34, 0x00, 0x00, 0x68, 0x00];
        assert_eq!(find_rip_jmp_target(0x401000, &classic), Some(0x404418));

        // CET PLT.sec: `endbr64; bnd jmp [rip + 0x2000]` at 0x401000 -> next_rip 0x40100b + 0x2000
        let cet = [
            0xf3, 0x0f, 0x1e, 0xfa, 0xf2, 0xff, 0x25, 0x00, 0x20, 0x00, 0x00,
        ];
        assert_eq!(find_rip_jmp_target(0x401000, &cet), Some(0x40300b));
    }

    #[test]
    fn ghidra_name_sort_matches_symbol_node_order() {
        let mut names = vec!["libc.so.6", "<EXTERNAL>", "libm.so.6", "Liba", "liba"];
        names.sort_by(|a, b| compare_ghidra_names(a, b));
        assert_eq!(
            names,
            ["<EXTERNAL>", "liba", "Liba", "libc.so.6", "libm.so.6"]
        );
    }
}
