use std::{
    collections::{BTreeMap, HashSet},
    fs,
    path::Path,
};

use object::{
    Endianness,
    elf::{
        DT_NEEDED, EM_X86_64, ET_DYN, FileHeader64, PF_R, PF_W, PF_X, PT_DYNAMIC, PT_LOAD,
        ProgramHeader64, R_X86_64_GLOB_DAT, R_X86_64_IRELATIVE, R_X86_64_JUMP_SLOT,
        R_X86_64_RELATIVE, SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE, SHN_ABS, SHN_UNDEF, SHT_DYNSYM,
        SHT_RELA, SHT_RELR, SHT_SYMTAB, STT_FILE, STT_FUNC, STT_GNU_IFUNC, STT_OBJECT, STT_SECTION,
        STT_TLS,
    },
    read::elf::{
        Dyn, ElfFile64, FileHeader, ProgramHeader, Rela, SectionHeader, SectionTable, Sym,
    },
};
use reve_model::Address;
use sha2::{Digest as _, Sha256};

use crate::{
    elf::{
        Declaration, ElfError, ElfImage, MemorySegment, PIE_BASE, Section, Symbol, debug_info,
        eh_frame::EhFrameParser, go_functions, plt::PltResolver,
    },
    symbols::{Demangler, ImportBuilder},
};

struct ParsedSymbols {
    symbols: Vec<Symbol>,
    dynsym_names: Vec<String>,
    external_symbols: Vec<String>,
}

struct ParsedRelocations {
    got_imports: BTreeMap<Address, String>,
    irelative_targets: Vec<Address>,
}

struct ParsedSections<'a> {
    sections: Vec<Section>,
    eh_frame: Option<(&'a [u8], u64)>,
    text_vaddr: Option<u64>,
}

pub(super) struct ElfLoader<'a> {
    bytes: &'a [u8],
    endian: Endianness,
    base: u64,
    is_pie: bool,
}

impl<'a> ElfLoader<'a> {
    pub(super) fn load_file(path: &Path) -> Result<ElfImage, ElfError> {
        let bytes = fs::read(path)?;
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());
        ElfLoader::parse(name, &bytes)
    }

    pub(super) fn parse(name: String, bytes: &'a [u8]) -> Result<ElfImage, ElfError> {
        let sha256: [u8; 32] = Sha256::digest(bytes).into();
        let elf = ElfFile64::<Endianness>::parse(bytes)
            .map_err(|err| ElfError::Parse(err.to_string()))?;
        let endian = elf.endian();
        if endian != Endianness::Little {
            return Err(ElfError::Unsupported("expected little-endian ELF".into()));
        }

        let header = elf.elf_header();
        let machine = header.e_machine(endian);
        if machine != EM_X86_64 {
            return Err(ElfError::Unsupported(format!(
                "expected x86-64 ELF, got machine {machine:#x}"
            )));
        }

        let is_pie = header.e_type(endian) == ET_DYN;
        let program_headers = header
            .program_headers(endian, bytes)
            .map_err(|err| ElfError::Parse(err.to_string()))?;
        let base = Self::compute_base(program_headers, endian, is_pie);
        let entry_point = Address(header.e_entry(endian).wrapping_add(base));
        let loader = Self {
            bytes,
            endian,
            base,
            is_pie,
        };

        let mut segments = loader.parse_segments(program_headers)?;
        let section_table = header
            .sections(endian, bytes)
            .map_err(|err| ElfError::Parse(err.to_string()))?;
        loader.apply_relative_relocations(&section_table, &mut segments);
        let parsed_sections = loader.parse_sections(&section_table, &segments);
        let needed_libraries = loader.parse_needed_libraries(program_headers, &section_table);
        let mut parsed_symbols = loader.parse_symbols(&section_table);
        let declarations = loader.parse_debug_info(&section_table, &mut parsed_symbols.symbols);
        let relocs = loader.parse_relocations(&section_table, &parsed_symbols.dynsym_names);

        let fde_ranges = match parsed_sections.eh_frame {
            Some((eh_bytes, eh_vaddr)) => {
                EhFrameParser::parse_fdes(eh_bytes, eh_vaddr, parsed_sections.text_vaddr)
            }
            None => Vec::new(),
        };
        let landing_pads = EhFrameParser::parse_landing_pads(&fde_ranges, |addr| {
            let ix = segments
                .partition_point(|s| s.vaddr <= addr)
                .checked_sub(1)?;
            let seg = &segments[ix];
            let off = usize::try_from(addr.checked_sub(seg.vaddr)?).ok()?;
            seg.data.get(off..)
        });

        let plt_thunks = PltResolver::resolve(&parsed_sections.sections, &relocs.got_imports);
        let imports = ImportBuilder::build(
            &parsed_symbols.external_symbols,
            &plt_thunks,
            &needed_libraries,
        );

        Ok(ElfImage {
            name,
            sha256,
            base,
            entry_point,
            segments,
            go_functions: go_functions::find(&parsed_sections.sections),
            declarations,
            sections: parsed_sections.sections,
            symbols: parsed_symbols.symbols,
            plt_thunks,
            got_imports: relocs.got_imports,
            imports,
            fde_ranges,
            landing_pads,
            irelative_targets: relocs.irelative_targets,
        })
    }

    fn compute_base(
        program_headers: &[ProgramHeader64<Endianness>],
        endian: Endianness,
        is_pie: bool,
    ) -> u64 {
        let min_vaddr = program_headers
            .iter()
            .filter(|ph| ph.p_type(endian) == PT_LOAD)
            .map(|ph| ph.p_vaddr(endian))
            .min()
            .unwrap_or(0);
        if is_pie && min_vaddr == 0 {
            PIE_BASE
        } else {
            0
        }
    }

    fn parse_segments(
        &self,
        program_headers: &[ProgramHeader64<Endianness>],
    ) -> Result<Vec<MemorySegment>, ElfError> {
        let mut segments = Vec::new();
        for ph in program_headers {
            if ph.p_type(self.endian) != PT_LOAD {
                continue;
            }
            let vaddr = ph.p_vaddr(self.endian).wrapping_add(self.base);
            let mem_size = ph.p_memsz(self.endian);
            let file_bytes = ph
                .data(self.endian, self.bytes)
                .map_err(|()| ElfError::Parse("segment data out of bounds".into()))?;
            let flags = ph.p_flags(self.endian);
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
        Ok(segments)
    }

    /// Stores `base + addend` in every slot a relative relocation names, as the dynamic loader would.
    fn apply_relative_relocations(
        &self,
        section_table: &SectionTable<'a, FileHeader64<Endianness>>,
        segments: &mut [MemorySegment],
    ) {
        for sh in section_table.iter() {
            if let Ok(Some((relas, _))) = sh.rela(self.endian, self.bytes) {
                for rela in relas {
                    if rela.r_type(self.endian, false) == R_X86_64_RELATIVE {
                        let addend = rela.r_addend(self.endian) as u64;
                        self.relocate(segments, rela.r_offset(self.endian), Some(addend));
                    }
                }
            } else if sh.sh_type(self.endian) == SHT_RELR {
                let words = sh.data(self.endian, self.bytes).unwrap_or(&[]);
                for_each_relr_slot(
                    words
                        .as_chunks::<8>()
                        .0
                        .iter()
                        .copied()
                        .map(u64::from_le_bytes),
                    |slot| self.relocate(segments, slot, None),
                );
            }
        }
    }

    /// `addend` is `None` for RELR, which keeps it in the slot itself.
    fn relocate(&self, segments: &mut [MemorySegment], slot: u64, addend: Option<u64>) {
        let slot = slot.wrapping_add(self.base);
        let Some(bytes) = segments
            .partition_point(|seg| seg.vaddr <= slot)
            .checked_sub(1)
            .and_then(|ix| {
                let seg = &mut segments[ix];
                let offset = usize::try_from(slot - seg.vaddr).ok()?;
                seg.data.get_mut(offset..)?.first_chunk_mut::<8>()
            })
        else {
            return;
        };
        let addend = addend.unwrap_or_else(|| u64::from_le_bytes(*bytes));
        *bytes = self.base.wrapping_add(addend).to_le_bytes();
    }

    fn parse_sections(
        &self,
        section_table: &SectionTable<'a, FileHeader64<Endianness>>,
        segments: &[MemorySegment],
    ) -> ParsedSections<'a> {
        let mut sections = Vec::new();
        let mut eh_frame = None;
        let mut text_vaddr = None;

        for sh in section_table.iter() {
            let name = section_table
                .section_name(self.endian, sh)
                .ok()
                .and_then(|raw| std::str::from_utf8(raw).ok())
                .unwrap_or("")
                .to_owned();
            let flags = sh.sh_flags(self.endian);
            let alloc = flags & u64::from(SHF_ALLOC) != 0;
            let vaddr = if alloc {
                sh.sh_addr(self.endian).wrapping_add(self.base)
            } else {
                0
            };
            let size = sh.sh_size(self.endian);
            let data = sh.data(self.endian, self.bytes).unwrap_or(&[]);

            if name == ".text" && alloc {
                text_vaddr = Some(vaddr);
            }
            if name == ".eh_frame" && alloc && !data.is_empty() {
                eh_frame = Some((data, vaddr));
            }
            if alloc && size > 0 {
                // The segments hold the relocated bytes; the file does not.
                let loaded = loaded_bytes(segments, vaddr, data.len()).unwrap_or(data);
                sections.push(Section {
                    name,
                    vaddr,
                    size,
                    entsize: sh.sh_entsize(self.endian),
                    exec: flags & u64::from(SHF_EXECINSTR) != 0,
                    write: flags & u64::from(SHF_WRITE) != 0,
                    data: loaded.to_vec(),
                });
            }
        }
        sections.sort_unstable_by_key(|sec| sec.vaddr);
        ParsedSections {
            sections,
            eh_frame,
            text_vaddr,
        }
    }

    fn parse_needed_libraries(
        &self,
        program_headers: &[ProgramHeader64<Endianness>],
        section_table: &SectionTable<'a, FileHeader64<Endianness>>,
    ) -> Vec<String> {
        let mut dynstr: Option<&[u8]> = None;
        for sh in section_table.iter() {
            let name = section_table
                .section_name(self.endian, sh)
                .ok()
                .and_then(|s| std::str::from_utf8(s).ok());
            if name == Some(".dynstr") {
                dynstr = sh.data(self.endian, self.bytes).ok();
                break;
            }
        }
        let Some(dynstr) = dynstr else {
            return Vec::new();
        };

        let mut needed = Vec::new();
        for ph in program_headers {
            if ph.p_type(self.endian) != PT_DYNAMIC {
                continue;
            }
            let Ok(Some(entries)) = ph.dynamic(self.endian, self.bytes) else {
                continue;
            };
            for entry in entries {
                if entry.d_tag(self.endian) == u64::from(DT_NEEDED) {
                    let offset = entry.d_val(self.endian) as usize;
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

    fn parse_symbols(
        &self,
        section_table: &SectionTable<'a, FileHeader64<Endianness>>,
    ) -> ParsedSymbols {
        let mut symbols = Vec::new();
        let mut dynsym_names = Vec::new();
        let mut external_symbols = Vec::new();

        for (sh_idx, sh) in section_table.iter().enumerate() {
            let sh_type = sh.sh_type(self.endian);
            if sh_type != SHT_SYMTAB && sh_type != SHT_DYNSYM {
                continue;
            }
            let is_dynamic = sh_type == SHT_DYNSYM;
            let Ok(symtab) = section_table.symbol_table_by_index(
                self.endian,
                self.bytes,
                object::SectionIndex(sh_idx),
            ) else {
                continue;
            };
            let strings = symtab.strings();
            for sym in symtab.symbols() {
                let raw_name = sym
                    .name(self.endian, strings)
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
                let is_function = st_type == STT_FUNC || st_type == STT_GNU_IFUNC;
                let shndx = sym.st_shndx(self.endian);
                let is_undef = shndx == SHN_UNDEF;
                if is_dynamic && is_undef {
                    external_symbols.push(raw_name.clone());
                }
                let names_an_address =
                    shndx != SHN_ABS && !matches!(st_type, STT_FILE | STT_SECTION | STT_TLS);
                if is_undef || !names_an_address {
                    continue;
                }
                let value = sym.st_value(self.endian);
                if value == 0 && !self.is_pie {
                    continue;
                }
                let demangled = if is_function || st_type == STT_OBJECT {
                    Demangler::demangle(&raw_name)
                } else {
                    None
                };
                symbols.push(Symbol {
                    address: Address(value.wrapping_add(self.base)),
                    size: sym.st_size(self.endian),
                    raw_name,
                    demangled,
                    is_function,
                    is_dynamic,
                });
            }
        }
        ParsedSymbols {
            symbols,
            dynsym_names,
            external_symbols,
        }
    }

    /// Adds a symbol for each function that only debug information names.
    fn parse_debug_info(
        &self,
        section_table: &SectionTable<'a, FileHeader64<Endianness>>,
        symbols: &mut Vec<Symbol>,
    ) -> BTreeMap<Address, Declaration> {
        let functions = debug_info::functions(self.base, |name| {
            section_table
                .section_by_name(self.endian, name.as_bytes())
                .and_then(|(_, section)| section.data(self.endian, self.bytes).ok())
                .unwrap_or(&[])
        });
        let named: HashSet<Address> = symbols
            .iter()
            .filter(|symbol| symbol.is_function)
            .map(|symbol| symbol.address)
            .collect();
        let mut declarations = BTreeMap::new();
        for (address, function) in functions {
            if let Some(declaration) = function.declaration {
                declarations.insert(address, declaration);
            }
            if !named.contains(&address) {
                symbols.push(Symbol {
                    address,
                    size: function.size,
                    demangled: Demangler::demangle(&function.name),
                    raw_name: function.name,
                    is_function: true,
                    is_dynamic: false,
                });
            }
        }
        declarations
    }

    fn parse_relocations(
        &self,
        section_table: &SectionTable<'a, FileHeader64<Endianness>>,
        dynsym_names: &[String],
    ) -> ParsedRelocations {
        let mut got_imports = BTreeMap::new();
        let mut irelative_targets = Vec::new();

        for sh in section_table.iter() {
            if sh.sh_type(self.endian) != SHT_RELA {
                continue;
            }
            let Ok(Some((relas, _))) = sh.rela(self.endian, self.bytes) else {
                continue;
            };
            for rela in relas {
                let r_type = rela.r_type(self.endian, false);
                let offset = rela.r_offset(self.endian).wrapping_add(self.base);
                let sym_idx = rela.r_sym(self.endian, false) as usize;
                match r_type {
                    R_X86_64_JUMP_SLOT | R_X86_64_GLOB_DAT => {
                        if let Some(sym_name) = dynsym_names.get(sym_idx)
                            && !sym_name.is_empty()
                        {
                            got_imports.insert(Address(offset), sym_name.clone());
                        }
                    }
                    R_X86_64_IRELATIVE => {
                        let target = (rela.r_addend(self.endian) as u64).wrapping_add(self.base);
                        irelative_targets.push(Address(target));
                    }
                    _ => {}
                }
            }
        }
        ParsedRelocations {
            got_imports,
            irelative_targets,
        }
    }
}

fn loaded_bytes(segments: &[MemorySegment], addr: u64, len: usize) -> Option<&[u8]> {
    let ix = segments
        .partition_point(|seg| seg.vaddr <= addr)
        .checked_sub(1)?;
    segments[ix].slice(addr, len)
}

/// Expands `SHT_RELR` words: an even word is a slot address, an odd word flags which of the next
/// 63 slots are relocated.
// `object`'s `RelrIterator` advances with an unchecked `+`, which panics in debug builds on a
// hostile section.
fn for_each_relr_slot(words: impl Iterator<Item = u64>, mut visit: impl FnMut(u64)) {
    let mut next = 0u64;
    for word in words {
        if word & 1 == 0 {
            visit(word);
            next = word.wrapping_add(8);
        } else {
            for bit in 0..63 {
                if word >> (bit + 1) & 1 != 0 {
                    visit(next.wrapping_add(bit * 8));
                }
            }
            next = next.wrapping_add(63 * 8);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relr_bitmap_slots_wrap_at_the_top_of_the_address_space() {
        let mut slots = Vec::new();
        for_each_relr_slot([u64::MAX - 7, 0b101].into_iter(), |slot| slots.push(slot));
        assert_eq!(slots, [u64::MAX - 7, 8]);
    }
}
