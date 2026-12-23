use std::collections::{BTreeMap, BTreeSet};

use reve_model::{Address, ProgramString, Reference, ReferenceKind, Site};

use crate::{
    elf::{ElfImage, Section},
    passes::strings::{MAX_STRING_LEN, StringScanner},
};

/// How long text has to be to count as a string when nothing refers to it, as in Ghidra.
const MIN_UNREFERENCED_LEN: usize = 5;
const DATA_SECTIONS: &[&str] = &[".rodata", ".lrodata", ".data", ".noptrdata"];
/// Part of a path in the panic messages of the Rust standard library.
const RUST_SOURCE: &[u8] = b"library/core/src/";

/// Finds the strings in the program's data, and the pointers in there that lead to them.
pub(crate) struct StringTable<'a> {
    sections: Vec<&'a Section>,
    scanner: StringScanner<'a>,
    /// Rust and Go keep a string's length beside its pointer, and no NUL after its text.
    has_lengths: bool,
    is_go: bool,
}

impl<'a> StringTable<'a> {
    pub(crate) fn new(elf: &'a ElfImage) -> Self {
        let sections: Vec<&Section> = elf
            .sections
            .iter()
            .filter(|section| {
                !section.exec
                    && DATA_SECTIONS
                        .iter()
                        .any(|name| section.name.starts_with(name))
            })
            .collect();
        let is_go = !elf.go_functions.is_empty();
        let has_lengths = is_go
            || sections
                .iter()
                .flat_map(|section| section.data.windows(RUST_SOURCE.len()))
                .any(|bytes| bytes == RUST_SOURCE);
        Self {
            sections,
            scanner: StringScanner::new(elf),
            has_lengths,
            is_go,
        }
    }

    /// The strings in address order. Adds a reference for each pointer to one.
    pub(crate) fn strings(&self, references: &mut Vec<Reference>) -> Vec<ProgramString> {
        let mut starts: BTreeSet<u64> = references
            .iter()
            .filter(|r| r.kind == ReferenceKind::Data)
            .map(|r| r.to.0)
            .filter(|&at| self.section_at(at).is_some())
            .collect();
        let mut pointers = Vec::new();
        let mut lengths = BTreeMap::new();
        for (slot, to, next_word) in self.pointers() {
            if !self.starts_text(to) {
                continue;
            }
            pointers.push((slot, to));
            starts.insert(to);
            if self.has_lengths
                && let Some(len) = usize::try_from(next_word).ok()
                && (1..=MAX_STRING_LEN).contains(&len)
            {
                lengths.entry(to).or_insert(len);
            }
        }

        let mut found = BTreeMap::new();
        for &start in &starts {
            if let Some(text) = self.referenced_text(start, &starts, &lengths) {
                found.insert(start, text);
            }
        }
        // Text that nothing refers to is a name in the tables of the Go runtime.
        for section in self.sections.iter().filter(|_| !self.is_go) {
            for (start, text) in Self::terminated_runs(section) {
                let end = start + text.len() as u64;
                if !self.has_lengths || starts.range(start..end).next().is_none() {
                    found.entry(start).or_insert(text);
                }
            }
        }
        references.extend(
            pointers
                .into_iter()
                .filter(|(_, to)| found.contains_key(to))
                .map(|(slot, to)| Reference {
                    from: Site::Memory(Address(slot)),
                    operand: 0,
                    to: Address(to),
                    kind: ReferenceKind::Data,
                }),
        );
        found
            .into_iter()
            .map(|(address, text)| ProgramString {
                address: Address(address),
                text: String::from_utf8_lossy(text).into_owned(),
            })
            .collect()
    }

    fn section_at(&self, address: u64) -> Option<&'a Section> {
        let ix = self
            .sections
            .partition_point(|section| section.vaddr <= address)
            .checked_sub(1)?;
        let section = self.sections[ix];
        (address - section.vaddr < section.data.len() as u64).then_some(section)
    }

    fn text_at(&self, address: u64) -> &'a [u8] {
        let Some(section) = self.section_at(address) else {
            return &[];
        };
        let data = &section.data[(address - section.vaddr) as usize..];
        let data = &data[..data.len().min(MAX_STRING_LEN)];
        let is_text = |byte: &u8| StringScanner::is_string_byte(*byte);
        &data[..data.iter().take_while(|byte| is_text(byte)).count()]
    }

    fn starts_text(&self, address: u64) -> bool {
        !self.text_at(address).is_empty()
    }

    fn referenced_text(
        &self,
        start: u64,
        starts: &BTreeSet<u64>,
        lengths: &BTreeMap<u64, usize>,
    ) -> Option<&'a [u8]> {
        if self.has_lengths {
            let text = self.text_at(start);
            if let Some(&len) = lengths.get(&start) {
                return text.get(..len);
            }
            // Only the next string that something refers to tells where this one ends.
            let next = starts.range(start + 1..).next();
            let room = next.map_or(usize::MAX, |next| (next - start) as usize);
            let text = &text[..text.len().min(room)];
            return (text.len() >= MIN_UNREFERENCED_LEN).then_some(text);
        }
        self.scanner.c_string(start).filter(|text| !text.is_empty())
    }

    /// Every aligned pointer in the data to other data: its slot, its target and the word after it.
    fn pointers(&self) -> impl Iterator<Item = (u64, u64, u64)> {
        self.sections.iter().flat_map(move |section| {
            let padding = (section.vaddr.wrapping_neg() % 8) as usize;
            let words = section
                .data
                .get(padding..)
                .unwrap_or(&[])
                .as_chunks::<8>()
                .0;
            let first = section.vaddr.saturating_add(padding as u64);
            words.iter().enumerate().filter_map(move |(ix, word)| {
                let to = u64::from_le_bytes(*word);
                self.section_at(to)?;
                let next = words.get(ix + 1).copied().map_or(0, u64::from_le_bytes);
                Some((first + ix as u64 * 8, to, next))
            })
        })
    }

    /// NUL-terminated text long enough not to be there by chance.
    fn terminated_runs(section: &'a Section) -> impl Iterator<Item = (u64, &'a [u8])> {
        let mut at = section.vaddr;
        section
            .data
            .split(|&byte| byte == 0)
            .filter_map(move |piece| {
                let start = at;
                at += piece.len() as u64 + 1;
                let is_binary = |&byte: &u8| !StringScanner::is_string_byte(byte);
                let skipped = piece.iter().rposition(is_binary).map_or(0, |ix| ix + 1);
                let text = &piece[skipped..];
                let text = &text[..text.len().min(MAX_STRING_LEN)];
                (text.len() >= MIN_UNREFERENCED_LEN).then_some((start + skipped as u64, text))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RODATA: u64 = 0x2000;
    const DATA: u64 = 0x3000;

    fn image(rodata: &[u8], slots: &[u64]) -> ElfImage {
        let section = |name: &str, vaddr, data: Vec<u8>| Section {
            name: name.into(),
            vaddr,
            size: data.len() as u64,
            entsize: 0,
            exec: false,
            write: false,
            data,
        };
        let slots = slots.iter().flat_map(|slot| slot.to_le_bytes()).collect();
        let sections = vec![
            section(".rodata", RODATA, rodata.to_vec()),
            section(".data.rel.ro", DATA, slots),
        ];
        let segments = sections.iter().map(|section| crate::elf::MemorySegment {
            vaddr: section.vaddr,
            mem_size: section.size,
            data: section.data.clone(),
            read: true,
            write: false,
            exec: false,
        });
        ElfImage {
            segments: segments.collect(),
            sections,
            ..Default::default()
        }
    }

    fn used_by_code(at: u64) -> Reference {
        Reference {
            from: Site::Memory(Address(0x1000)),
            operand: 1,
            to: Address(at),
            kind: ReferenceKind::Data,
        }
    }

    fn found(elf: &ElfImage, references: &mut Vec<Reference>) -> Vec<(u64, String)> {
        let strings = StringTable::new(elf).strings(references).into_iter();
        strings.map(|s| (s.address.0, s.text)).collect()
    }

    #[test]
    fn c_strings_are_found_by_code_by_pointers_and_on_their_own() {
        let elf = image(b"\x01\x02unused text\0rw\0by pointer\0ab\0", &[0x2011]);
        let mut references = vec![used_by_code(0x200e), used_by_code(0x2000)];
        assert_eq!(
            found(&elf, &mut references),
            [
                (0x2002, "unused text".into()),
                (0x200e, "rw".into()),
                (0x2011, "by pointer".into()),
            ]
        );
        let pointer = references.last().unwrap();
        assert_eq!(pointer.from, Site::Memory(Address(DATA)));
        assert_eq!(pointer.to, Address(0x2011));
        assert_eq!(references.len(), 3);
    }

    #[test]
    fn a_c_string_can_end_another_one() {
        let elf = image(b"no such file\0", &[]);
        let mut references = vec![used_by_code(0x2000), used_by_code(0x2008)];
        assert_eq!(
            found(&elf, &mut references),
            [(0x2000, "no such file".into()), (0x2008, "file".into())]
        );
    }

    #[test]
    fn strings_with_lengths_end_there_or_at_the_next_one() {
        let elf = image(b"firstsecondthirdlibrary/core/src/lib.rs\0", &[0x2000, 5]);
        let mut references = vec![used_by_code(0x2005), used_by_code(0x2010)];
        assert_eq!(
            found(&elf, &mut references),
            [
                (0x2000, "first".into()),
                (0x2005, "secondthird".into()),
                (0x2010, "library/core/src/lib.rs".into()),
            ]
        );
    }
}
