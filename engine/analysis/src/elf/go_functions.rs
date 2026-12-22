use reve_model::Address;

use crate::elf::Section;

/// What `runtime.pcHeader` starts with, up to the pointer size: Go 1.18 and 1.20.
const MAGICS: [u32; 2] = [0xffff_fff0, 0xffff_fff1];
/// `ptrSize`, `nfunc`, `nfiles`, `textStart`, `funcnameOffset`, `cuOffset`, `filetabOffset`,
/// `pctabOffset` and `pclntabOffset`, after the magic and three more bytes.
const HEADER_WORDS: usize = 8;
/// Names Ghidra skips, since they belong to no function.
const BUILD_IDS: [&str; 2] = ["go:buildid", "go.buildid"];

/// A function in the table that Go links into every binary, stripped or not.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct GoFunction {
    pub(crate) entry: Address,
    pub(crate) size: u64,
    pub(crate) name: String,
}

impl GoFunction {
    /// The import path: what comes before the first dot after the last slash of the name, not
    /// counting the slashes in a receiver or in type arguments.
    pub(crate) fn package(&self) -> Option<&str> {
        let plain = &self.name[..self.name.find(['(', '[']).unwrap_or(self.name.len())];
        let last_element = plain.rfind('/').map_or(0, |slash| slash + 1);
        let dot = plain[last_element..].find('.')?;
        Some(&plain[..last_element + dot]).filter(|package| !package.is_empty())
    }
}

/// Finds the table by its header, since a linker can merge `.gopclntab` into another section.
pub(crate) fn find(sections: &[Section]) -> Vec<GoFunction> {
    let is_code = |function: &GoFunction| {
        sections.iter().any(|section| {
            section.exec
                && (section.vaddr..section.vaddr + section.size).contains(&function.entry.0)
        })
    };
    sections
        .iter()
        .filter(|section| !section.exec)
        .flat_map(|section| {
            (0..section.data.len())
                .step_by(8)
                .map(|at| &section.data[at..])
        })
        .filter_map(parse)
        .find(|functions| !functions.is_empty() && functions.iter().all(is_code))
        .unwrap_or_default()
}

fn parse(table: &[u8]) -> Option<Vec<GoFunction>> {
    let magic = u32::from_le_bytes(table.get(..4)?.try_into().ok()?);
    if !MAGICS.contains(&magic) || table.get(4..6)? != [0, 0] || *table.get(7)? != 8 {
        return None;
    }
    let header: Vec<u64> = (0..HEADER_WORDS)
        .map(|word| read_u64(table, 8 + word * 8))
        .collect::<Option<_>>()?;
    let [count, _, text_start, names, _, _, _, functions] = header[..] else {
        return None;
    };
    let names = table.get(usize::try_from(names).ok()?..)?;
    let functions = table.get(usize::try_from(functions).ok()?..)?;
    // Each pair is the entry and the record of a function; the last entry is the end of the code.
    let entry_at = |index: usize| Some(text_start + u64::from(read_u32(functions, index * 8)?));

    let mut found = Vec::new();
    for index in 0..usize::try_from(count).ok()? {
        let entry = entry_at(index)?;
        let record = read_u32(functions, index * 8 + 4)? as usize;
        let name = names.get(read_u32(functions, record + 4)? as usize..)?;
        let name = name.split(|&byte| byte == 0).next()?;
        let name = String::from_utf8_lossy(name).into_owned();
        if !BUILD_IDS.contains(&name.as_str()) {
            found.push(GoFunction {
                entry: Address(entry),
                size: entry_at(index + 1)?.saturating_sub(entry),
                name,
            });
        }
    }
    Some(found)
}

fn read_u32(bytes: &[u8], at: usize) -> Option<u32> {
    let bytes = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

fn read_u64(bytes: &[u8], at: usize) -> Option<u64> {
    let bytes = bytes.get(at..at.checked_add(8)?)?;
    Some(u64::from_le_bytes(bytes.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: u64 = 0x40_1000;

    /// A table with `main.main` and `net/http.(*Client).Do`, laid out as Go 1.20 does.
    fn table() -> Vec<u8> {
        let names = b"main.main\0net/http.(*Client).Do\0go:buildid\0";
        let names_at = 8 + HEADER_WORDS as u64 * 8;
        let functions_at = names_at + names.len() as u64;
        let mut table = [0xffff_fff1_u32.to_le_bytes(), [0, 0, 1, 8]].concat();
        for word in [3, 0, TEXT, names_at, 0, 0, 0, functions_at] {
            table.extend(u64::to_le_bytes(word));
        }
        table.extend(names);
        // Three entry and record pairs, then the end of the code, then the records.
        for word in [0x00_u32, 28, 0x40, 36, 0x90, 44, 0xa0] {
            table.extend(word.to_le_bytes());
        }
        for word in [0x00_u32, 0, 0x40, 10, 0x90, 32] {
            table.extend(word.to_le_bytes());
        }
        table
    }

    fn section(exec: bool, vaddr: u64, data: Vec<u8>) -> Section {
        Section {
            name: String::new(),
            vaddr,
            size: data.len() as u64,
            entsize: 0,
            exec,
            write: false,
            data,
        }
    }

    #[test]
    fn finds_the_functions_inside_another_section() {
        let data = [vec![0; 16], table()].concat();
        let found = find(&[
            section(true, TEXT, vec![0xc3; 0xa0]),
            section(false, 0x50_0000, data),
        ]);
        let found: Vec<_> = found
            .iter()
            .map(|f| (f.entry.0 - TEXT, f.size, f.name.as_str(), f.package()))
            .collect();
        assert_eq!(
            found,
            [
                (0x00, 0x40, "main.main", Some("main")),
                (0x40, 0x50, "net/http.(*Client).Do", Some("net/http")),
            ]
        );
    }

    #[test]
    fn rejects_a_table_whose_functions_are_not_code() {
        assert!(find(&[section(false, 0x50_0000, table())]).is_empty());
    }

    #[test]
    fn does_not_read_past_a_truncated_table() {
        let table = table();
        assert!((0..table.len()).all(|len| parse(&table[..len]).is_none()));
    }
}
