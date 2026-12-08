//! Read-only string preview extraction matching Ghidra's automatic EOL string comments
//! (`= "..."`, including one level of pointer indirection).

use crate::elf::LoadedElf;

const MIN_WRITABLE_STRING_LEN: usize = 4;
const MAX_STRING_LEN: usize = 512;

/// If `target` points into a null-terminated printable ASCII string in loaded non-executable
/// memory (or is an 8-byte pointer to one, matching `OPERANDS_FOLLOW_POINTERS = true` in
/// `Export.java`), return Ghidra's formatted EOL preview (`= "..."`).
pub fn string_preview(elf: &LoadedElf, target: u64) -> Option<String> {
    if let Some(formatted) = direct_string(elf, target) {
        return Some(format!("= {formatted}"));
    }
    // Follow one level of pointer indirection in readable data sections.
    if !elf.is_readable_data(target) {
        return None;
    }
    let pointed = elf.read_u64(target)?;
    let formatted = direct_string(elf, pointed)?;
    Some(format!("= {formatted}"))
}

fn direct_string(elf: &LoadedElf, addr: u64) -> Option<String> {
    // Ghidra only shows string previews for defined data, not executable code.
    if !elf.is_readable_data(addr) {
        return None;
    }
    let seg = elf.segment_at(addr)?;
    let offset = usize::try_from(addr.checked_sub(seg.vaddr)?).ok()?;
    let slice = seg.data.get(offset..)?;
    let limit = slice.len().min(MAX_STRING_LEN + 1);
    let mut len = 0usize;
    while len < limit {
        let byte = slice[len];
        if byte == 0 {
            break;
        }
        if !is_string_byte(byte) {
            return None;
        }
        len += 1;
    }
    let terminated = len < slice.len() && slice[len] == 0;
    let is_rodata = elf
        .section_at(addr)
        .is_some_and(|sec| sec.name == ".rodata" || sec.name.starts_with(".rodata."));
    // GCC frequently merges empty string literals `""` onto the trailing NUL byte of a preceding
    // printable string in `.rodata`.
    if len == 0 {
        if is_rodata
            && terminated
            && offset >= 2
            && is_string_byte(seg.data[offset - 1])
            && is_string_byte(seg.data[offset - 2])
        {
            return Some("\"\"".to_owned());
        }
        return None;
    }
    let min_len = if is_rodata {
        1
    } else {
        MIN_WRITABLE_STRING_LEN
    };
    if len < min_len || (!terminated && len < MAX_STRING_LEN) {
        return None;
    }
    Some(format_ghidra_string(&slice[..len]))
}

fn is_string_byte(byte: u8) -> bool {
    matches!(byte, 0x20..=0x7e | b'\n' | b'\r' | b'\t')
}

fn format_ghidra_string(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() + 2);
    out.push('"');
    for &byte in bytes {
        match byte {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            0x20..=0x7e => out.push(byte as char),
            _ => out.push_str(&format!("\\x{byte:02x}")),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_escaped_ghidra_strings() {
        assert_eq!(
            format_ghidra_string(b"Error: \n\t\"x\""),
            "\"Error: \\n\\t\\\"x\\\"\""
        );
    }
}
