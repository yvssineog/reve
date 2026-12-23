use crate::elf::ElfImage;

const MIN_WRITABLE_STRING_LEN: usize = 4;
pub(crate) const MAX_STRING_LEN: usize = 512;

pub(crate) struct StringScanner<'a> {
    elf: &'a ElfImage,
}

impl<'a> StringScanner<'a> {
    pub(crate) fn new(elf: &'a ElfImage) -> Self {
        Self { elf }
    }

    /// Formats a direct or one-level pointer-indirected C string preview (`= "..."`).
    pub(crate) fn preview(&self, target: u64) -> Option<String> {
        if let Some(formatted) = self.direct_string(target) {
            return Some(format!("= {formatted}"));
        }
        if !self.elf.is_readable_data(target) {
            return None;
        }
        let pointed = self.elf.read_u64(target)?;
        let formatted = self.direct_string(pointed)?;
        Some(format!("= {formatted}"))
    }

    /// The text at `addr`, when it ends and is long enough to be a C string.
    pub(crate) fn c_string(&self, addr: u64) -> Option<&'a [u8]> {
        if !self.elf.is_readable_data(addr) {
            return None;
        }
        let seg = self.elf.segment_at(addr)?;
        let offset = usize::try_from(addr.checked_sub(seg.vaddr)?).ok()?;
        let slice = seg.data.get(offset..)?;
        let limit = slice.len().min(MAX_STRING_LEN + 1);
        let mut len = 0usize;
        while len < limit {
            let byte = slice[len];
            if byte == 0 {
                break;
            }
            if !Self::is_string_byte(byte) {
                return None;
            }
            len += 1;
        }

        let terminated = len < slice.len() && slice[len] == 0;
        let is_rodata = self
            .elf
            .section_at(addr)
            .is_some_and(|sec| sec.name == ".rodata" || sec.name.starts_with(".rodata."));

        // GCC merges empty `""` literals onto the trailing NUL byte of a preceding `.rodata` string.
        if len == 0 {
            let follows_text = offset >= 2
                && Self::is_string_byte(seg.data[offset - 1])
                && Self::is_string_byte(seg.data[offset - 2]);
            return (is_rodata && terminated && follows_text).then_some(&[]);
        }

        let min_len = if is_rodata {
            1
        } else {
            MIN_WRITABLE_STRING_LEN
        };
        if len < min_len || (!terminated && len < MAX_STRING_LEN) {
            return None;
        }
        Some(&slice[..len])
    }

    pub(crate) fn is_string_byte(byte: u8) -> bool {
        matches!(byte, 0x20..=0x7e | b'\n' | b'\r' | b'\t')
    }

    fn direct_string(&self, addr: u64) -> Option<String> {
        self.c_string(addr).map(Self::escape)
    }

    fn escape(bytes: &[u8]) -> String {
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_control_and_quote_characters() {
        assert_eq!(
            StringScanner::escape(b"Error: \n\t\"x\""),
            "\"Error: \\n\\t\\\"x\\\"\""
        );
    }
}
