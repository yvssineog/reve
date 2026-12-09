use gimli::{BaseAddresses, EhFrame, LittleEndian, Pointer, UnwindSection};
use reve_model::Address;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct FdeRange {
    pub start: Address,
    pub len: u64,
    pub lsda: Option<Address>,
}

pub(crate) struct EhFrameParser;

impl EhFrameParser {
    pub(crate) fn parse_fdes(
        eh_frame_bytes: &[u8],
        eh_frame_vaddr: u64,
        text_vaddr: Option<u64>,
    ) -> Vec<FdeRange> {
        let eh_frame = EhFrame::new(eh_frame_bytes, LittleEndian);
        let mut bases = BaseAddresses::default().set_eh_frame(eh_frame_vaddr);
        if let Some(text) = text_vaddr {
            bases = bases.set_text(text);
        }

        let mut ranges = Vec::new();
        let mut entries = eh_frame.entries(&bases);
        while let Ok(Some(entry)) = entries.next() {
            let gimli::CieOrFde::Fde(partial) = entry else {
                continue;
            };
            let Ok(fde) = partial.parse(|_, bases, offset| eh_frame.cie_from_offset(bases, offset))
            else {
                continue;
            };
            let start = fde.initial_address();
            let len = fde.len();
            let lsda = fde.lsda().and_then(|ptr| match ptr {
                Pointer::Direct(addr) if addr != 0 => Some(Address(addr)),
                _ => None,
            });
            if start != 0 && len > 0 {
                ranges.push(FdeRange {
                    start: Address(start),
                    len,
                    lsda,
                });
            }
        }
        ranges.sort_unstable_by_key(|range| range.start);
        ranges.dedup_by_key(|range| range.start);
        ranges
    }

    /// Extracts LSDA landing pads that may live in cold `.text.unlikely` partitions outside FDEs.
    pub(crate) fn parse_landing_pads<'a>(
        fdes: &[FdeRange],
        read_mem: impl Fn(u64) -> Option<&'a [u8]>,
    ) -> Vec<Address> {
        let mut pads = Vec::new();
        for fde in fdes {
            let Some(lsda_addr) = fde.lsda else {
                continue;
            };
            let Some(data) = read_mem(lsda_addr.0) else {
                continue;
            };
            Self::parse_one_lsda(data, lsda_addr.0, fde.start.0, &mut pads);
        }
        pads.sort_unstable();
        pads.dedup();
        pads
    }

    fn parse_one_lsda(data: &[u8], lsda_vaddr: u64, fde_start: u64, out: &mut Vec<Address>) {
        let mut off = 0usize;
        let Some(&lp_enc) = data.get(off) else {
            return;
        };
        off += 1;
        let lp_base = if lp_enc == 0xff {
            fde_start
        } else {
            let Some(val) = Self::read_encoded(data, &mut off, lp_enc, lsda_vaddr) else {
                return;
            };
            val
        };

        let Some(&tt_enc) = data.get(off) else {
            return;
        };
        off += 1;
        if tt_enc != 0xff && Self::read_uleb128(data, &mut off).is_none() {
            return;
        }

        let Some(&cs_enc) = data.get(off) else {
            return;
        };
        off += 1;
        let Some(cs_len) = Self::read_uleb128(data, &mut off) else {
            return;
        };
        let cs_end = off.saturating_add(cs_len as usize).min(data.len());
        while off < cs_end {
            let Some(_cs_start) = Self::read_encoded(data, &mut off, cs_enc, lsda_vaddr) else {
                break;
            };
            let Some(_cs_size) = Self::read_encoded(data, &mut off, cs_enc, lsda_vaddr) else {
                break;
            };
            let Some(cs_lp) = Self::read_encoded(data, &mut off, cs_enc, lsda_vaddr) else {
                break;
            };
            if Self::read_uleb128(data, &mut off).is_none() {
                break;
            }
            if cs_lp != 0 {
                out.push(Address(lp_base.wrapping_add(cs_lp)));
            }
        }
    }

    fn read_uleb128(data: &[u8], off: &mut usize) -> Option<u64> {
        let mut result = 0u64;
        let mut shift = 0u32;
        loop {
            let &byte = data.get(*off)?;
            *off += 1;
            result |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Some(result);
            }
            shift += 7;
            if shift >= 64 {
                return None;
            }
        }
    }

    fn read_sleb128(data: &[u8], off: &mut usize) -> Option<i64> {
        let mut result = 0i64;
        let mut shift = 0u32;
        loop {
            let &byte = data.get(*off)?;
            *off += 1;
            result |= i64::from(byte & 0x7f) << shift;
            shift += 7;
            if byte & 0x80 == 0 {
                if shift < 64 && (byte & 0x40) != 0 {
                    result |= !0i64 << shift;
                }
                return Some(result);
            }
            if shift >= 64 {
                return None;
            }
        }
    }

    fn read_encoded(data: &[u8], off: &mut usize, enc: u8, base_vaddr: u64) -> Option<u64> {
        if enc == 0xff {
            return None;
        }
        let field_vaddr = base_vaddr.wrapping_add(*off as u64);
        let raw: i64 = match enc & 0x0f {
            0x00 | 0x04 => {
                let b: [u8; 8] = data.get(*off..*off + 8)?.try_into().ok()?;
                *off += 8;
                u64::from_le_bytes(b) as i64
            }
            0x01 => Self::read_uleb128(data, off)? as i64,
            0x02 => {
                let b: [u8; 2] = data.get(*off..*off + 2)?.try_into().ok()?;
                *off += 2;
                i64::from(u16::from_le_bytes(b))
            }
            0x03 => {
                let b: [u8; 4] = data.get(*off..*off + 4)?.try_into().ok()?;
                *off += 4;
                i64::from(u32::from_le_bytes(b))
            }
            0x09 => Self::read_sleb128(data, off)?,
            0x0a => {
                let b: [u8; 2] = data.get(*off..*off + 2)?.try_into().ok()?;
                *off += 2;
                i64::from(i16::from_le_bytes(b))
            }
            0x0b => {
                let b: [u8; 4] = data.get(*off..*off + 4)?.try_into().ok()?;
                *off += 4;
                i64::from(i32::from_le_bytes(b))
            }
            0x0c => {
                let b: [u8; 8] = data.get(*off..*off + 8)?.try_into().ok()?;
                *off += 8;
                i64::from_le_bytes(b)
            }
            _ => return None,
        };
        match enc & 0x70 {
            0x00 => Some(raw as u64),
            0x10 => Some(field_vaddr.wrapping_add_signed(raw)),
            _ => Some(raw as u64),
        }
    }
}
