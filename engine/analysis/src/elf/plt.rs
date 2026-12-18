use std::collections::{BTreeMap, BTreeSet};

use reve_model::Address;

use crate::{
    elf::{PltThunk, Section},
    symbols::Demangler,
};

pub(crate) struct PltResolver;

impl PltResolver {
    pub(crate) fn resolve(
        sections: &[Section],
        got_imports: &BTreeMap<Address, String>,
    ) -> Vec<PltThunk> {
        let mut thunks = Vec::new();
        let mut seen = BTreeSet::new();

        for section in sections {
            if !matches!(section.name.as_str(), ".plt" | ".plt.sec" | ".plt.got") {
                continue;
            }
            let stride = usize::try_from(section.entsize)
                .ok()
                .filter(|&entsize| entsize != 0)
                .unwrap_or(16);
            let mut offset = 0usize;
            while offset < section.data.len() {
                let chunk_end = (offset + stride).min(section.data.len());
                let Some(stub_vaddr) = section.vaddr.checked_add(offset as u64) else {
                    break;
                };
                let chunk = &section.data[offset..chunk_end];
                if let Some(got_target) = Self::find_rip_jmp_target(stub_vaddr, chunk)
                    && let Some(symbol) = got_imports.get(&Address(got_target))
                {
                    let addr = Address(stub_vaddr);
                    if seen.insert(addr) {
                        thunks.push(PltThunk {
                            address: addr,
                            size: (chunk_end - offset) as u64,
                            got_slot: Address(got_target),
                            symbol: symbol.clone(),
                            demangled: Demangler::demangle(symbol),
                        });
                    }
                }
                offset += stride;
            }
        }
        thunks.sort_unstable_by_key(|thunk| thunk.address);
        thunks
    }

    /// Matches `[endbr64]? [bnd]? FF 25 <disp32>` inside a PLT stub and returns `rip + disp32`.
    fn find_rip_jmp_target(stub_vaddr: u64, bytes: &[u8]) -> Option<u64> {
        let mut i = 0;
        if bytes.get(i..i + 4) == Some(&[0xf3, 0x0f, 0x1e, 0xfa]) {
            i += 4;
        }
        if bytes.get(i) == Some(&0xf2) {
            i += 1;
        }
        if bytes.get(i..i + 2) != Some(&[0xff, 0x25]) {
            return None;
        }
        let disp_bytes: [u8; 4] = bytes.get(i + 2..i + 6)?.try_into().ok()?;
        let disp = i32::from_le_bytes(disp_bytes) as i64;
        let next_rip = stub_vaddr.checked_add((i + 6) as u64)?;
        Some(next_rip.wrapping_add_signed(disp))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_classic_and_cet_plt_jumps() {
        let classic = [0xff, 0x25, 0x12, 0x34, 0x00, 0x00, 0x68, 0x00];
        assert_eq!(
            PltResolver::find_rip_jmp_target(0x401000, &classic),
            Some(0x404418)
        );

        let cet = [
            0xf3, 0x0f, 0x1e, 0xfa, 0xf2, 0xff, 0x25, 0x00, 0x20, 0x00, 0x00,
        ];
        assert_eq!(
            PltResolver::find_rip_jmp_target(0x401000, &cet),
            Some(0x40300b)
        );
    }

    fn plt_section(name: &str, vaddr: u64, entsize: u64, data: Vec<u8>) -> Section {
        Section {
            name: name.into(),
            vaddr,
            size: data.len() as u64,
            entsize,
            exec: true,
            write: false,
            data,
        }
    }

    #[test]
    fn stubs_at_the_top_of_the_address_space_are_skipped() {
        let mut data = vec![0x90; 32];
        data[..6].copy_from_slice(&[0xff, 0x25, 0x00, 0x00, 0x00, 0x00]);
        for vaddr in [u64::MAX - 3, u64::MAX - 15] {
            let section = plt_section(".plt", vaddr, 16, data.clone());
            assert!(PltResolver::resolve(&[section], &BTreeMap::new()).is_empty());
        }
    }

    #[test]
    fn walks_plt_got_by_its_entry_size() {
        let got_imports = BTreeMap::from([
            (Address(0x3ff0), "second".to_owned()),
            (Address(0x3ff8), "first".to_owned()),
        ]);
        let stubs = |section: Section| -> Vec<(u64, u64, String)> {
            PltResolver::resolve(&[section], &got_imports)
                .into_iter()
                .map(|thunk| (thunk.address.0, thunk.size, thunk.symbol))
                .collect()
        };

        // endbr64; jmp [rip + disp32]; nop word [rax + rax]
        let cet = [
            0xf3, 0x0f, 0x1e, 0xfa, 0xff, 0x25, 0x8e, 0x2f, 0x00, 0x00, 0x66, 0x0f, 0x1f, 0x44,
            0x00, 0x00, 0xf3, 0x0f, 0x1e, 0xfa, 0xff, 0x25, 0x76, 0x2f, 0x00, 0x00, 0x66, 0x0f,
            0x1f, 0x44, 0x00, 0x00,
        ];
        assert_eq!(
            stubs(plt_section(".plt.got", 0x1060, 16, cet.to_vec())),
            [
                (0x1060, 16, "first".to_owned()),
                (0x1070, 16, "second".to_owned())
            ]
        );

        // jmp [rip + disp32]; nop
        let classic = [
            0xff, 0x25, 0x92, 0x2f, 0x00, 0x00, 0x66, 0x90, 0xff, 0x25, 0x82, 0x2f, 0x00, 0x00,
            0x66, 0x90,
        ];
        assert_eq!(
            stubs(plt_section(".plt.got", 0x1060, 8, classic.to_vec())),
            [
                (0x1060, 8, "first".to_owned()),
                (0x1068, 8, "second".to_owned())
            ]
        );
    }
}
