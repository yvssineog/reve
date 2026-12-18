//! Facts about the ELF fixtures in `tests/fixtures`, asserted through the public API.

use std::{fs, path::Path};

use reve_analysis::{BinaryAnalyzer, ElfImage};
use reve_model::{Address, Program, ReferenceKind};

const PIE_BASE: u64 = 0x0010_0000;

const INIT_ARRAY: u64 = 0x3d88;
const TABLE: u64 = 0x3da0;
/// File offset and link-time value of each `R_X86_64_RELATIVE` slot in `.init_array` and `table`.
const POINTER_SLOTS: [(usize, u64); 5] = [
    (0x2d88, 0x1210),
    (0x2d90, 0x10b0),
    (0x2da0, 0x1220),
    (0x2da8, 0x1230),
    (0x2db0, 0x1240),
];
const EH_FRAME_OFFSET: usize = 0x20b0;

fn fixture(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    fs::read(path).unwrap()
}

fn analyze(bytes: &[u8]) -> Program {
    let elf = ElfImage::parse("fixture".into(), bytes).unwrap();
    BinaryAnalyzer::analyze_image(&elf)
}

/// The shape lld emits: the value lives only in the relocation addend.
fn zero_pointer_slots(bytes: &mut [u8]) {
    for (offset, link_value) in POINTER_SLOTS {
        assert_eq!(bytes[offset..offset + 8], link_value.to_le_bytes());
        bytes[offset..offset + 8].fill(0);
    }
}

fn pointer_targets(program: &Program, first_slot: u64, slots: u64) -> Vec<u64> {
    (0..slots)
        .filter_map(|slot| {
            program
                .references
                .from(Address(first_slot + slot * 8))
                .find(|reference| reference.kind == ReferenceKind::Data)
        })
        .map(|reference| reference.to.0)
        .collect()
}

#[test]
fn relocated_pointers_reference_their_targets_when_the_linker_left_the_slots_zero() {
    let mut bytes = fixture("sample-pie-stripped");
    zero_pointer_slots(&mut bytes);

    let program = analyze(&bytes);

    assert_eq!(
        pointer_targets(&program, PIE_BASE + INIT_ARRAY, 2),
        [PIE_BASE + 0x1210, PIE_BASE + 0x10b0]
    );
    assert_eq!(
        pointer_targets(&program, PIE_BASE + TABLE, 3),
        [PIE_BASE + 0x1220, PIE_BASE + 0x1230, PIE_BASE + 0x1240]
    );
}

#[test]
fn constructor_is_discovered_through_init_array_alone() {
    let mut bytes = fixture("sample-pie-stripped");
    zero_pointer_slots(&mut bytes);
    // A zero length where the first CIE starts terminates `.eh_frame`, so no FDE names a function.
    bytes[EH_FRAME_OFFSET..EH_FRAME_OFFSET + 4].fill(0);

    let program = analyze(&bytes);

    let entries: Vec<u64> = program.functions.iter().map(|f| f.entry.0).collect();
    assert!(!entries.contains(&(PIE_BASE + 0x1220)), "an FDE survived");
    assert!(entries.contains(&(PIE_BASE + 0x10b0)), "{entries:#x?}");
}

#[test]
fn packed_relative_relocations_are_applied() {
    let elf = ElfImage::parse("fixture".into(), &fixture("sample-pie-relr")).unwrap();

    // `.init_array`, `.fini_array` and `table`, then `__dso_handle`, which only the second
    // bitmap word of `.relr.dyn` reaches.
    for (slot, target) in [
        (0x3d58, 0x1210),
        (0x3d60, 0x10b0),
        (0x3d68, 0x11d0),
        (0x3d70, 0x1220),
        (0x3d78, 0x1230),
        (0x3d80, 0x1240),
        (0x4008, 0x4008),
    ] {
        assert_eq!(
            elf.read_u64(PIE_BASE + slot),
            Some(PIE_BASE + target),
            "{slot:#x}"
        );
    }
}

#[test]
fn only_symbols_that_name_an_address_are_loaded() {
    const SYMTAB_OFFSET: usize = 0x3040;
    const STT_SECTION: u8 = 3;
    const STT_TLS: u8 = 6;
    const SHN_ABS: u16 = 0xfff1;

    let mut bytes = fixture("sample-pie");
    let mut retype = |index: usize, value: u64, st_type: Option<u8>, shndx: Option<u16>| {
        let entry = SYMTAB_OFFSET + index * 24;
        assert_eq!(bytes[entry + 8..entry + 16], value.to_le_bytes());
        if let Some(st_type) = st_type {
            bytes[entry + 4] = (bytes[entry + 4] & 0xf0) | st_type;
        }
        if let Some(shndx) = shndx {
            bytes[entry + 6..entry + 8].copy_from_slice(&shndx.to_le_bytes());
        }
    };
    retype(11, 0x402c, Some(STT_TLS), None);
    retype(12, 0x3da0, None, Some(SHN_ABS));
    retype(17, 0x4028, Some(STT_SECTION), None);

    let elf = ElfImage::parse("fixture".into(), &bytes).unwrap();

    let loaded = |names: [&'static str; 5]| -> Vec<&str> {
        let is_loaded = |name: &&str| elf.symbols.iter().any(|s| s.raw_name == *name);
        names.into_iter().filter(is_loaded).collect()
    };
    assert_eq!(
        loaded(["sample.c", "crtstuff.c", "started", "table", "completed.0"]),
        [""; 0]
    );
    let kept = [
        "main",
        "on_load",
        "_IO_stdin_used",
        "__dso_handle",
        "stderr",
    ];
    assert_eq!(loaded(kept), kept);
}
