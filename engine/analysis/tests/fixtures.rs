//! Facts about the ELF fixtures in `tests/fixtures`, asserted through the public API.

use std::{collections::BTreeSet, fs, path::Path};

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

/// What `nm` and `objdump` report for a fixture, at the addresses it is loaded at.
struct Facts {
    fixture: &'static str,
    functions: &'static [(&'static str, u64)],
    imports: &'static [(&'static str, u64)],
    /// The indirect jump in `mix` and the targets in its jump table, sorted.
    switch: (u64, [u64; 7]),
    /// `table` and the addresses of `twice`, `negate` and `square` in it.
    table: (u64, [u64; 3]),
}

const NOPIE: Facts = Facts {
    fixture: "sample-nopie",
    functions: &[
        ("_init", 0x401000),
        ("on_load", 0x401070),
        ("main", 0x401080),
        ("_start", 0x4010f0),
        ("_dl_relocate_static_pie", 0x401120),
        ("deregister_tm_clones", 0x401130),
        ("register_tm_clones", 0x401160),
        ("__do_global_dtors_aux", 0x4011a0),
        ("frame_dummy", 0x4011d0),
        ("twice", 0x4011e0),
        ("negate", 0x4011f0),
        ("square", 0x401200),
        ("mix", 0x401210),
        ("fail.constprop.0", 0x401250),
        ("_fini", 0x401278),
    ],
    imports: &[
        ("abort", 0x401030),
        ("__printf_chk", 0x401040),
        ("fwrite", 0x401050),
    ],
    switch: (
        0x40121b,
        [
            0x401222, 0x401227, 0x401232, 0x401236, 0x40123a, 0x40123e, 0x401244,
        ],
    ),
    table: (0x402050, [0x4011e0, 0x4011f0, 0x401200]),
};

const PIE: Facts = Facts {
    fixture: "sample-pie",
    functions: &[
        ("_init", 0x101000),
        ("on_load", 0x1010b0),
        ("main", 0x1010c0),
        ("_start", 0x101130),
        ("deregister_tm_clones", 0x101160),
        ("register_tm_clones", 0x101190),
        ("__do_global_dtors_aux", 0x1011d0),
        ("frame_dummy", 0x101210),
        ("twice", 0x101220),
        ("negate", 0x101230),
        ("square", 0x101240),
        ("mix", 0x101250),
        ("fail.constprop.0", 0x1012a0),
        ("_fini", 0x1012c8),
    ],
    imports: &[
        ("__cxa_finalize", 0x101060),
        ("abort", 0x101070),
        ("__printf_chk", 0x101080),
        ("fwrite", 0x101090),
    ],
    switch: (
        0x101269,
        [
            0x10126c, 0x101271, 0x10127c, 0x101280, 0x101284, 0x101288, 0x10128e,
        ],
    ),
    table: (0x103da0, [0x101220, 0x101230, 0x101240]),
};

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

/// Name and entry of each function that is in the `<EXTERNAL>` namespace or not, in entry order.
fn functions(program: &Program, external: bool) -> Vec<(&str, u64)> {
    program
        .functions
        .iter()
        .filter(|function| (function.namespace == ["<EXTERNAL>"]) == external)
        .map(|function| (function.name.as_str(), function.entry.0))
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
fn functions_without_unwind_entries_are_found_through_pointers_to_them() {
    let mut bytes = fixture("sample-pie-stripped");
    zero_pointer_slots(&mut bytes);
    // A zero length where the first CIE starts terminates `.eh_frame`, so no FDE names a function.
    bytes[EH_FRAME_OFFSET..EH_FRAME_OFFSET + 4].fill(0);

    let program = analyze(&bytes);

    let entries: Vec<u64> = program.functions.iter().map(|f| f.entry.0).collect();
    // `on_load` from `.init_array`, then `twice`, `negate` and `square` from `table`.
    for entry in [0x10b0, 0x1220, 0x1230, 0x1240] {
        assert!(entries.contains(&(PIE_BASE + entry)), "{entries:#x?}");
    }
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

#[test]
fn symbols_name_every_function_and_main_is_the_start() {
    for facts in [NOPIE, PIE] {
        let program = analyze(&fixture(facts.fixture));
        let main = facts.functions.iter().find(|(name, _)| *name == "main");

        let mut named = functions(&program, false);
        // The first PLT entry is code no symbol names.
        named.retain(|(name, _)| !name.starts_with("FUN_"));
        assert_eq!(named, facts.functions, "{}", facts.fixture);
        assert_eq!(
            program.start.map(|start| start.0),
            main.map(|&(_, entry)| entry),
            "{}",
            facts.fixture
        );
    }
}

#[test]
fn plt_entries_are_thunks_named_after_their_imports() {
    for facts in [NOPIE, PIE] {
        let program = analyze(&fixture(facts.fixture));

        assert_eq!(
            functions(&program, true),
            facts.imports,
            "{}",
            facts.fixture
        );
        for &(name, entry) in facts.imports {
            assert!(program.imports.is_import_thunk(Address(entry)), "{name}");
        }
    }
}

#[test]
fn switch_in_mix_jumps_to_its_seven_cases() {
    for facts in [NOPIE, PIE] {
        let program = analyze(&fixture(facts.fixture));
        let (dispatch, cases) = facts.switch;

        let targets: Vec<u64> = program
            .references
            .from(Address(dispatch))
            .filter(|reference| reference.kind == ReferenceKind::ComputedJump)
            .map(|reference| reference.to.0)
            .collect();
        assert_eq!(targets, cases, "{}", facts.fixture);
    }
}

#[test]
fn table_references_the_functions_it_points_to() {
    for facts in [NOPIE, PIE] {
        let program = analyze(&fixture(facts.fixture));
        let (table, targets) = facts.table;

        assert_eq!(
            pointer_targets(&program, table, 3),
            targets,
            "{}",
            facts.fixture
        );
    }
}

#[test]
fn stripped_pie_has_the_same_function_entries() {
    // Without its symbol nothing says that `mix.cold`, which has its own FDE, belongs to `mix`.
    const MIX_COLD: u64 = 0x1010a0;
    let entries = |name| -> BTreeSet<u64> {
        let program = analyze(&fixture(name));
        program.functions.iter().map(|f| f.entry.0).collect()
    };

    let mut expected = entries("sample-pie");
    assert!(expected.insert(MIX_COLD));
    assert_eq!(entries("sample-pie-stripped"), expected);
}

#[test]
fn stripped_pie_entry_points_are_named_as_ghidra_names_them() {
    let program = analyze(&fixture("sample-pie-stripped"));

    let names: Vec<(&str, u64)> = program
        .functions
        .iter()
        .filter(|f| f.namespace.is_empty() && !f.name.starts_with("FUN_"))
        .map(|f| (f.name.as_str(), f.entry.0))
        .collect();
    assert_eq!(
        names,
        [
            ("_DT_INIT", 0x101000),
            ("_INIT_1", 0x1010b0),
            ("entry", 0x101130),
            ("_FINI_0", 0x1011d0),
            ("_INIT_0", 0x101210),
            ("_DT_FINI", 0x1012c8),
        ]
    );
}

#[test]
fn debug_information_names_functions_and_types_their_parameters() {
    let program = analyze(&fixture("sample-debug"));
    let declared = |name: &str| {
        let function = program
            .functions
            .iter()
            .find(|f| f.name == name)
            .expect(name);
        let signature = function.signature.as_ref().unwrap();
        (signature.declared, signature.declaration(name))
    };
    for declaration in [
        "long shift(point * self, uint flags, uint color)",
        "double scale(point * from, double by, ulong times)",
        "int log_line(char * format, ...)",
        "int main(int argc, char * * argv)",
    ] {
        let name = declaration[..declaration.find('(').unwrap()]
            .rsplit(' ')
            .next()
            .unwrap();
        assert_eq!(declared(name), (true, declaration.to_owned()));
    }
    assert!(
        !declared("by_value").0,
        "a struct takes more than one register"
    );
}
