use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use rayon::prelude::*;
use reve_model::{
    Address, Function, Instruction, Program, Reference, ReferenceKind, References, Site,
};

use crate::{
    elf::{DiscoveredFunction, ElfError, ElfImage, MemorySegment, X86_64_ARCH_ID},
    passes::{
        analyzed_function::AnalyzedFunction,
        constants::{ConstantPropagator, PropagationResult},
        control_flow::FunctionDecoder,
        decoded_function::DecodedFunction,
        discovery::FunctionDiscoverer,
        in_ranges, merge_ranges,
        noreturn::Noreturn,
        ownership,
        references::ReferenceCollector,
        signatures::SignatureAnalyzer,
        sized_ranges,
        start::StartResolver,
        string_table::StringTable,
        strings::StringScanner,
        switches::{SwitchAnalyzer, Switches},
        uncovered::UncoveredCode,
    },
    x86::formatter::InstructionFormatter,
};

/// Bounds the decoding of nested switches, each level of which takes one more round.
const MAX_SWITCH_ROUNDS: usize = 16;

struct FunctionAnalyzer<'a> {
    elf: &'a ElfImage,
    decoder: FunctionDecoder<'a>,
    signatures: SignatureAnalyzer,
    switches: SwitchAnalyzer<'a>,
    references: ReferenceCollector<'a>,
    strings: StringScanner<'a>,
}

impl<'a> FunctionAnalyzer<'a> {
    fn analyze(
        &self,
        discovered: DiscoveredFunction,
        next_entry: Option<Address>,
        is_noreturn: bool,
    ) -> AnalyzedFunction {
        let Some(seg) = self.elf.segment_at(discovered.entry.0) else {
            let (plate, signature) = self.signatures.build(&discovered, &[], is_noreturn);
            return AnalyzedFunction {
                function: Function {
                    name: discovered.name,
                    namespace: discovered.namespace,
                    entry: discovered.entry,
                    size: discovered.size,
                    instructions: Vec::new(),
                    plate,
                    signature: Some(signature),
                    decompilation: None,
                },
                references: Vec::new(),
                unbounded_switches: Vec::new(),
            };
        };

        let bound_end = if discovered.size > 0 {
            let sym_end = discovered.entry.0.saturating_add(discovered.size);
            match next_entry {
                Some(next) if next.0 > discovered.entry.0 => sym_end.min(next.0),
                _ => sym_end,
            }
        } else {
            match next_entry {
                Some(next) if next.0 > discovered.entry.0 => next.0,
                _ => seg.end(),
            }
        }
        .min(seg.end());

        // A PLT stub ends at its jump; the lazy-binding tail after it is not part of the thunk.
        let has_known_size = discovered.size > 0 && !discovered.is_thunk;
        let (mut decoded, prop, switches) =
            self.decode_with_switches(seg, discovered.entry.0, bound_end, has_known_size);
        decoded.drop_padding(switches.cases.iter().map(|case| case.to.0), |insn| {
            self.decoder.falls_through(insn)
        });
        let (plate, mut signature) =
            self.signatures
                .build(&discovered, decoded.body(), is_noreturn);
        if let Some(declaration) = self.elf.declarations.get(&discovered.entry) {
            declaration.apply_to(&mut signature);
        }

        let mut formatter = InstructionFormatter::new();
        let mut instructions = Vec::with_capacity(decoded.instructions().len());
        let mut refs = Vec::new();
        let mut body_size = 0u64;

        for instr in decoded.instructions() {
            let addr = instr.ip();
            let len = instr.len();
            body_size += len as u64;
            let raw_bytes = self.elf.read_bytes(addr, len).unwrap_or(&[]).to_vec();
            let (mnemonic, operands) = formatter.format(instr);

            let instr_refs = self.references.collect_instruction(instr);
            let mut previews = Vec::new();
            for r in &instr_refs {
                if !r.kind.is_call()
                    && !r.kind.is_jump()
                    && r.kind != ReferenceKind::ThunkReference
                    && let Some(preview) = self.strings.preview(r.to.0)
                    && !previews.contains(&preview)
                {
                    previews.push(preview);
                }
            }
            if let Some(propagated) = prop.strings.get(&addr) {
                for preview in propagated {
                    if !previews.contains(preview) {
                        previews.push(preview.clone());
                    }
                }
            }
            refs.extend(instr_refs);

            instructions.push(Instruction {
                address: Address(addr),
                size: len as u32,
                mnemonic,
                operands,
                bytes: raw_bytes,
                comment: None,
                strings: previews,
            });
        }

        for (from, to) in prop.computed_calls {
            refs.push(Reference {
                from: Site::Memory(Address(from)),
                operand: 0,
                to: Address(to),
                kind: ReferenceKind::ComputedCall,
            });
        }
        refs.extend(switches.cases);

        AnalyzedFunction {
            function: Function {
                name: discovered.name,
                namespace: discovered.namespace,
                entry: discovered.entry,
                size: body_size,
                instructions,
                plate,
                signature: Some(signature),
                decompilation: None,
            },
            references: refs,
            unbounded_switches: switches.unbounded,
        }
    }

    /// Repeats until no case is new: a switch leads to code and constants the next one can need.
    fn decode_with_switches(
        &self,
        seg: &MemorySegment,
        entry: u64,
        bound_end: u64,
        has_known_size: bool,
    ) -> (DecodedFunction, PropagationResult, Switches) {
        let mut missing_cases = BTreeSet::new();
        let mut known = Switches::default();
        let mut rounds = 0..MAX_SWITCH_ROUNDS;
        loop {
            let decoded =
                self.decoder
                    .decode(seg, entry, bound_end, has_known_size, &missing_cases);
            let prop = ConstantPropagator::new(self.elf).run(&decoded, &known.cases);
            let switches =
                self.switches
                    .recover(&decoded, &prop.indirect_branch_states, has_known_size);
            if switches.cases.len() <= known.cases.len() || rounds.next().is_none() {
                return (decoded, prop, switches);
            }
            missing_cases.extend(
                switches
                    .cases
                    .iter()
                    .map(|reference| reference.to.0)
                    .filter(|&case| !decoded.contains(case)),
            );
            known = switches;
        }
    }
}

/// Loads and statically analyzes Linux ELF64 x86-64 binaries into a `Program`.
pub struct BinaryAnalyzer;

impl BinaryAnalyzer {
    pub fn load(path: impl AsRef<Path>) -> Result<ElfImage, ElfError> {
        ElfImage::load(path.as_ref())
    }

    pub fn analyze_file(path: impl AsRef<Path>) -> Result<Program, ElfError> {
        let elf = Self::load(path)?;
        Ok(Self::analyze_image(&elf))
    }

    pub fn analyze_image(elf: &ElfImage) -> Program {
        let discoverer = FunctionDiscoverer::new(elf);
        let mut found_entries = BTreeSet::new();
        loop {
            let (functions, noreturn) = discoverer.discover(&found_entries);
            let sized = sized_ranges(functions.values());
            let results = Self::analyze_functions(elf, functions, &noreturn);
            let code = Self::code_ranges(&results);
            let references: Vec<Reference> = results
                .iter()
                .flat_map(|result| &result.references)
                .copied()
                .collect();
            let known = found_entries.len();
            let mut covered = [code.as_slice(), &sized].concat();
            covered.sort_unstable();
            let covered = merge_ranges(covered);
            found_entries.extend(UncoveredCode::new(elf, &covered).entries(&references));
            if found_entries.len() == known {
                return Self::program(elf, results, references, &code, &noreturn);
            }
        }
    }

    fn analyze_functions(
        elf: &ElfImage,
        functions: BTreeMap<Address, DiscoveredFunction>,
        noreturn: &Noreturn,
    ) -> Vec<AnalyzedFunction> {
        let sized_ranges = sized_ranges(functions.values());
        let entries: BTreeSet<Address> = functions.keys().copied().collect();
        let sorted_entries: Vec<Address> = functions.keys().copied().collect();
        let functions: Vec<DiscoveredFunction> = functions.into_values().collect();
        let worker = FunctionAnalyzer {
            elf,
            decoder: FunctionDecoder::new(elf, &entries, &sized_ranges, noreturn),
            signatures: SignatureAnalyzer::new(elf, &functions),
            switches: SwitchAnalyzer::new(elf),
            references: ReferenceCollector::new(elf),
            strings: StringScanner::new(elf),
        };
        let mut results: Vec<AnalyzedFunction> = functions
            .into_par_iter()
            .enumerate()
            .map(|(idx, discovered)| {
                let next_entry = sorted_entries.get(idx + 1).copied();
                worker.analyze(
                    discovered,
                    next_entry,
                    noreturn.contains(sorted_entries[idx]),
                )
            })
            .collect();
        ownership::settle(&mut results);
        results
    }

    fn code_ranges(results: &[AnalyzedFunction]) -> Vec<(u64, u64)> {
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        for insn in results
            .iter()
            .flat_map(|result| &result.function.instructions)
        {
            let start = insn.address.0;
            let end = start.saturating_add(u64::from(insn.size));
            match ranges.last_mut() {
                Some(last) if last.1 == start => last.1 = end,
                _ => ranges.push((start, end)),
            }
        }
        ranges.sort_unstable_by_key(|&(start, _)| start);
        merge_ranges(ranges)
    }

    fn program(
        elf: &ElfImage,
        results: Vec<AnalyzedFunction>,
        mut references: Vec<Reference>,
        code: &[(u64, u64)],
        noreturn: &Noreturn,
    ) -> Program {
        let entries: BTreeSet<Address> =
            results.iter().map(|result| result.function.entry).collect();
        let mut call_returns: Vec<Address> = noreturn.calls().iter().copied().collect();
        let mut unbounded_switches = Vec::new();
        for result in &results {
            call_returns.extend(Self::tail_calls(result, &entries));
            unbounded_switches.extend(&result.unbounded_switches);
        }
        call_returns.sort_unstable();
        call_returns.dedup();
        unbounded_switches.sort_unstable();
        ReferenceCollector::new(elf).collect_data_and_entry_refs(&entries, &mut references);
        references.retain(|r| in_ranges(code, r.to.0) || elf.is_readable_data(r.to.0));
        let strings = StringTable::new(elf).strings(&mut references);
        let functions: Vec<Function> = results.into_iter().map(|result| result.function).collect();

        Program {
            name: elf.name.clone(),
            architecture: X86_64_ARCH_ID.into(),
            start: Self::resolve_start(elf, &functions, &entries),
            functions,
            bookmarks: Vec::new(),
            history: Vec::new(),
            references: References::new(references),
            strings,
            imports: elf.imports.clone(),
            call_returns,
            unbounded_switches,
            sha256: elf.sha256,
        }
    }

    /// Jumps to another function, apart from the one a thunk starts with.
    fn tail_calls(
        analyzed: &AnalyzedFunction,
        entries: &BTreeSet<Address>,
    ) -> impl Iterator<Item = Address> {
        let entry = analyzed.function.entry;
        analyzed
            .references
            .iter()
            .filter_map(move |r| match r.from {
                Site::Memory(from)
                    if r.kind == ReferenceKind::UnconditionalJump
                        && from != entry
                        && r.to != entry
                        && entries.contains(&r.to) =>
                {
                    Some(from)
                }
                _ => None,
            })
    }

    fn resolve_start(
        elf: &ElfImage,
        functions: &[Function],
        func_entries: &BTreeSet<Address>,
    ) -> Option<Address> {
        let mut global_names: Vec<(&str, Address)> = Vec::new();
        for f in functions {
            if f.namespace.is_empty() {
                global_names.push((f.name.as_str(), f.entry));
            }
        }
        for sym in &elf.symbols {
            if func_entries.contains(&sym.address)
                && sym
                    .demangled
                    .as_ref()
                    .is_none_or(|d| d.namespace.is_empty())
            {
                global_names.push((sym.raw_name.as_str(), sym.address));
            }
        }
        global_names.push(("entry", elf.entry_point));
        StartResolver::resolve(global_names, elf.lowest_executable(), elf.lowest_loaded())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use reve_model::CallingConvention;

    use super::*;
    use crate::{elf::Symbol, symbols::Demangler};

    /// An executable segment of `int3` with `chunks` of code placed at their addresses.
    pub(crate) fn code_segment(vaddr: u64, len: usize, chunks: &[(u64, &[u8])]) -> MemorySegment {
        let mut data = vec![0xcc; len];
        for &(at, bytes) in chunks {
            let offset = (at - vaddr) as usize;
            data[offset..offset + bytes.len()].copy_from_slice(bytes);
        }
        MemorySegment {
            vaddr,
            mem_size: len as u64,
            data,
            read: true,
            write: false,
            exec: true,
        }
    }

    pub(crate) fn data_segment(vaddr: u64, data: Vec<u8>) -> MemorySegment {
        MemorySegment {
            vaddr,
            mem_size: data.len() as u64,
            data,
            read: true,
            write: false,
            exec: false,
        }
    }

    fn targets(program: &Program, from: u64, kind: ReferenceKind) -> Vec<u64> {
        program
            .references
            .from(Address(from))
            .filter(|reference| reference.kind == kind)
            .map(|reference| reference.to.0)
            .collect()
    }

    pub(crate) fn function_symbol(name: &str, address: u64, size: u64) -> Symbol {
        Symbol {
            address: Address(address),
            size,
            raw_name: name.into(),
            demangled: None,
            is_function: true,
            is_dynamic: false,
        }
    }

    #[test]
    fn a_jump_to_another_function_ends_its_caller_unless_it_is_all_a_thunk_does() {
        let elf = ElfImage {
            segments: vec![code_segment(
                0x1000,
                0x30,
                &[
                    // push rax; pop rax; jmp 0x1020
                    (0x1000, &[0x50, 0x58, 0xe9, 0x19, 0x00, 0x00, 0x00]),
                    // jmp 0x1020
                    (0x1010, &[0xe9, 0x0b, 0x00, 0x00, 0x00]),
                    (0x1020, &[0xc3]),
                ],
            )],
            symbols: vec![
                function_symbol("caller", 0x1000, 7),
                function_symbol("thunk", 0x1010, 5),
                function_symbol("callee", 0x1020, 1),
            ],
            ..Default::default()
        };

        let program = BinaryAnalyzer::analyze_image(&elf);

        assert_eq!(program.call_returns, [Address(0x1002)]);
    }

    #[test]
    fn a_switch_without_a_size_check_ends_with_its_function_and_carries_constants() {
        let table = [-0x2fe6i32, -0x2fe3, -0x1000]
            .map(i32::to_le_bytes)
            .concat();
        let elf = ElfImage {
            segments: vec![
                code_segment(
                    0x2000,
                    0x1001,
                    &[
                        (
                            0x2000,
                            &[
                                // lea rbx, [rip + 0xff9]; movzx eax, byte ptr [rdi]
                                0x48, 0x8d, 0x1d, 0xf9, 0x0f, 0x00, 0x00, 0x0f, 0xb6, 0x07,
                                // lea rcx, [rip + 0x2fef]; movsxd rax, [rcx + rax*4]
                                0x48, 0x8d, 0x0d, 0xef, 0x2f, 0x00, 0x00, 0x48, 0x63, 0x04, 0x81,
                                // add rax, rcx; jmp rax
                                0x48, 0x01, 0xc8, 0xff, 0xe0,
                                // case 0: call rbx; ret; case 1: ret
                                0xff, 0xd3, 0xc3, 0xc3,
                            ],
                        ),
                        (0x3000, &[0xc3]),
                    ],
                ),
                data_segment(0x5000, table),
            ],
            symbols: vec![
                function_symbol("f", 0x2000, 0x1e),
                function_symbol("g", 0x3000, 1),
            ],
            ..Default::default()
        };

        let program = BinaryAnalyzer::analyze_image(&elf);

        assert_eq!(
            targets(&program, 0x2018, ReferenceKind::ComputedJump),
            [0x201a, 0x201d]
        );
        assert_eq!(program.unbounded_switches, [Address(0x2018)]);
        assert_eq!(
            targets(&program, 0x201a, ReferenceKind::ComputedCall),
            [0x3000]
        );
    }

    #[test]
    fn a_switch_that_gcc_did_not_optimize_is_recovered() {
        let table = [-0x2fd6i32, -0x2fd5, -0x2fd4]
            .map(i32::to_le_bytes)
            .concat();
        let elf = ElfImage {
            segments: vec![
                code_segment(
                    0x2000,
                    0x2e,
                    &[(
                        0x2000,
                        &[
                            // cmp dword ptr [rbp - 4], 2; ja 0x202d; mov eax, [rbp - 4]
                            0x83, 0x7d, 0xfc, 0x02, 0x77, 0x27, 0x8b, 0x45, 0xfc,
                            // lea rdx, [rax*4]; lea rax, [rip + 0x2fe8]; mov eax, [rdx + rax]
                            0x48, 0x8d, 0x14, 0x85, 0x00, 0x00, 0x00, 0x00, 0x48, 0x8d, 0x05, 0xe8,
                            0x2f, 0x00, 0x00, 0x8b, 0x04, 0x02,
                            // cdqe; lea rdx, [rip + 0x2fdc]; add rax, rdx; notrack jmp rax
                            0x48, 0x98, 0x48, 0x8d, 0x15, 0xdc, 0x2f, 0x00, 0x00, 0x48, 0x01, 0xd0,
                            0x3e, 0xff, 0xe0, //
                            0xc3, 0xc3, 0xc3, 0xc3,
                        ],
                    )],
                ),
                data_segment(0x5000, table),
            ],
            symbols: vec![function_symbol("f", 0x2000, 0x2e)],
            ..Default::default()
        };

        let program = BinaryAnalyzer::analyze_image(&elf);

        assert_eq!(
            targets(&program, 0x2027, ReferenceKind::ComputedJump),
            [0x202a, 0x202b, 0x202c]
        );
        assert!(program.unbounded_switches.is_empty());
    }

    #[test]
    fn constants_propagate_from_the_entry_when_a_cold_block_sits_below_it() {
        // A `ret` far below the entry, then a `nop` that runs straight into it.
        for (cold, cold_code, js_rel32) in [
            (0x1000, 0xc3, [0xf1, 0xef, 0xff, 0xff]),
            (0x1fff, 0x90, [0xf0, 0xff, 0xff, 0xff]),
        ] {
            // lea rax, [rip + 0xff9]; test edi, edi; js cold; call rax; ret
            let mut body = vec![
                0x48, 0x8d, 0x05, 0xf9, 0x0f, 0x00, 0x00, 0x85, 0xff, 0x0f, 0x88,
            ];
            body.extend(js_rel32);
            body.extend([0xff, 0xd0, 0xc3]);
            let elf = ElfImage {
                segments: vec![code_segment(
                    0x1000,
                    0x2001,
                    &[(cold, &[cold_code]), (0x2000, &body), (0x3000, &[0xc3])],
                )],
                symbols: vec![
                    function_symbol("f", 0x2000, 0x12),
                    function_symbol("g", 0x3000, 1),
                ],
                ..Default::default()
            };

            let program = BinaryAnalyzer::analyze_image(&elf);

            assert_eq!(
                targets(&program, 0x200f, ReferenceKind::ComputedCall),
                [0x3000],
                "cold block at {cold:#x}"
            );
        }
    }

    #[test]
    fn constants_do_not_fall_through_from_the_body_into_a_cold_block() {
        let elf = ElfImage {
            segments: vec![code_segment(
                0x1000,
                0x3003,
                &[
                    // lea rbx, [rip + 0x1009]; test edi, edi; js 0x4000; lea rbx, [rip + 0x100a];
                    // call 0x3000
                    (
                        0x2000,
                        &[
                            0x48, 0x8d, 0x1d, 0x09, 0x10, 0x00, 0x00, 0x85, 0xff, 0x0f, 0x88, 0xf1,
                            0x1f, 0x00, 0x00, 0x48, 0x8d, 0x1d, 0x0a, 0x10, 0x00, 0x00, 0xe8, 0xe5,
                            0x0f, 0x00, 0x00,
                        ],
                    ),
                    (0x3000, &[0xc3]),
                    (0x3010, &[0xc3]),
                    (0x3020, &[0xc3]),
                    // call rbx; ret
                    (0x4000, &[0xff, 0xd3, 0xc3]),
                ],
            )],
            symbols: vec![
                function_symbol("f", 0x2000, 0x1b),
                function_symbol("h", 0x3000, 1),
                function_symbol("taken", 0x3010, 1),
                function_symbol("not_taken", 0x3020, 1),
            ],
            ..Default::default()
        };

        let program = BinaryAnalyzer::analyze_image(&elf);

        assert_eq!(
            targets(&program, 0x4000, ReferenceKind::ComputedCall),
            [0x3010]
        );
    }

    #[test]
    fn calling_convention_is_read_from_the_entry_not_a_cold_block_below_it() {
        let mut method = function_symbol("_ZN1A3fooEv", 0x2000, 0xb);
        method.demangled = Demangler::demangle(&method.raw_name);
        let elf = ElfImage {
            segments: vec![code_segment(
                0x1000,
                0x100b,
                &[
                    // mov edi, 1; ret
                    (0x1000, &[0xbf, 0x01, 0x00, 0x00, 0x00, 0xc3]),
                    // mov eax, [rdi]; test eax, eax; js 0x1000; ret
                    (
                        0x2000,
                        &[
                            0x8b, 0x07, 0x85, 0xc0, 0x0f, 0x88, 0xf6, 0xef, 0xff, 0xff, 0xc3,
                        ],
                    ),
                ],
            )],
            symbols: vec![method],
            ..Default::default()
        };

        let program = BinaryAnalyzer::analyze_image(&elf);

        let signature = program.functions[0].signature.as_ref().unwrap();
        assert_eq!(signature.convention, Some(CallingConvention::Thiscall));
    }

    #[test]
    fn switch_targets_are_bounded_by_the_body_not_by_a_far_cold_block() {
        let table = [0x2010u64, 0x2018, 0x1800, 0]
            .map(u64::to_le_bytes)
            .concat();
        let elf = ElfImage {
            segments: vec![
                code_segment(
                    0x1000,
                    0x1019,
                    &[
                        (0x1000, &[0xc3]),
                        (0x1800, &[0xc3]),
                        // test edi, edi; js 0x1000; jmp [rax*8 + 0x5000]; nop; ret
                        (
                            0x2000,
                            &[
                                0x85, 0xff, 0x0f, 0x88, 0xf8, 0xef, 0xff, 0xff, 0xff, 0x24, 0xc5,
                                0x00, 0x50, 0x00, 0x00, 0x90, 0xc3,
                            ],
                        ),
                        (0x2018, &[0xc3]),
                    ],
                ),
                MemorySegment {
                    vaddr: 0x5000,
                    mem_size: table.len() as u64,
                    data: table,
                    read: true,
                    write: false,
                    exec: false,
                },
            ],
            symbols: vec![
                function_symbol("g", 0x1800, 1),
                function_symbol("f", 0x2000, 0x19),
            ],
            ..Default::default()
        };

        let program = BinaryAnalyzer::analyze_image(&elf);

        assert_eq!(
            targets(&program, 0x2008, ReferenceKind::ComputedJump),
            [0x2010, 0x2018]
        );
    }

    #[test]
    fn jump_table_cases_of_an_unsized_function_are_decoded() {
        let tables = [0x200cu64, 0x200d, 0x201b, 0x3000, 0x2019, 0x201a]
            .map(u64::to_le_bytes)
            .concat();
        let elf = ElfImage {
            segments: vec![
                code_segment(
                    0x2000,
                    0x1001,
                    &[
                        (
                            0x2000,
                            &[
                                // cmp edi, 3; ja 0x201c; jmp [rdi*8 + 0x5000]
                                0x83, 0xff, 0x03, 0x77, 0x17, 0xff, 0x24, 0xfd, 0x00, 0x50, 0x00,
                                0x00, //
                                // case 0: ret
                                0xc3, //
                                // case 1: cmp esi, 1; ja 0x201c; jmp [rsi*8 + 0x5020]; ret; ret
                                0x83, 0xfe, 0x01, 0x77, 0x0a, 0xff, 0x24, 0xf5, 0x20, 0x50, 0x00,
                                0x00, 0xc3, 0xc3, //
                                // case 2: ret; default: ret
                                0xc3, 0xc3,
                            ],
                        ),
                        (0x3000, &[0xc3]),
                    ],
                ),
                MemorySegment {
                    vaddr: 0x5000,
                    mem_size: tables.len() as u64,
                    data: tables,
                    read: true,
                    write: false,
                    exec: false,
                },
            ],
            symbols: vec![
                function_symbol("f", 0x2000, 0),
                function_symbol("g", 0x3000, 1),
            ],
            ..Default::default()
        };

        let program = BinaryAnalyzer::analyze_image(&elf);

        assert_eq!(
            targets(&program, 0x2005, ReferenceKind::ComputedJump),
            [0x200c, 0x200d, 0x201b, 0x3000]
        );
        assert_eq!(
            targets(&program, 0x2012, ReferenceKind::ComputedJump),
            [0x2019, 0x201a]
        );
        let addresses: Vec<u64> = program.functions[0]
            .instructions
            .iter()
            .map(|instruction| instruction.address.0)
            .collect();
        assert_eq!(
            addresses,
            [
                0x2000, 0x2003, 0x2005, 0x200c, 0x200d, 0x2010, 0x2012, 0x2019, 0x201a, 0x201b,
                0x201c
            ]
        );
    }

    #[test]
    fn jump_table_case_in_an_unowned_cold_block_is_decoded() {
        let table = [0x200cu64, 0x1000].map(u64::to_le_bytes).concat();
        let elf = ElfImage {
            segments: vec![
                code_segment(
                    0x1000,
                    0x100d,
                    &[
                        (0x1000, &[0xc3]),
                        // cmp edi, 1; ja 0x200c; jmp [rdi*8 + 0x5000]; ret
                        (
                            0x2000,
                            &[
                                0x83, 0xff, 0x01, 0x77, 0x07, 0xff, 0x24, 0xfd, 0x00, 0x50, 0x00,
                                0x00, 0xc3,
                            ],
                        ),
                    ],
                ),
                MemorySegment {
                    vaddr: 0x5000,
                    mem_size: table.len() as u64,
                    data: table,
                    read: true,
                    write: false,
                    exec: false,
                },
            ],
            symbols: vec![function_symbol("f", 0x2000, 0xd)],
            ..Default::default()
        };

        let program = BinaryAnalyzer::analyze_image(&elf);

        assert_eq!(
            targets(&program, 0x2005, ReferenceKind::ComputedJump),
            [0x1000, 0x200c]
        );
    }

    #[test]
    fn a_cold_block_two_functions_share_belongs_to_the_nearest_entry_below_it() {
        let elf = ElfImage {
            segments: vec![code_segment(
                0x1000,
                0x2006,
                &[
                    // je 0x1010; ret, then the shared block: call 0x3000; ret
                    (0x1000, &[0x74, 0x0e, 0xc3]),
                    (0x1010, &[0xe8, 0xeb, 0x1f, 0x00, 0x00, 0xc3]),
                    // jmp 0x1010
                    (0x2000, &[0xe9, 0x0b, 0xf0, 0xff, 0xff]),
                    (0x3000, &[0xc3]),
                ],
            )],
            symbols: vec![
                function_symbol("near", 0x1000, 0),
                function_symbol("far", 0x2000, 5),
                function_symbol("callee", 0x3000, 1),
            ],
            ..Default::default()
        };

        let program = BinaryAnalyzer::analyze_image(&elf);

        let bodies: Vec<(&str, u64, usize)> = program
            .functions
            .iter()
            .map(|f| (f.name.as_str(), f.size, f.instructions.len()))
            .collect();
        assert_eq!(bodies, [("near", 9, 4), ("far", 5, 1), ("callee", 1, 1)]);
        assert_eq!(program.references.to(Address(0x3000)).len(), 1);
    }

    #[test]
    fn padding_nothing_runs_into_is_not_part_of_a_function() {
        let elf = ElfImage {
            segments: vec![code_segment(
                0x1000,
                0x10,
                &[(
                    0x1000,
                    // je 0x1006; nop; ret; nop; int3; (0x1006) nop; ret; nop
                    &[0x74, 0x04, 0x90, 0xc3, 0x90, 0xcc, 0x90, 0xc3, 0x90],
                )],
            )],
            symbols: vec![function_symbol("f", 0x1000, 9)],
            ..Default::default()
        };

        let program = BinaryAnalyzer::analyze_image(&elf);

        let addresses: Vec<u64> = program.functions[0]
            .instructions
            .iter()
            .map(|instruction| instruction.address.0)
            .collect();
        assert_eq!(addresses, [0x1000, 0x1002, 0x1003, 0x1006, 0x1007]);
        assert_eq!(program.functions[0].size, 6);
    }

    #[test]
    fn data_object_named_start_does_not_win_over_the_start_function() {
        let segment = |vaddr: u64, data: Vec<u8>, exec: bool| MemorySegment {
            vaddr,
            mem_size: data.len() as u64,
            data,
            read: true,
            write: !exec,
            exec,
        };
        let elf = ElfImage {
            entry_point: Address(0x1000),
            segments: vec![
                segment(0x1000, vec![0xc3], true),
                segment(0x3000, vec![0; 8], false),
            ],
            symbols: vec![
                function_symbol("_start", 0x1000, 1),
                Symbol {
                    is_function: false,
                    ..function_symbol("start", 0x3000, 8)
                },
            ],
            ..Default::default()
        };

        assert_eq!(
            BinaryAnalyzer::analyze_image(&elf).start,
            Some(Address(0x1000))
        );
    }

    #[test]
    fn branch_into_a_sized_function_after_a_nested_symbol_is_not_claimed() {
        let mut code = vec![0x90; 0x10c];
        code[0x17] = 0xc3;
        code[0x3f] = 0xc3;
        // call 0x1020; jz 0x1030; ret
        code[0x100..].copy_from_slice(&[
            0xe8, 0x1b, 0xff, 0xff, 0xff, 0x0f, 0x84, 0x25, 0xff, 0xff, 0xff, 0xc3,
        ]);
        let elf = ElfImage {
            segments: vec![MemorySegment {
                vaddr: 0x1000,
                mem_size: code.len() as u64,
                data: code,
                read: true,
                write: false,
                exec: true,
            }],
            symbols: vec![
                function_symbol("outer", 0x1000, 0x40),
                function_symbol("inner", 0x1010, 8),
                function_symbol("other", 0x1100, 12),
            ],
            ..Default::default()
        };

        let program = BinaryAnalyzer::analyze_image(&elf);

        let other = program
            .functions
            .iter()
            .find(|f| f.name == "other")
            .unwrap();
        let addresses: Vec<u64> = other.instructions.iter().map(|i| i.address.0).collect();
        assert_eq!(addresses, [0x1100, 0x1105, 0x110b]);
        let callee = program
            .functions
            .iter()
            .find(|f| f.entry == Address(0x1020))
            .unwrap();
        assert_eq!(callee.instructions.len(), 0x20);
    }
}
