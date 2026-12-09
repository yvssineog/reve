use std::{collections::BTreeSet, path::Path};

use rayon::prelude::*;
use reve_model::{
    Address, Function, Instruction, Program, Reference, ReferenceKind, References, Site,
};

use crate::{
    elf::{DiscoveredFunction, ELF_FORMAT_NAME, ElfError, ElfImage, X86_64_ARCH_ID},
    passes::{
        constants::ConstantPropagator, control_flow::FunctionDecoder,
        discovery::FunctionDiscoverer, in_ranges, merge_ranges, references::ReferenceCollector,
        signatures::SignatureAnalyzer, start::StartResolver, strings::StringScanner,
        switches::SwitchAnalyzer,
    },
    x86::formatter::InstructionFormatter,
};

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
    ) -> (Function, Vec<Reference>) {
        let Some(seg) = self.elf.segment_at(discovered.entry.0) else {
            let (plate, signature) = self.signatures.build(&discovered, &[], is_noreturn);
            return (
                Function {
                    name: discovered.name,
                    namespace: discovered.namespace,
                    entry: discovered.entry,
                    size: discovered.size,
                    instructions: Vec::new(),
                    plate,
                    signature: Some(signature),
                    decompilation: None,
                },
                Vec::new(),
            );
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

        let decoded = self
            .decoder
            .decode(seg, discovered.entry.0, bound_end, discovered.size > 0);
        let prop = ConstantPropagator::new(self.elf).run(&decoded);
        let switch_refs = self
            .switches
            .recover(&decoded, &prop.indirect_branch_states);
        let (plate, signature) = self.signatures.build(&discovered, &decoded, is_noreturn);

        let mut formatter = InstructionFormatter::new();
        let mut instructions = Vec::with_capacity(decoded.len());
        let mut refs = Vec::new();
        let mut body_size = 0u64;

        for instr in decoded {
            let addr = instr.ip();
            let len = instr.len();
            body_size += len as u64;
            let raw_bytes = self.elf.read_bytes(addr, len).unwrap_or(&[]).to_vec();
            let (mnemonic, operands) = formatter.format(&instr);

            let instr_refs = self.references.collect_instruction(&instr);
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
        refs.extend(switch_refs);

        let size = if discovered.size > 0 && body_size <= discovered.size {
            discovered.size
        } else {
            body_size
        };

        (
            Function {
                name: discovered.name,
                namespace: discovered.namespace,
                entry: discovered.entry,
                size,
                instructions,
                plate,
                signature: Some(signature),
                decompilation: None,
            },
            refs,
        )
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
        let (functions, noreturn) = FunctionDiscoverer::new(elf).discover();
        let sized_ranges: Vec<(u64, u64)> = functions
            .values()
            .filter(|f| f.size > 0)
            .map(|f| (f.entry.0, f.entry.0.saturating_add(f.size)))
            .collect();
        let func_entries: BTreeSet<Address> = functions.keys().copied().collect();
        let sorted_entries: Vec<Address> = functions.keys().copied().collect();
        let func_list: Vec<DiscoveredFunction> = functions.into_values().collect();
        let start = Self::resolve_start(elf, &func_list);

        let worker = FunctionAnalyzer {
            elf,
            decoder: FunctionDecoder::new(elf, &func_entries, &sized_ranges, &noreturn),
            signatures: SignatureAnalyzer::new(elf, &func_list),
            switches: SwitchAnalyzer::new(elf),
            references: ReferenceCollector::new(elf),
            strings: StringScanner::new(elf),
        };

        let results: Vec<(Function, Vec<Reference>)> = func_list
            .into_par_iter()
            .enumerate()
            .map(|(idx, discovered)| {
                let next_entry = sorted_entries.get(idx + 1).copied();
                worker.analyze(
                    discovered,
                    next_entry,
                    noreturn.contains(&sorted_entries[idx]),
                )
            })
            .collect();

        let mut model_functions = Vec::with_capacity(results.len());
        let mut all_refs = Vec::new();
        let mut code_ranges: Vec<(u64, u64)> = Vec::new();
        for (func, refs) in results {
            for insn in &func.instructions {
                let start_addr = insn.address.0;
                let end_addr = start_addr.saturating_add(u64::from(insn.size));
                if let Some(last) = code_ranges.last_mut()
                    && last.1 == start_addr
                {
                    last.1 = end_addr;
                } else {
                    code_ranges.push((start_addr, end_addr));
                }
            }
            model_functions.push(func);
            all_refs.extend(refs);
        }

        code_ranges.sort_unstable_by_key(|&(s, _)| s);
        let merged_code = merge_ranges(code_ranges);
        worker
            .references
            .collect_data_and_entry_refs(&func_entries, &mut all_refs);
        all_refs.retain(|r| in_ranges(&merged_code, r.to.0));

        Program {
            name: elf.name.clone(),
            format: ELF_FORMAT_NAME.into(),
            architecture: X86_64_ARCH_ID.into(),
            address_size_bits: 64,
            functions: model_functions,
            bookmarks: Vec::new(),
            references: References::new(all_refs, Vec::new()),
            imports: elf.imports.clone(),
            start,
            sha256: elf.sha256,
        }
    }

    fn resolve_start(elf: &ElfImage, functions: &[DiscoveredFunction]) -> Option<Address> {
        let mut global_names: Vec<(&str, Address)> = Vec::new();
        for f in functions {
            if f.namespace.is_empty() {
                global_names.push((f.name.as_str(), f.entry));
            }
        }
        for sym in &elf.symbols {
            if sym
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
