use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use iced_x86::{
    Code, Decoder, DecoderOptions, FlowControl, Instruction as IcedInstruction, Mnemonic, OpKind,
    Register,
};
use rayon::prelude::*;
use reve_model::Address;

use crate::elf::{DiscoveredFunction, ElfImage};

const NORETURN_NAMES: &[&str] = &[
    "exit",
    "cexit",
    "c_exit",
    "abort",
    "reboot",
    "longjmp",
    "longjmp_chk",
    "siglongjmp",
    "panic",
    "stack_chk_fail",
    "cxa_throw",
    "cxa_terminate",
    "cxa_call_unexpected",
    "cxa_bad_cast",
    "Unwind_Resume",
    "assert_fail",
    "assert_rtn",
    "fortify_fail",
    "ZSt9terminatev",
    "ZN10__cxxabiv111__terminateEPFvvE",
    "pthread_exit",
    "rust_start_panic",
    "rust_panic_cleanup",
    "rust_foreign_exception",
    "rust_drop_panic",
    "rust_begin_unwind",
    "rg_oom",
    "runtime.abort",
    "runtime.abort.abi0",
    "runtime.exit.abi0",
    "runtime.dieFromSignal",
    "runtime.exitThread",
    "runtime.fatal",
    "runtime.fatalthrow",
    "runtime.fatalpanic",
    "runtime.throw",
    "runtime.systemstack_switch",
    "runtime.newstack",
    "runtime.newstack.abi0",
    "runtime.mstart",
    "runtime.mstart.abi0",
    "runtime.mstart0",
    "runtime.gopanic",
    "runtime.goexit0",
    "runtime.goexit0.abi0",
    "runtime.goexit1",
    "runtime.goexit.abi0",
    "runtime.Goexit",
    "runtime.sigpanic",
    "runtime.sigpanic0.abi0",
    "runtime.unreachableMethod",
];

const NORETURN_PREFIXES: &[&str] = &[
    "ZN5alloc5alloc18handle_alloc_error",
    "ZN5alloc7raw_vec17capacity_overflow",
    "ZN3std5alloc8rust_oom",
    "ZN3std10sys_common9backtrace26__rust_end_short_backtrace",
    "ZN4core9panicking5panic",
    "ZN3std7process5abort",
    "ZN3std3sys4unix14abort_internal",
    "ZSt17__throw_bad_alloc",
    "ZSt16__throw_bad_cast",
    "ZSt20__throw_length_error",
    "ZSt20__throw_out_of_rangePKc",
    "runtime.panic",
    "runtime.goPanic",
];

/// Ghidra's evidence threshold: this many calls with no code after them outweigh a callee's body.
const DEAD_CALL_EVIDENCE: usize = 3;

/// What never comes back: functions, and single calls whose callee is not one of them.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct Noreturn {
    functions: BTreeSet<Address>,
    calls: BTreeSet<Address>,
}

impl Noreturn {
    /// Only what a function's name says.
    pub(crate) fn named(functions: &BTreeMap<Address, DiscoveredFunction>) -> Self {
        let functions = functions
            .iter()
            .filter(|(_, function)| {
                [function.raw_name.as_deref(), Some(function.name.as_str())]
                    .into_iter()
                    .flatten()
                    .any(is_noreturn_name)
            })
            .map(|(&entry, _)| entry)
            .collect();
        Self {
            functions,
            calls: BTreeSet::new(),
        }
    }

    /// Adds what the code shows: functions with no path to a return, and calls nothing follows.
    pub(crate) fn from_code(
        elf: &ElfImage,
        functions: &BTreeMap<Address, DiscoveredFunction>,
    ) -> Self {
        let named = Self::named(functions).functions;
        let entries: Vec<Address> = functions.keys().copied().collect();
        let scanner = PathScanner {
            elf,
            functions,
            entries: &entries,
        };
        let paths: Vec<(Address, Paths)> = functions
            .values()
            .collect::<Vec<_>>()
            .into_par_iter()
            .filter(|function| !function.is_thunk && !named.contains(&function.entry))
            .map(|function| (function.entry, scanner.scan(function)))
            .collect();

        let mut evidence: HashMap<Address, usize> = HashMap::new();
        for call in paths
            .iter()
            .flat_map(|(_, paths)| paths.blocks.values())
            .flat_map(|block| &block.calls)
        {
            if call.never_returns
                && let Some(callee) = call.callee
            {
                *evidence.entry(callee).or_default() += 1;
            }
        }
        let mut never = named;
        never.extend(
            evidence
                .into_iter()
                .filter(|(callee, calls)| {
                    *calls >= DEAD_CALL_EVIDENCE && functions.contains_key(callee)
                })
                .map(|(callee, _)| callee),
        );

        let never = Self::without_a_path_to_return(&paths, never);
        let calls = paths
            .iter()
            .flat_map(|(_, paths)| paths.blocks.values())
            .flat_map(|block| &block.calls)
            .filter(|call| {
                let callee_never_returns = call.callee.is_some_and(|to| never.contains(&to));
                if call.is_direct {
                    call.never_returns && !callee_never_returns
                } else {
                    call.never_returns || callee_never_returns
                }
            })
            .map(|call| call.at)
            .collect();
        Self {
            functions: never,
            calls,
        }
    }

    pub(crate) fn contains(&self, function: Address) -> bool {
        self.functions.contains(&function)
    }

    /// Calls the decompiler has to be told about, since their callee does return elsewhere.
    pub(crate) fn calls(&self) -> &BTreeSet<Address> {
        &self.calls
    }

    pub(crate) fn is_dead_call(&self, instr: &IcedInstruction) -> bool {
        instr.mnemonic() == Mnemonic::Call
            && (self
                .functions
                .contains(&Address(instr.near_branch_target()))
                || self.calls.contains(&Address(instr.ip())))
    }

    /// Grows the set of functions that can return until it is stable; the rest never do.
    fn without_a_path_to_return(
        paths: &[(Address, Paths)],
        mut never: BTreeSet<Address>,
    ) -> BTreeSet<Address> {
        // Like Ghidra, judge only what something calls, not the cleanup code exceptions land in.
        let called: BTreeSet<Address> = paths
            .iter()
            .flat_map(|(_, paths)| paths.callees())
            .collect();
        let mut open: Vec<&(Address, Paths)> = paths
            .iter()
            .filter(|(entry, _)| called.contains(entry) && !never.contains(entry))
            .collect();
        let mut candidates: BTreeSet<Address> = open.iter().map(|(entry, _)| *entry).collect();
        loop {
            let blocked = |callee: Address| never.contains(&callee) || candidates.contains(&callee);
            let returning: Vec<Address> = open
                .par_iter()
                .filter(|(_, paths)| paths.reaches_return(blocked))
                .map(|(entry, _)| *entry)
                .collect();
            if returning.is_empty() {
                break;
            }
            for entry in &returning {
                candidates.remove(entry);
            }
            open.retain(|(entry, _)| candidates.contains(entry));
        }
        // An endless loop or a trap is not evidence that calls to it are the end of their caller.
        loop {
            let calling: Vec<Address> = open
                .iter()
                .filter(|(entry, paths)| {
                    !never.contains(entry)
                        && paths.meets_dead_call(|callee| never.contains(&callee))
                })
                .map(|(entry, _)| *entry)
                .collect();
            if calling.is_empty() {
                return never;
            }
            never.extend(calling);
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct CallSite {
    at: Address,
    callee: Option<Address>,
    is_direct: bool,
    /// Nothing of the caller follows it, or it calls an import known by name.
    never_returns: bool,
}

enum Callee {
    Unknown,
    Function(Address),
    NoreturnImport,
}

#[derive(Debug)]
enum BlockEnd {
    Returns,
    Stops,
    TailCall(Address),
    Blocks(Vec<u64>),
}

#[derive(Debug)]
struct Block {
    calls: Vec<CallSite>,
    end: BlockEnd,
}

/// The control flow of one function, reduced to what decides whether it can return.
#[derive(Debug, Default)]
struct Paths {
    entry: u64,
    blocks: HashMap<u64, Block>,
}

impl Paths {
    fn callees(&self) -> impl Iterator<Item = Address> {
        self.blocks
            .values()
            .flat_map(|block| &block.calls)
            .filter_map(|call| call.callee)
    }

    fn reaches_return(&self, never: impl Fn(Address) -> bool) -> bool {
        let mut returns = false;
        self.walk(&never, |block, stopped| {
            returns |= stopped.is_none()
                && match block.end {
                    BlockEnd::Returns => true,
                    BlockEnd::TailCall(callee) => !never(callee),
                    BlockEnd::Stops | BlockEnd::Blocks(_) => false,
                };
        });
        returns
    }

    fn meets_dead_call(&self, never: impl Fn(Address) -> bool) -> bool {
        let mut meets = false;
        self.walk(&never, |block, stopped| {
            meets |= stopped.is_some()
                || matches!(block.end, BlockEnd::TailCall(callee) if never(callee));
        });
        meets
    }

    /// Visits each block the entry reaches, with the call that stops it if one does.
    fn walk(
        &self,
        never: &impl Fn(Address) -> bool,
        mut visit: impl FnMut(&Block, Option<&CallSite>),
    ) {
        let mut seen = BTreeSet::from([self.entry]);
        let mut work = vec![self.entry];
        while let Some(block) = work.pop().and_then(|at| self.blocks.get(&at)) {
            let stopped = block
                .calls
                .iter()
                .find(|call| call.never_returns || call.callee.is_some_and(never));
            visit(block, stopped);
            if stopped.is_none()
                && let BlockEnd::Blocks(next) = &block.end
            {
                work.extend(next.iter().copied().filter(|&at| seen.insert(at)));
            }
        }
    }
}

struct PathScanner<'a> {
    elf: &'a ElfImage,
    functions: &'a BTreeMap<Address, DiscoveredFunction>,
    entries: &'a [Address],
}

impl PathScanner<'_> {
    fn scan(&self, function: &DiscoveredFunction) -> Paths {
        let entry = function.entry.0;
        let mut paths = Paths {
            entry,
            ..Paths::default()
        };
        // Where a sized function ends, unless another entry cuts it short.
        let end = (function.size > 0)
            .then(|| entry.saturating_add(function.size))
            .filter(|&end| self.next_entry(entry).is_none_or(|next| next >= end));

        let mut work = VecDeque::from([entry]);
        while let Some(at) = work.pop_front() {
            if paths.blocks.contains_key(&at) {
                continue;
            }
            let (block, after) = self.block(at, entry, end);
            if let BlockEnd::Blocks(next) = &block.end {
                work.extend(next);
            }
            // Switch cases follow a jump whose targets are not known here.
            work.extend(end.is_some_and(|end| after < end).then_some(after));
            paths.blocks.insert(at, block);
        }
        paths
    }

    /// Reads the block at `at`, and returns the address after it as well.
    fn block(&self, at: u64, entry: u64, end: Option<u64>) -> (Block, u64) {
        let end = end.filter(|&end| (entry..end).contains(&at));
        let mut calls = Vec::new();
        let ends = |calls, end, after| (Block { calls, end }, after);
        let Some(bytes) = self.elf.segment_at(at).and_then(|segment| {
            let offset = usize::try_from(at - segment.vaddr).ok()?;
            segment.data.get(offset..)
        }) else {
            return ends(calls, BlockEnd::Returns, u64::MAX);
        };
        let mut decoder = Decoder::with_ip(64, bytes, at, DecoderOptions::NONE);
        while decoder.can_decode() {
            let instr = decoder.decode();
            let ip = instr.ip();
            if ip != entry && self.functions.contains_key(&Address(ip)) {
                return ends(calls, BlockEnd::TailCall(Address(ip)), u64::MAX);
            }
            // Code that cannot be followed is taken to return: only certainty marks a function.
            if instr.code() == Code::INVALID
                || !self.elf.is_executable(ip)
                || end.is_some_and(|end| ip >= end)
            {
                return ends(calls, BlockEnd::Returns, u64::MAX);
            }
            match instr.flow_control() {
                FlowControl::Next => {}
                // `syscall` and the like, which come back.
                FlowControl::Call if instr.mnemonic() != Mnemonic::Call => {}
                FlowControl::Call | FlowControl::IndirectCall => {
                    let callee = self.callee(&instr);
                    let never_returns = matches!(callee, Callee::NoreturnImport)
                        || end.is_some_and(|end| only_padding(bytes, at, instr.next_ip(), end));
                    calls.push(CallSite {
                        at: Address(ip),
                        callee: match callee {
                            Callee::Function(entry) => Some(entry),
                            Callee::Unknown | Callee::NoreturnImport => None,
                        },
                        is_direct: instr.flow_control() == FlowControl::Call,
                        never_returns,
                    });
                    if never_returns {
                        return ends(calls, BlockEnd::Stops, instr.next_ip());
                    }
                }
                FlowControl::ConditionalBranch | FlowControl::XbeginXabortXend => {
                    return ends(
                        calls,
                        BlockEnd::Blocks(vec![instr.next_ip(), instr.near_branch_target()]),
                        instr.next_ip(),
                    );
                }
                FlowControl::UnconditionalBranch => {
                    let target = instr.near_branch_target();
                    return ends(
                        calls,
                        if target != entry && self.functions.contains_key(&Address(target)) {
                            BlockEnd::TailCall(Address(target))
                        } else {
                            BlockEnd::Blocks(vec![target])
                        },
                        instr.next_ip(),
                    );
                }
                FlowControl::IndirectBranch => {
                    let end = match self.callee(&instr) {
                        Callee::Function(callee) => BlockEnd::TailCall(callee),
                        Callee::NoreturnImport => BlockEnd::Stops,
                        Callee::Unknown => BlockEnd::Returns,
                    };
                    return ends(calls, end, instr.next_ip());
                }
                FlowControl::Return => {
                    return ends(calls, BlockEnd::Returns, instr.next_ip());
                }
                // `int 0x80` comes back; `int3` and `ud2` do not.
                FlowControl::Interrupt if instr.mnemonic() == Mnemonic::Int => {}
                FlowControl::Interrupt | FlowControl::Exception => {
                    return ends(calls, BlockEnd::Stops, instr.next_ip());
                }
            }
        }
        ends(calls, BlockEnd::Returns, u64::MAX)
    }

    /// What a call or jump goes to, read through the GOT when it is not direct.
    fn callee(&self, instr: &IcedInstruction) -> Callee {
        let target = if instr.op0_kind() == OpKind::Memory {
            if instr.memory_base() != Register::RIP {
                return Callee::Unknown;
            }
            let slot = instr.ip_rel_memory_address();
            if let Some(import) = self.elf.got_imports.get(&Address(slot)) {
                return if is_noreturn_name(import) {
                    Callee::NoreturnImport
                } else {
                    Callee::Unknown
                };
            }
            self.elf.read_u64(slot).unwrap_or(0)
        } else {
            instr.near_branch_target()
        };
        if self.functions.contains_key(&Address(target)) {
            Callee::Function(Address(target))
        } else {
            Callee::Unknown
        }
    }

    fn next_entry(&self, entry: u64) -> Option<u64> {
        let ix = self.entries.partition_point(|&at| at.0 <= entry);
        self.entries.get(ix).map(|at| at.0)
    }
}

fn is_noreturn_name(name: &str) -> bool {
    let stripped = name.trim_start_matches('_');
    NORETURN_NAMES.contains(&stripped)
        || NORETURN_PREFIXES
            .iter()
            .any(|prefix| stripped.starts_with(prefix))
}

/// Whether only alignment lies between `from` and `end`, in `bytes` that start at `base`.
fn only_padding(bytes: &[u8], base: u64, from: u64, end: u64) -> bool {
    let Some(rest) = bytes.get((from - base) as usize..) else {
        return false;
    };
    let mut decoder = Decoder::with_ip(64, rest, from, DecoderOptions::NONE);
    while decoder.ip() < end {
        if !matches!(decoder.decode().mnemonic(), Mnemonic::Nop | Mnemonic::Int3) {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use reve_model::Program;

    use super::*;
    use crate::{
        BinaryAnalyzer,
        analyzer::tests::{code_segment, function_symbol},
    };

    fn analyze(chunks: &[(u64, &[u8])], functions: &[(&str, u64, u64)]) -> Program {
        BinaryAnalyzer::analyze_image(&ElfImage {
            segments: vec![code_segment(0x1000, 0x50, chunks)],
            symbols: functions
                .iter()
                .map(|&(name, entry, size)| function_symbol(name, entry, size))
                .collect(),
            ..Default::default()
        })
    }

    fn noreturn(program: &Program) -> Vec<&str> {
        program
            .functions
            .iter()
            .filter(|f| f.signature.as_ref().is_some_and(|s| s.noreturn))
            .map(|f| f.name.as_str())
            .collect()
    }

    #[test]
    fn a_called_function_that_always_reaches_abort_never_returns() {
        let program = analyze(
            &[
                // call 0x1010; ret
                (0x1000, &[0xe8, 0x0b, 0x00, 0x00, 0x00, 0xc3]),
                // test edi, edi; je 0x1019; call 0x1040; call 0x1040
                (
                    0x1010,
                    &[
                        0x85, 0xff, 0x74, 0x05, 0xe8, 0x27, 0x00, 0x00, 0x00, 0xe8, 0x22, 0x00,
                        0x00, 0x00,
                    ],
                ),
                // call 0x1040
                (0x1020, &[0xe8, 0x1b, 0x00, 0x00, 0x00]),
                (0x1040, &[0xc3]),
            ],
            &[
                ("caller", 0x1000, 0x10),
                ("die", 0x1010, 0x10),
                ("nobody_calls_me", 0x1020, 0x10),
                ("abort", 0x1040, 1),
            ],
        );
        assert_eq!(noreturn(&program), ["die", "abort"]);
        assert!(program.call_returns.is_empty());
    }

    #[test]
    fn a_call_at_the_end_of_a_function_is_dead_even_if_its_callee_returns_elsewhere() {
        let program = analyze(
            &[
                // call 0x1040; int3 up to the end
                (0x1000, &[0xe8, 0x3b, 0x00, 0x00, 0x00]),
                // syscall, which is no call
                (0x1010, &[0x0f, 0x05]),
                (0x1040, &[0xc3]),
            ],
            &[
                ("caller", 0x1000, 0x10),
                ("wrapper", 0x1010, 2),
                ("callee", 0x1040, 1),
            ],
        );
        assert_eq!(noreturn(&program), [""; 0]);
        assert_eq!(program.call_returns, [Address(0x1000)]);
    }

    #[test]
    fn three_dead_calls_prove_that_their_callee_never_returns() {
        let program = analyze(
            &[
                (0x1000, &[0xe8, 0x3b, 0x00, 0x00, 0x00]),
                (0x1010, &[0xe8, 0x2b, 0x00, 0x00, 0x00]),
                (0x1020, &[0xe8, 0x1b, 0x00, 0x00, 0x00]),
                // jmp rax
                (0x1040, &[0xff, 0xe0]),
            ],
            &[
                ("a", 0x1000, 0x10),
                ("b", 0x1010, 0x10),
                ("c", 0x1020, 0x10),
                ("throw", 0x1040, 2),
            ],
        );
        assert_eq!(noreturn(&program), ["throw"]);
    }
}
