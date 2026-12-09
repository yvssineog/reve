use std::collections::{BTreeMap, BTreeSet};

use reve_model::Address;

use crate::elf::DiscoveredFunction;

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
];

pub(crate) struct NoreturnTable;

impl NoreturnTable {
    pub(crate) fn is_noreturn_name(name: &str) -> bool {
        let stripped = name.trim_start_matches('_');
        NORETURN_NAMES.contains(&stripped)
            || NORETURN_PREFIXES
                .iter()
                .any(|prefix| stripped.starts_with(prefix))
    }

    pub(crate) fn collect_entries(
        functions: &BTreeMap<Address, DiscoveredFunction>,
    ) -> BTreeSet<Address> {
        let mut out = BTreeSet::new();
        for (&entry, func) in functions {
            let candidates = [func.raw_name.as_deref(), Some(func.name.as_str())];
            if candidates.into_iter().flatten().any(Self::is_noreturn_name) {
                out.insert(entry);
            }
        }
        out
    }
}
