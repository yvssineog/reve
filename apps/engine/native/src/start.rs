//! Ghidra's starting location selection (`ProgramStartingLocationPlugin.getStartingProgramLocation`
//! in Ghidra 12.2, matching `Export.java`).

use reve_model::Address;

const STARTING_SYMBOLS: &[&str] = &[
    "main.main",
    "main",
    "wmain",
    "WinMain",
    "wWinMain",
    "DriverEntry",
    "libc_start_main",
    "WinMainStartup",
    "start",
    "entry",
];

const STARTING_PREFIXES: &[&str] = &["", "_", "__"];

/// Select where Ghidra's Listing opens a program: the lowest global symbol/function matching the
/// first of `STARTING_SYMBOLS` with prefix `""`, `"_"`, or `"__"`, else the lowest executable
/// address, else the lowest loaded address.
pub fn starting_address<'a>(
    global_symbols: impl IntoIterator<Item = (&'a str, Address)>,
    lowest_executable: Option<Address>,
    lowest_loaded: Option<Address>,
) -> Option<Address> {
    let symbols: Vec<(&str, Address)> = global_symbols.into_iter().collect();
    for &base in STARTING_SYMBOLS {
        for &prefix in STARTING_PREFIXES {
            let mut best: Option<Address> = None;
            for &(name, addr) in &symbols {
                let matches = if prefix.is_empty() {
                    name == base
                } else {
                    name.strip_prefix(prefix) == Some(base)
                };
                if matches {
                    best = Some(best.map_or(addr, |prev| prev.min(addr)));
                }
            }
            if best.is_some() {
                return best;
            }
        }
    }
    lowest_executable.or(lowest_loaded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_main_before_start_and_entry_and_respects_prefixes() {
        let syms = [
            ("_start", Address(0x401000)),
            ("entry", Address(0x401000)),
            ("main", Address(0x402000)),
        ];
        assert_eq!(
            starting_address(syms, Some(Address(0x400500)), Some(Address(0x400000))),
            Some(Address(0x402000))
        );

        let no_main = [
            ("_start", Address(0x401000)),
            ("__start", Address(0x400f00)),
        ];
        assert_eq!(
            starting_address(no_main, Some(Address(0x400500)), Some(Address(0x400000))),
            Some(Address(0x401000)),
            "_ prefix precedes __ prefix"
        );
    }

    #[test]
    fn falls_back_to_lowest_executable_then_lowest_loaded() {
        assert_eq!(
            starting_address([], Some(Address(0x401000)), Some(Address(0x400000))),
            Some(Address(0x401000))
        );
        assert_eq!(
            starting_address([], None, Some(Address(0x400000))),
            Some(Address(0x400000))
        );
        assert_eq!(starting_address([], None, None), None);
    }
}
