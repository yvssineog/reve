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

pub(crate) struct StartResolver;

impl StartResolver {
    pub(crate) fn resolve<'a>(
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefers_main_and_shorter_underscore_prefix() {
        let syms = [
            ("_start", Address(0x401000)),
            ("entry", Address(0x401000)),
            ("main", Address(0x402000)),
        ];
        assert_eq!(
            StartResolver::resolve(syms, Some(Address(0x400500)), Some(Address(0x400000))),
            Some(Address(0x402000))
        );

        let no_main = [
            ("_start", Address(0x401000)),
            ("__start", Address(0x400f00)),
        ];
        assert_eq!(
            StartResolver::resolve(no_main, Some(Address(0x400500)), Some(Address(0x400000))),
            Some(Address(0x401000))
        );
    }

    #[test]
    fn falls_back_to_lowest_executable_then_lowest_loaded() {
        assert_eq!(
            StartResolver::resolve([], Some(Address(0x401000)), Some(Address(0x400000))),
            Some(Address(0x401000))
        );
        assert_eq!(
            StartResolver::resolve([], None, Some(Address(0x400000))),
            Some(Address(0x400000))
        );
        assert_eq!(StartResolver::resolve([], None, None), None);
    }
}
