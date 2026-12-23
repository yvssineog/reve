#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Signature {
    pub thunk: bool,
    pub noreturn: bool,
    /// Whether the types come from debug information or the user, so that the decompiler can rely
    /// on them.
    pub declared: bool,
    /// `None` when the return type is unknown.
    pub return_type: Option<String>,
    pub convention: Option<CallingConvention>,
    /// `None` when no parameter list is known, as opposed to a known empty list.
    pub parameters: Option<ParameterList>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallingConvention {
    Stdcall,
    Thiscall,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ParameterList {
    pub items: Vec<Parameter>,
    pub varargs: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Parameter {
    pub ty: String,
    pub name: String,
}

impl Signature {
    /// Everything shown before the function name, ending in a space.
    pub fn head(&self) -> String {
        let mut head = String::new();
        if self.thunk {
            head.push_str("thunk ");
        }
        if self.noreturn {
            head.push_str("noreturn ");
        }
        head.push_str(self.return_type.as_deref().unwrap_or("undefined"));
        head.push(' ');
        if let Some(convention) = self.convention {
            head.push_str(convention.keyword());
            head.push(' ');
        }
        head
    }

    /// The text between the parentheses, empty when no parameter list is known.
    pub fn parameter_text(&self) -> String {
        let Some(list) = &self.parameters else {
            return String::new();
        };
        if list.items.is_empty() && !list.varargs {
            return "void".to_owned();
        }
        let mut shown: Vec<_> = list
            .items
            .iter()
            .map(|parameter| format!("{} {}", parameter.ty, parameter.name))
            .collect();
        if list.varargs {
            shown.push("...".to_owned());
        }
        shown.join(", ")
    }

    pub fn declaration(&self, name: &str) -> String {
        format!("{}{name}({})", self.head(), self.parameter_text())
    }
}

impl CallingConvention {
    fn keyword(self) -> &'static str {
        match self {
            Self::Stdcall => "__stdcall",
            Self::Thiscall => "__thiscall",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signature(
        (thunk, noreturn): (bool, bool),
        return_type: Option<&str>,
        convention: Option<CallingConvention>,
        parameters: Option<(&[(&str, &str)], bool)>,
    ) -> Signature {
        Signature {
            thunk,
            noreturn,
            declared: false,
            return_type: return_type.map(str::to_owned),
            convention,
            parameters: parameters.map(|(items, varargs)| ParameterList {
                items: items
                    .iter()
                    .map(|&(ty, name)| Parameter {
                        ty: ty.into(),
                        name: name.into(),
                    })
                    .collect(),
                varargs,
            }),
        }
    }

    #[test]
    fn renders_head_parameters_and_declaration() {
        use CallingConvention::*;
        let printf = signature(
            (true, false),
            Some("int"),
            None,
            Some((&[("char *", "__format")], true)),
        );
        assert_eq!(printf.head(), "thunk int ");
        assert_eq!(printf.parameter_text(), "char * __format, ...");
        assert_eq!(
            printf.declaration("printf"),
            "thunk int printf(char * __format, ...)"
        );

        let cases = [
            (
                signature((true, true), None, None, None),
                "thunk noreturn undefined abort()",
            ),
            (
                signature((false, false), None, Some(Stdcall), Some((&[], false))),
                "undefined __stdcall abort(void)",
            ),
            (
                signature(
                    (false, true),
                    Some("void"),
                    Some(Thiscall),
                    Some((&[("Range *", "this"), ("ulong", "param_1")], false)),
                ),
                "noreturn void __thiscall abort(Range * this, ulong param_1)",
            ),
            (
                signature((false, false), Some("int"), None, Some((&[], true))),
                "int abort(...)",
            ),
        ];
        for (signature, shown) in cases {
            assert_eq!(signature.declaration("abort"), shown);
        }
    }
}
