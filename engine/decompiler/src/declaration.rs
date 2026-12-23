use std::io::{self, Read, Write};

use reve_model::{Parameter, ParameterList, Signature, VariableChange};
use serde::{Deserialize, Serialize};

use crate::protocol::{
    FUNC_HAS_PROTO, FUNC_VARARGS, read_string, read_u8, read_u32, read_u64, write_str,
};

const FOUND_PARAMETER: u8 = 1;
const FOUND_LOCAL: u8 = 2;
pub(crate) const UNKNOWN_TYPE: &str = "undefined";

/// What the user said about a function's parameters and variables.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct FunctionDeclaration {
    pub prototype: Option<Prototype>,
    pub variables: Vec<Variable>,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct Prototype {
    pub return_type: String,
    pub parameters: Vec<DeclaredParameter>,
    pub varargs: bool,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct DeclaredParameter {
    #[serde(flatten)]
    pub declared: Declared,
    /// The space and offset where the value arrives, `None` when the calling convention says.
    storage: Option<(String, u64)>,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct Declared {
    pub ty: String,
    pub name: String,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct Variable {
    #[serde(flatten)]
    pub declared: Declared,
    pub storage: Storage,
}

/// Where the decompiler finds a variable again.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct Storage {
    space: String,
    offset: u64,
    hash: u64,
    use_point: Option<u64>,
}

/// What a name in a function's C stands for.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Found {
    Parameter { index: usize, prototype: Prototype },
    Local(Variable),
}

impl FunctionDeclaration {
    pub(crate) fn is_empty(&self) -> bool {
        self.prototype.is_none() && self.variables.is_empty()
    }

    pub(crate) fn write(&self, w: &mut impl Write) -> io::Result<()> {
        match &self.prototype {
            Some(prototype) => prototype.write(w)?,
            None => w.write_all(&[0])?,
        }
        Variable::write_all(&self.variables, w)
    }
}

impl Prototype {
    pub(crate) fn from_signature(signature: &Signature) -> Option<Self> {
        let parameters = signature.parameters.as_ref();
        if signature.return_type.is_none() && parameters.is_none() {
            return None;
        }
        let items = parameters.map_or(&[][..], |list| &list.items);
        Some(Self {
            return_type: signature
                .return_type
                .clone()
                .unwrap_or_else(|| UNKNOWN_TYPE.into()),
            parameters: items
                .iter()
                .map(|parameter| DeclaredParameter {
                    declared: Declared {
                        ty: parameter.ty.clone(),
                        name: parameter.name.clone(),
                    },
                    storage: None,
                })
                .collect(),
            varargs: parameters.is_some_and(|list| list.varargs),
        })
    }

    pub(crate) fn apply_to(&self, signature: &mut Signature) {
        signature.declared = true;
        signature.return_type =
            (self.return_type != UNKNOWN_TYPE).then(|| self.return_type.clone());
        signature.parameters = Some(ParameterList {
            items: self
                .parameters
                .iter()
                .map(|DeclaredParameter { declared, .. }| Parameter {
                    ty: declared.ty.clone(),
                    name: declared.name.clone(),
                })
                .collect(),
            varargs: self.varargs,
        });
    }

    /// Writes the flags too, which say that a prototype follows.
    fn write(&self, w: &mut impl Write) -> io::Result<()> {
        let varargs = if self.varargs { FUNC_VARARGS } else { 0 };
        w.write_all(&[FUNC_HAS_PROTO | varargs])?;
        self.write_types(w)
    }

    pub(crate) fn write_types(&self, w: &mut impl Write) -> io::Result<()> {
        write_str(w, &self.return_type)?;
        w.write_all(&(self.parameters.len() as u32).to_le_bytes())?;
        for DeclaredParameter { declared, storage } in &self.parameters {
            write_str(w, &declared.ty)?;
            write_str(w, &declared.name)?;
            let (space, offset) = storage.as_ref().map_or(("", 0), |(s, o)| (s, *o));
            write_str(w, space)?;
            w.write_all(&offset.to_le_bytes())?;
        }
        Ok(())
    }

    fn read(r: &mut impl Read) -> io::Result<Self> {
        let flags = read_u8(r)?;
        let return_type = read_string(r)?;
        let count = read_u32(r)?;
        let parameters = (0..count).map(|_| {
            Ok(DeclaredParameter {
                declared: Declared {
                    ty: read_string(r)?,
                    name: read_string(r)?,
                },
                storage: Some((read_string(r)?, read_u64(r)?)),
            })
        });
        Ok(Self {
            return_type,
            parameters: parameters.collect::<io::Result<_>>()?,
            varargs: flags & FUNC_VARARGS != 0,
        })
    }
}

impl Declared {
    pub(crate) fn change(&mut self, change: &VariableChange) {
        if let Some(name) = &change.name {
            self.name.clone_from(name);
        }
        if let Some(ty) = &change.ty {
            self.ty.clone_from(ty);
        }
    }
}

impl Variable {
    pub(crate) fn write_all(variables: &[Self], w: &mut impl Write) -> io::Result<()> {
        w.write_all(&(variables.len() as u32).to_le_bytes())?;
        for Self { declared, storage } in variables {
            write_str(w, &declared.name)?;
            write_str(w, &declared.ty)?;
            write_str(w, &storage.space)?;
            w.write_all(&storage.offset.to_le_bytes())?;
            w.write_all(&storage.hash.to_le_bytes())?;
            w.write_all(&[u8::from(storage.use_point.is_some())])?;
            w.write_all(&storage.use_point.unwrap_or(0).to_le_bytes())?;
        }
        Ok(())
    }

    fn read(r: &mut impl Read) -> io::Result<Self> {
        let name = read_string(r)?;
        let ty = read_string(r)?;
        let space = read_string(r)?;
        let (offset, hash) = (read_u64(r)?, read_u64(r)?);
        let (has_use_point, use_point) = (read_u8(r)? != 0, read_u64(r)?);
        Ok(Self {
            declared: Declared { ty, name },
            storage: Storage {
                space,
                offset,
                hash,
                use_point: has_use_point.then_some(use_point),
            },
        })
    }
}

impl Found {
    pub(crate) fn read(r: &mut impl Read) -> io::Result<Option<Self>> {
        Ok(match read_u8(r)? {
            FOUND_PARAMETER => Some(Self::Parameter {
                index: read_u32(r)? as usize,
                prototype: Prototype::read(r)?,
            }),
            FOUND_LOCAL => Some(Self::Local(Variable::read(r)?)),
            _ => None,
        })
    }
}

/// Why `name` cannot name a variable in C.
pub(crate) fn name_problem(name: &str) -> Option<String> {
    let is_part = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let is_valid = name.chars().all(is_part) && !name.starts_with(|c: char| c.is_ascii_digit());
    (!is_valid || name.is_empty()).then(|| {
        "Variable names have letters, digits and underscores, and do not start with a digit.".into()
    })
}

/// Why `ty` is not a type the decompiler knows: `name`, `type *` or `type[count]`.
pub(crate) fn type_problem(ty: &str) -> Option<String> {
    const MAX_ELEMENTS: u32 = 0x10000;
    const NAMES: &[&str] = &[
        "bool",
        "char",
        "byte",
        "uchar",
        "sbyte",
        "schar",
        "short",
        "ushort",
        "int",
        "uint",
        "long",
        "ulong",
        "longlong",
        "ulonglong",
        "size_t",
        "float",
        "double",
        "undefined1",
        "undefined2",
        "undefined4",
        "undefined8",
    ];
    let mut rest = ty.trim();
    let mut is_target = false;
    loop {
        if let Some(target) = rest.strip_suffix('*') {
            (rest, is_target) = (target.trim_end(), true);
        } else if let Some((element, count)) = rest
            .strip_suffix(']')
            .and_then(|open| open.rsplit_once('['))
        {
            let count = count.trim().parse::<u32>();
            if !count.is_ok_and(|count| (1..=MAX_ELEMENTS).contains(&count)) {
                return Some(format!("An array has 1 to {MAX_ELEMENTS} elements."));
            }
            (rest, is_target) = (element.trim_end(), false);
        } else {
            break;
        }
    }
    let is_known = NAMES.contains(&rest)
        || is_target && (matches!(rest, "void" | "code") || name_problem(rest).is_none());
    (!is_known).then(|| {
        format!(
            "No type `{rest}`. Use a C type such as int, ulong or char, or a pointer to any name."
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn types_are_names_pointers_and_arrays() {
        for ty in [
            "int",
            "char *",
            "char * *",
            "request *",
            "void*",
            "uint[4]",
            "char *[2]",
            "code *",
        ] {
            assert_eq!(type_problem(ty), None, "{ty}");
        }
        for ty in [
            "",
            "request",
            "void",
            "*",
            "int[0]",
            "int[x]",
            "a b *",
            "int]",
            "request[2]",
        ] {
            assert!(type_problem(ty).is_some(), "{ty}");
        }
    }

    #[test]
    fn variable_names_are_c_identifiers() {
        assert_eq!(name_problem("buffer_2"), None);
        for name in ["", "2nd", "two words", "a-b", "é"] {
            assert!(name_problem(name).is_some(), "{name}");
        }
    }

    #[test]
    fn variables_are_read_as_written() {
        let variable = Variable {
            declared: Declared {
                ty: "char *".into(),
                name: "path".into(),
            },
            storage: Storage {
                space: "register".into(),
                offset: 0x38,
                hash: 0,
                use_point: Some(0x1000),
            },
        };
        let mut wire = Vec::new();
        Variable::write_all(std::slice::from_ref(&variable), &mut wire).unwrap();
        assert_eq!(Variable::read(&mut &wire[4..]).unwrap(), variable);
    }
}
