use std::collections::BTreeMap;

use gimli::{
    AttributeValue, DebuggingInformationEntry, Dwarf, EndianSlice, LittleEndian, Operation,
    Register, Unit, UnitOffset, UnitSectionOffset,
};
use rayon::prelude::*;
use reve_model::{Address, CallingConvention, Parameter, ParameterList, Signature};

/// Bounds chains of typedefs, qualifiers and references to other entries.
const MAX_LINKS: usize = 32;
/// DWARF numbers of RDI, RSI, RDX, RCX, R8 and R9, then of XMM0 to XMM7.
const INTEGER_REGISTERS: [u16; 6] = [5, 4, 1, 2, 8, 9];
const FLOAT_REGISTERS: [u16; 8] = [17, 18, 19, 20, 21, 22, 23, 24];

type Section<'a> = EndianSlice<'a, LittleEndian>;
type Entry<'unit, 'a> = DebuggingInformationEntry<'unit, 'unit, Section<'a>>;

/// A function as its compiler describes it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct DebugFunction {
    pub size: u64,
    /// The mangled name, where there is one.
    pub name: String,
    pub declaration: Option<Declaration>,
}

/// Types a function takes and returns, all of which fit in one register.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Declaration {
    pub return_type: String,
    pub parameters: ParameterList,
}

impl Declaration {
    pub(crate) fn apply_to(&self, signature: &mut Signature) {
        signature.declared = true;
        signature.return_type = Some(self.return_type.clone());
        signature.parameters = Some(self.parameters.clone());
        if self
            .parameters
            .items
            .first()
            .is_some_and(|first| first.name == "this")
        {
            signature.convention = Some(CallingConvention::Thiscall);
        }
    }
}

/// Functions by entry. `base` is where the image is loaded, `section` finds a section by name.
pub(crate) fn functions<'a>(
    base: u64,
    section: impl Fn(&str) -> &'a [u8],
) -> BTreeMap<Address, DebugFunction> {
    let load = |id: gimli::SectionId| {
        Ok::<_, gimli::Error>(EndianSlice::new(section(id.name()), LittleEndian))
    };
    let Ok(dwarf) = Dwarf::load(load) else {
        return BTreeMap::new();
    };
    let mut headers = Vec::new();
    let mut units = dwarf.units();
    while let Ok(Some(header)) = units.next() {
        headers.push(header);
    }
    headers
        .into_par_iter()
        .filter_map(|header| dwarf.unit(header).ok())
        .flat_map_iter(|unit| {
            UnitReader {
                dwarf: &dwarf,
                unit,
            }
            .functions()
        })
        .map(|(entry, function)| (Address(entry.wrapping_add(base)), function))
        .collect()
}

struct UnitReader<'d, 'a> {
    dwarf: &'d Dwarf<Section<'a>>,
    unit: Unit<Section<'a>>,
}

impl<'a> UnitReader<'_, 'a> {
    fn functions(&self) -> Vec<(u64, DebugFunction)> {
        let mut found = Vec::new();
        let mut entries = self.unit.entries();
        while let Ok(Some((_, entry))) = entries.next_dfs() {
            if entry.tag() == gimli::DW_TAG_subprogram
                && let Some(function) = self.function(entry)
            {
                found.push(function);
            }
        }
        found
    }

    fn function(&self, entry: &Entry<'_, 'a>) -> Option<(u64, DebugFunction)> {
        let mut ranges = self.dwarf.die_ranges(&self.unit, entry).ok()?;
        let range = ranges.next().ok()??;
        if range.begin == 0 || range.end <= range.begin {
            return None;
        }
        let name = self
            .text(entry, gimli::DW_AT_linkage_name)
            .or_else(|| self.text(entry, gimli::DW_AT_name))?;
        let function = DebugFunction {
            size: range.end - range.begin,
            name,
            declaration: self.declaration(entry, range.begin),
        };
        Some((range.begin, function))
    }

    /// `None` when a value takes several registers, or when the compiler moved the arguments.
    fn declaration(&self, entry: &Entry<'_, 'a>, start: u64) -> Option<Declaration> {
        let return_type = match self.link(entry, gimli::DW_AT_type) {
            Some(ty) => self.scalar(ty)?.name,
            None => "void".into(),
        };
        let mut integers = INTEGER_REGISTERS.iter();
        let mut floats = FLOAT_REGISTERS.iter();
        let mut parameters = ParameterList::default();
        let mut tree = self.unit.entries_tree(Some(entry.offset())).ok()?;
        let mut children = tree.root().ok()?.children();
        while let Some(child) = children.next().ok()? {
            let child = child.entry();
            match child.tag() {
                gimli::DW_TAG_formal_parameter => {}
                gimli::DW_TAG_unspecified_parameters => {
                    parameters.varargs = true;
                    continue;
                }
                _ => continue,
            }
            let ty = self.scalar(self.link(child, gimli::DW_AT_type)?)?;
            let expected = if ty.is_float {
                floats.next()
            } else {
                integers.next()
            };
            if !self.arrives_in(child, start, expected.copied()) {
                return None;
            }
            let number = parameters.items.len() + 1;
            parameters.items.push(Parameter {
                ty: ty.name,
                name: self
                    .text(child, gimli::DW_AT_name)
                    .unwrap_or_else(|| format!("param_{number}")),
            });
        }
        Some(Declaration {
            return_type,
            parameters,
        })
    }

    /// Whether a parameter is where the calling convention puts it, as far as the entry tells.
    fn arrives_in(&self, parameter: &Entry<'_, 'a>, start: u64, expected: Option<u16>) -> bool {
        let location = match parameter.attr_value(gimli::DW_AT_location) {
            Ok(Some(AttributeValue::Exprloc(expression))) => Some(expression),
            Ok(Some(location)) => {
                let Ok(Some(mut list)) = self.dwarf.attr_locations(&self.unit, location) else {
                    return false;
                };
                let mut at_entry = None;
                while let Ok(Some(entry)) = list.next() {
                    if entry.range.begin == start {
                        at_entry = Some(entry.data);
                        break;
                    }
                }
                at_entry
            }
            _ => None,
        };
        let Some(location) = location else {
            return false;
        };
        match location.operations(self.unit.encoding()).next() {
            Ok(Some(Operation::Register {
                register: Register(register),
            })) => Some(register) == expected,
            Ok(Some(_)) => true,
            _ => false,
        }
    }

    fn scalar(&self, ty: UnitOffset) -> Option<Scalar> {
        let mut ty = ty;
        for _ in 0..MAX_LINKS {
            let entry = self.unit.entry(ty).ok()?;
            let size = entry
                .attr_value(gimli::DW_AT_byte_size)
                .ok()?
                .and_then(|size| size.udata_value());
            match entry.tag() {
                gimli::DW_TAG_typedef
                | gimli::DW_TAG_const_type
                | gimli::DW_TAG_volatile_type
                | gimli::DW_TAG_restrict_type
                | gimli::DW_TAG_atomic_type => {
                    ty = self.link(&entry, gimli::DW_AT_type)?;
                }
                gimli::DW_TAG_base_type => {
                    let Some(AttributeValue::Encoding(encoding)) =
                        entry.attr_value(gimli::DW_AT_encoding).ok()?
                    else {
                        return None;
                    };
                    let name = match (encoding, size?) {
                        (gimli::DW_ATE_boolean, 1) => "bool",
                        (gimli::DW_ATE_signed_char, 1) => "char",
                        (gimli::DW_ATE_unsigned_char, 1) => "uchar",
                        (gimli::DW_ATE_signed, 1) => "sbyte",
                        (gimli::DW_ATE_signed, 2) => "short",
                        (gimli::DW_ATE_signed, 4) => "int",
                        (gimli::DW_ATE_signed, 8) => "long",
                        (gimli::DW_ATE_unsigned, 1) => "byte",
                        (gimli::DW_ATE_unsigned | gimli::DW_ATE_UTF, 2) => "ushort",
                        (gimli::DW_ATE_unsigned | gimli::DW_ATE_UTF, 4) => "uint",
                        (gimli::DW_ATE_unsigned, 8) => "ulong",
                        (gimli::DW_ATE_float, 4) => "float",
                        (gimli::DW_ATE_float, 8) => "double",
                        _ => return None,
                    };
                    return Some(Scalar {
                        name: name.into(),
                        is_float: encoding == gimli::DW_ATE_float,
                    });
                }
                gimli::DW_TAG_enumeration_type => {
                    let name = match size? {
                        1 => "byte",
                        2 => "ushort",
                        4 => "uint",
                        8 => "ulong",
                        _ => return None,
                    };
                    return Some(Scalar {
                        name: name.into(),
                        is_float: false,
                    });
                }
                gimli::DW_TAG_pointer_type
                | gimli::DW_TAG_reference_type
                | gimli::DW_TAG_rvalue_reference_type => {
                    let pointee = self.link(&entry, gimli::DW_AT_type);
                    let pointee = pointee.and_then(|ty| self.pointee(ty));
                    return Some(Scalar {
                        name: format!("{} *", pointee.as_deref().unwrap_or("void")),
                        is_float: false,
                    });
                }
                _ => return None,
            }
        }
        None
    }

    /// The name of a type behind a pointer, where aggregates count too.
    fn pointee(&self, ty: UnitOffset) -> Option<String> {
        let mut ty = ty;
        let mut alias = None;
        for _ in 0..MAX_LINKS {
            let entry = self.unit.entry(ty).ok()?;
            match entry.tag() {
                gimli::DW_TAG_structure_type
                | gimli::DW_TAG_class_type
                | gimli::DW_TAG_union_type => {
                    return self
                        .text(&entry, gimli::DW_AT_name)
                        .or(alias)
                        .filter(|name| is_identifier(name));
                }
                gimli::DW_TAG_subroutine_type => return Some("code".into()),
                gimli::DW_TAG_typedef => alias = self.text(&entry, gimli::DW_AT_name),
                gimli::DW_TAG_const_type
                | gimli::DW_TAG_volatile_type
                | gimli::DW_TAG_restrict_type
                | gimli::DW_TAG_atomic_type
                | gimli::DW_TAG_array_type => {}
                _ => return self.scalar(ty).map(|scalar| scalar.name),
            }
            ty = self.link(&entry, gimli::DW_AT_type)?;
        }
        None
    }

    fn text(&self, entry: &Entry<'_, 'a>, name: gimli::DwAt) -> Option<String> {
        let value = self.attribute(entry, name)?;
        let text = self.dwarf.attr_string(&self.unit, value).ok()?;
        let text = text.to_string_lossy().into_owned();
        (!text.is_empty()).then_some(text)
    }

    fn link(&self, entry: &Entry<'_, 'a>, name: gimli::DwAt) -> Option<UnitOffset> {
        let value = self.attribute(entry, name)?;
        self.in_unit(value)
    }

    /// An attribute of the entry, or of the one it is a copy or the definition of.
    // ponytail: only follows links inside the unit, so functions inlined across units by LTO are
    // left without names. Read the other unit's header when that matters.
    fn attribute(
        &self,
        entry: &Entry<'_, 'a>,
        name: gimli::DwAt,
    ) -> Option<AttributeValue<Section<'a>>> {
        if let Some(value) = entry.attr_value(name).ok()? {
            return Some(value);
        }
        let mut next = self.origin(entry);
        for _ in 0..MAX_LINKS {
            let entry = self.unit.entry(next?).ok()?;
            if let Some(value) = entry.attr_value(name).ok()? {
                return Some(value);
            }
            next = self.origin(&entry);
        }
        None
    }

    fn origin(&self, entry: &Entry<'_, 'a>) -> Option<UnitOffset> {
        [gimli::DW_AT_abstract_origin, gimli::DW_AT_specification]
            .into_iter()
            .find_map(|name| entry.attr_value(name).ok()?)
            .and_then(|value| self.in_unit(value))
    }

    fn in_unit(&self, value: AttributeValue<Section<'a>>) -> Option<UnitOffset> {
        match value {
            AttributeValue::UnitRef(offset) => Some(offset),
            AttributeValue::DebugInfoRef(offset) => {
                UnitSectionOffset::from(offset).to_unit_offset(&self.unit)
            }
            _ => None,
        }
    }
}

struct Scalar {
    name: String,
    is_float: bool,
}

fn is_identifier(name: &str) -> bool {
    let is_part = |c: char| c.is_ascii_alphanumeric() || c == '_';
    name.chars().all(is_part) && !name.starts_with(|c: char| c.is_ascii_digit())
}
