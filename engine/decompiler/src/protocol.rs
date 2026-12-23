use std::{
    io::{self, Read, Write},
    sync::Arc,
};

use reve_analysis::ElfImage;
use reve_model::{Address, CallingConvention, Function, Program, ReferenceKind};

use crate::{
    declaration::{Prototype, Variable},
    edits::EditStore,
    index::ProgramIndex,
};

pub(crate) const CMD_QUIT: u8 = 0;
pub(crate) const CMD_DECOMPILE: u8 = 1;
pub(crate) const CMD_RENAME: u8 = 2;
pub(crate) const CMD_COMMENT: u8 = 3;
pub(crate) const CMD_DECLARE: u8 = 4;
pub(crate) const CMD_FIND_VARIABLES: u8 = 5;
pub(crate) const STATUS_OK: u8 = 1;

const FUNC_NORETURN: u8 = 0x01;
const FUNC_THUNK: u8 = 0x02;
const FUNC_THISCALL: u8 = 0x04;
pub(crate) const FUNC_HAS_PROTO: u8 = 0x08;
pub(crate) const FUNC_VARARGS: u8 = 0x10;

#[derive(Clone, Debug)]
pub(crate) struct WorkerPayload {
    bytes: Arc<Vec<u8>>,
}

impl WorkerPayload {
    pub(crate) fn from_program(
        elf: &ElfImage,
        program: &Program,
        index: &ProgramIndex,
        edits: &EditStore,
    ) -> Self {
        let mut buf = Vec::with_capacity(64 * 1024);

        Self::write_u32_vec(&mut buf, elf.segments.len() as u32);
        for seg in &elf.segments {
            let flags = u8::from(seg.read) | (u8::from(seg.write) << 1) | (u8::from(seg.exec) << 2);
            Self::write_u64_vec(&mut buf, seg.vaddr);
            Self::write_u64_vec(&mut buf, seg.mem_size);
            buf.push(flags);
            Self::write_u32_vec(&mut buf, seg.data.len() as u32);
            buf.extend_from_slice(&seg.data);
        }

        let readonly_ranges = Self::collect_readonly_ranges(elf);
        Self::write_u32_vec(&mut buf, readonly_ranges.len() as u32);
        for (start, end) in readonly_ranges {
            Self::write_u64_vec(&mut buf, start);
            Self::write_u64_vec(&mut buf, end);
        }

        Self::write_u32_vec(&mut buf, program.functions.len() as u32);
        let call_returns = index.by_function(&program.call_returns);
        let unbounded_switches = index.by_function(&program.unbounded_switches);
        let inlined = index.inlined(program);
        for func in &program.functions {
            let shown = || {
                let inlined = inlined.get(&func.entry).into_iter().flatten();
                std::iter::once(&func.entry).chain(inlined)
            };
            let calls: Vec<Address> = shown()
                .filter_map(|entry| call_returns.get(entry))
                .flatten()
                .copied()
                .collect();
            let jumps: Vec<Address> = shown()
                .filter_map(|entry| unbounded_switches.get(entry))
                .flatten()
                .copied()
                .collect();
            Self::write_function(&mut buf, func);
            Self::write_addresses(&mut buf, &calls);
            Self::write_u32_vec(&mut buf, jumps.len() as u32);
            for jump in jumps {
                let cases: Vec<Address> = program
                    .references
                    .from(jump)
                    .filter(|r| r.kind == ReferenceKind::ComputedJump)
                    .map(|r| r.to)
                    .collect();
                Self::write_u64_vec(&mut buf, jump.0);
                Self::write_addresses(&mut buf, &cases);
            }
            let declared = edits.declarations.get(&func.entry.0);
            let variables = declared.map_or(&[][..], |declared| &declared.variables);
            Variable::write_all(variables, &mut buf).expect("a Vec takes every write");
        }

        let globals: Vec<(u64, u32, &str)> = elf
            .symbols
            .iter()
            .filter(|sym| !sym.is_function && sym.address.0 != 0)
            .map(|sym| {
                let name = sym
                    .demangled
                    .as_ref()
                    .map_or(sym.raw_name.as_str(), |d| d.name.as_str());
                (sym.address.0, sym.size.min(u32::MAX as u64) as u32, name)
            })
            .collect();
        Self::write_u32_vec(&mut buf, globals.len() as u32);
        for (addr, size, name) in globals {
            Self::write_u64_vec(&mut buf, addr);
            Self::write_u32_vec(&mut buf, size);
            Self::write_str_vec(&mut buf, name);
        }

        Self::write_u32_vec(&mut buf, program.strings.len() as u32);
        for string in &program.strings {
            Self::write_u64_vec(&mut buf, string.address.0);
            Self::write_str_vec(&mut buf, &string.text);
        }

        let comments: Vec<(u64, u64, &str)> = edits
            .comments
            .iter()
            .filter_map(|(&addr, text)| {
                let func_entry = index.function_of(Address(addr))?;
                Some((func_entry.0, addr, text.as_str()))
            })
            .collect();
        Self::write_u32_vec(&mut buf, comments.len() as u32);
        for (func_entry, addr, text) in comments {
            Self::write_u64_vec(&mut buf, func_entry);
            Self::write_u64_vec(&mut buf, addr);
            Self::write_str_vec(&mut buf, text);
        }

        Self {
            bytes: Arc::new(buf),
        }
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    fn collect_readonly_ranges(elf: &ElfImage) -> Vec<(u64, u64)> {
        let mut ranges: Vec<(u64, u64)> = elf
            .sections
            .iter()
            .filter(|sec| !sec.write && !sec.exec && sec.size > 0)
            .map(|sec| (sec.vaddr, sec.vaddr.saturating_add(sec.size - 1)))
            .collect();
        if ranges.is_empty() {
            for seg in &elf.segments {
                if seg.read && !seg.write && seg.mem_size > 0 {
                    ranges.push((seg.vaddr, seg.vaddr.saturating_add(seg.mem_size - 1)));
                }
            }
        }
        ranges
    }

    fn write_function(buf: &mut Vec<u8>, func: &Function) {
        let signature = func.signature.as_ref();
        let noreturn = signature.is_some_and(|s| s.noreturn);
        let thunk = signature.is_some_and(|s| s.thunk);
        let thiscall = signature.is_some_and(|s| s.convention == Some(CallingConvention::Thiscall));
        let prototype = signature
            .filter(|s| s.thunk || s.declared)
            .and_then(Prototype::from_signature);
        let varargs = prototype.as_ref().is_some_and(|p| p.varargs);
        let flags = [
            (noreturn, FUNC_NORETURN),
            (thunk, FUNC_THUNK),
            (thiscall, FUNC_THISCALL),
            (prototype.is_some(), FUNC_HAS_PROTO),
            (varargs, FUNC_VARARGS),
        ]
        .into_iter()
        .filter_map(|(set, bit)| set.then_some(bit))
        .fold(0, |flags, bit| flags | bit);

        Self::write_u64_vec(buf, func.entry.0);
        buf.push(flags);
        Self::write_u32_vec(buf, func.namespace.len() as u32);
        for ns in &func.namespace {
            Self::write_str_vec(buf, ns);
        }
        Self::write_str_vec(buf, &func.name);
        if let Some(prototype) = prototype {
            prototype.write_types(buf).expect("a Vec takes every write");
        }
    }

    fn write_u32_vec(buf: &mut Vec<u8>, v: u32) {
        buf.extend_from_slice(&v.to_le_bytes());
    }

    fn write_u64_vec(buf: &mut Vec<u8>, v: u64) {
        buf.extend_from_slice(&v.to_le_bytes());
    }

    fn write_addresses(buf: &mut Vec<u8>, addresses: &[Address]) {
        Self::write_u32_vec(buf, addresses.len() as u32);
        for address in addresses {
            Self::write_u64_vec(buf, address.0);
        }
    }

    fn write_str_vec(buf: &mut Vec<u8>, s: &str) {
        Self::write_u32_vec(buf, s.len() as u32);
        buf.extend_from_slice(s.as_bytes());
    }
}

pub(crate) fn write_str(w: &mut impl Write, s: &str) -> io::Result<()> {
    w.write_all(&(s.len() as u32).to_le_bytes())?;
    w.write_all(s.as_bytes())
}

pub(crate) fn read_u8(r: &mut impl Read) -> io::Result<u8> {
    let mut b = [0u8; 1];
    r.read_exact(&mut b)?;
    Ok(b[0])
}

pub(crate) fn read_u32(r: &mut impl Read) -> io::Result<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

pub(crate) fn read_u64(r: &mut impl Read) -> io::Result<u64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}

pub(crate) fn read_string(r: &mut impl Read) -> io::Result<String> {
    let len = read_u32(r)? as usize;
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

#[cfg(test)]
mod tests {
    use reve_model::{Parameter, ParameterList, Signature};

    use super::*;

    fn written(signature: Signature) -> (u8, Vec<u8>) {
        let func = Function {
            name: "f".into(),
            namespace: Vec::new(),
            entry: Address(0x1000),
            size: 0,
            instructions: Vec::new(),
            plate: None,
            signature: Some(signature),
            decompilation: None,
        };
        let mut buf = Vec::new();
        WorkerPayload::write_function(&mut buf, &func);
        let after_name = 8 + 1 + 4 + 4 + func.name.len();
        (buf[8], buf[after_name..].to_vec())
    }

    fn text(s: &str) -> Vec<u8> {
        [&(s.len() as u32).to_le_bytes(), s.as_bytes()].concat()
    }

    #[test]
    fn thunk_prototypes_are_written_from_typed_signature_fields() {
        let unknown = Signature {
            thunk: true,
            noreturn: false,
            declared: false,
            return_type: None,
            convention: None,
            parameters: None,
        };
        assert_eq!(written(unknown.clone()), (FUNC_THUNK, Vec::new()));

        let printf = Signature {
            return_type: Some("int".into()),
            parameters: Some(ParameterList {
                items: vec![Parameter {
                    ty: "char *".into(),
                    name: "__format".into(),
                }],
                varargs: true,
            }),
            ..unknown.clone()
        };
        assert_eq!(
            written(printf.clone()),
            (
                FUNC_THUNK | FUNC_HAS_PROTO | FUNC_VARARGS,
                [
                    text("int"),
                    1u32.to_le_bytes().to_vec(),
                    text("char *"),
                    text("__format"),
                    text(""),
                    0u64.to_le_bytes().to_vec(),
                ]
                .concat()
            )
        );

        let noreturn_void_list = Signature {
            noreturn: true,
            parameters: Some(ParameterList::default()),
            ..unknown
        };
        assert_eq!(
            written(noreturn_void_list),
            (
                FUNC_NORETURN | FUNC_THUNK | FUNC_HAS_PROTO,
                [text("undefined"), 0u32.to_le_bytes().to_vec()].concat()
            )
        );

        let method = Signature {
            thunk: false,
            convention: Some(CallingConvention::Thiscall),
            ..printf
        };
        assert_eq!(written(method), (FUNC_THISCALL, Vec::new()));
    }
}
