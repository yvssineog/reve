use std::{
    io::{self, Read, Write},
    sync::Arc,
};

use reve_analysis::ElfImage;
use reve_model::{Address, Program, Signature};

use crate::{edits::EditStore, index::ProgramIndex};

pub(crate) const CMD_QUIT: u8 = 0;
pub(crate) const CMD_DECOMPILE: u8 = 1;
pub(crate) const CMD_RENAME: u8 = 2;
pub(crate) const CMD_COMMENT: u8 = 3;
pub(crate) const STATUS_OK: u8 = 1;

struct FuncProtoInit {
    ret_type: String,
    params: Vec<(String, String)>,
    varargs: bool,
}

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
        for func in &program.functions {
            let sig_head = func.signature.as_ref().map_or("", |s| s.head.as_str());
            let is_thunk = sig_head.starts_with("thunk ");
            let is_thiscall = sig_head.contains("__thiscall ");
            let is_noreturn = sig_head.contains("noreturn ");
            let proto = is_thunk
                .then(|| func.signature.as_ref().and_then(Self::parse_thunk_proto))
                .flatten();

            let mut flags =
                u8::from(is_noreturn) | (u8::from(is_thunk) << 1) | (u8::from(is_thiscall) << 2);
            if let Some(p) = &proto {
                flags |= 8;
                if p.varargs {
                    flags |= 16;
                }
            }

            Self::write_u64_vec(&mut buf, func.entry.0);
            buf.push(flags);
            Self::write_u32_vec(&mut buf, func.namespace.len() as u32);
            for ns in &func.namespace {
                Self::write_str_vec(&mut buf, ns);
            }
            Self::write_str_vec(&mut buf, &func.name);
            if let Some(p) = proto {
                Self::write_str_vec(&mut buf, &p.ret_type);
                Self::write_u32_vec(&mut buf, p.params.len() as u32);
                for (ty, name) in &p.params {
                    Self::write_str_vec(&mut buf, ty);
                    Self::write_str_vec(&mut buf, name);
                }
            }
        }

        let globals: Vec<(u64, u32, &str)> = elf
            .symbols
            .iter()
            .filter(|sym| !sym.is_function && !sym.is_external && sym.address.0 != 0)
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

    fn parse_thunk_proto(sig: &Signature) -> Option<FuncProtoInit> {
        let mut ret = sig.head.trim();
        for prefix in ["thunk ", "inline ", "noreturn "] {
            if let Some(rest) = ret.strip_prefix(prefix) {
                ret = rest.trim_start();
            }
        }
        for cc in [" __thiscall", " __stdcall", " __cdecl", " __fastcall"] {
            if let Some(rest) = ret.strip_suffix(cc) {
                ret = rest.trim_end();
            }
        }
        let params_raw = sig.parameters.trim();
        if (ret.is_empty() || ret == "undefined") && params_raw.is_empty() {
            return None;
        }

        let mut params = Vec::new();
        let mut varargs = false;
        if !params_raw.is_empty() && params_raw != "void" {
            for item in params_raw.split(',') {
                let item = item.trim();
                if item.is_empty() {
                    continue;
                }
                if item == "..." {
                    varargs = true;
                    break;
                }
                let Some(split) = item.rfind(' ') else {
                    continue;
                };
                let ty = item[..split].trim();
                let name = item[split + 1..].trim();
                if !ty.is_empty() && !name.is_empty() {
                    params.push((ty.to_owned(), name.to_owned()));
                }
            }
        }

        Some(FuncProtoInit {
            ret_type: ret.to_owned(),
            params,
            varargs,
        })
    }

    fn write_u32_vec(buf: &mut Vec<u8>, v: u32) {
        buf.extend_from_slice(&v.to_le_bytes());
    }

    fn write_u64_vec(buf: &mut Vec<u8>, v: u64) {
        buf.extend_from_slice(&v.to_le_bytes());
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
    use super::*;

    #[test]
    fn parse_thunk_proto_extracts_libc_and_varargs() {
        let sig = Signature {
            head: "thunk int ".into(),
            parameters: "char * __format, ...".into(),
        };
        let proto = WorkerPayload::parse_thunk_proto(&sig).unwrap();
        assert_eq!(proto.ret_type, "int");
        assert_eq!(proto.params, vec![("char *".into(), "__format".into())]);
        assert!(proto.varargs);

        let unknown = Signature {
            head: "thunk undefined ".into(),
            parameters: String::new(),
        };
        assert!(WorkerPayload::parse_thunk_proto(&unknown).is_none());
    }
}
