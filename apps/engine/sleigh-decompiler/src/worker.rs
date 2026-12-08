//! Single warm `reve-decompile-worker` child process and binary stdin/stdout RPC framing.

use std::{
    collections::HashMap,
    io::{self, BufReader, BufWriter, Read, Write},
    path::Path,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::Arc,
};

use reve_model::{Address, Decompilation, DecompilationStatus};

use crate::markup::parse_clang_markup;

const CMD_QUIT: u8 = 0;
const CMD_DECOMPILE: u8 = 1;
const CMD_RENAME: u8 = 2;
const CMD_COMMENT: u8 = 3;

const STATUS_OK: u8 = 1;

/// Pre-serialized immutable binary image + initial symbol/comment snapshot shared across all
/// worker processes in a pool.
#[derive(Clone, Debug)]
pub struct WorkerInit {
    pub bytes: Arc<Vec<u8>>,
}

#[derive(Clone, Debug)]
pub struct SegmentInit<'a> {
    pub vaddr: u64,
    pub mem_size: u64,
    pub flags: u8,
    pub data: &'a [u8],
}

#[derive(Clone, Debug)]
pub struct FuncProtoInit {
    pub ret_type: String,
    pub params: Vec<(String, String)>,
    pub varargs: bool,
}

#[derive(Clone, Debug)]
pub struct FuncInit {
    pub entry: u64,
    pub is_noreturn: bool,
    pub is_thunk: bool,
    pub is_thiscall: bool,
    pub namespace: Vec<String>,
    pub name: String,
    pub proto: Option<FuncProtoInit>,
}

#[derive(Clone, Debug)]
pub struct GlobalInit {
    pub addr: u64,
    pub size: u32,
    pub name: String,
}

#[derive(Clone, Debug)]
pub struct CommentInit {
    pub func_entry: u64,
    pub addr: u64,
    pub text: String,
}

impl WorkerInit {
    pub fn encode(
        segments: &[SegmentInit<'_>],
        readonly_ranges: &[(u64, u64)],
        funcs: &[FuncInit],
        globals: &[GlobalInit],
        comments: &[CommentInit],
    ) -> Self {
        let mut buf = Vec::with_capacity(64 * 1024);
        write_u32_vec(&mut buf, segments.len() as u32);
        for seg in segments {
            write_u64_vec(&mut buf, seg.vaddr);
            write_u64_vec(&mut buf, seg.mem_size);
            buf.push(seg.flags);
            write_u32_vec(&mut buf, seg.data.len() as u32);
            buf.extend_from_slice(seg.data);
        }

        write_u32_vec(&mut buf, readonly_ranges.len() as u32);
        for &(start, end) in readonly_ranges {
            write_u64_vec(&mut buf, start);
            write_u64_vec(&mut buf, end);
        }

        write_u32_vec(&mut buf, funcs.len() as u32);
        for f in funcs {
            write_u64_vec(&mut buf, f.entry);
            let mut flags = u8::from(f.is_noreturn)
                | (u8::from(f.is_thunk) << 1)
                | (u8::from(f.is_thiscall) << 2);
            if let Some(proto) = &f.proto {
                flags |= 8;
                if proto.varargs {
                    flags |= 16;
                }
            }
            buf.push(flags);
            write_u32_vec(&mut buf, f.namespace.len() as u32);
            for ns in &f.namespace {
                write_str_vec(&mut buf, ns);
            }
            write_str_vec(&mut buf, &f.name);
            if let Some(proto) = &f.proto {
                write_str_vec(&mut buf, &proto.ret_type);
                write_u32_vec(&mut buf, proto.params.len() as u32);
                for (ty, name) in &proto.params {
                    write_str_vec(&mut buf, ty);
                    write_str_vec(&mut buf, name);
                }
            }
        }

        write_u32_vec(&mut buf, globals.len() as u32);
        for g in globals {
            write_u64_vec(&mut buf, g.addr);
            write_u32_vec(&mut buf, g.size);
            write_str_vec(&mut buf, &g.name);
        }

        write_u32_vec(&mut buf, comments.len() as u32);
        for c in comments {
            write_u64_vec(&mut buf, c.func_entry);
            write_u64_vec(&mut buf, c.addr);
            write_str_vec(&mut buf, &c.text);
        }

        Self {
            bytes: Arc::new(buf),
        }
    }
}

/// One warm `reve-decompile-worker` child process.
pub struct WorkerProcess {
    child: Child,
    stdin: BufWriter<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl WorkerProcess {
    /// Spawn a worker, transmit `init`, and wait for its `READY` byte.
    pub fn spawn(
        worker_bin: &Path,
        sleigh_home: &Path,
        arch_id: &str,
        init: &WorkerInit,
    ) -> io::Result<Self> {
        let mut child = Command::new(worker_bin)
            .arg(sleigh_home)
            .arg(arch_id)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;

        let mut stdin = BufWriter::new(child.stdin.take().expect("piped stdin"));
        let mut stdout = BufReader::new(child.stdout.take().expect("piped stdout"));

        stdin.write_all(&init.bytes)?;
        stdin.flush()?;

        let mut ready = [0u8; 1];
        if let Err(err) = stdout.read_exact(&mut ready) {
            let mut stderr_msg = String::new();
            if let Some(mut se) = child.stderr.take() {
                let _ = se.read_to_string(&mut stderr_msg);
            }
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(
                err.kind(),
                format!("sleigh worker init failed: {err} ({})", stderr_msg.trim()),
            ));
        }
        if ready[0] != STATUS_OK {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::other("sleigh worker rejected init payload"));
        }

        Ok(Self {
            child,
            stdin,
            stdout,
        })
    }

    /// Decompile one function by entry address.
    pub fn decompile(&mut self, entry: Address) -> io::Result<Decompilation> {
        self.stdin.write_all(&[CMD_DECOMPILE])?;
        self.stdin.write_all(&entry.0.to_le_bytes())?;
        self.stdin.flush()?;

        let status = read_u8(&mut self.stdout)?;
        let payload = read_string(&mut self.stdout)?;
        let num_ops = read_u32(&mut self.stdout)? as usize;
        let mut op_addrs = HashMap::with_capacity(num_ops);
        for _ in 0..num_ops {
            let op_time = read_u32(&mut self.stdout)?;
            let addr = read_u64(&mut self.stdout)?;
            op_addrs.insert(op_time, addr);
        }

        if status == STATUS_OK {
            Ok(parse_clang_markup(&payload, &op_addrs))
        } else {
            Ok(Decompilation {
                status: DecompilationStatus::Failed,
                signature: String::new(),
                c_code: String::new(),
                error_message: Some(if payload.is_empty() {
                    "Native Sleigh decompiler could not decompile this function.".into()
                } else {
                    payload
                }),
                lines: Vec::new(),
            })
        }
    }

    /// Rename a function symbol inside this worker's live database.
    pub fn rename(&mut self, entry: Address, new_name: &str) -> io::Result<()> {
        self.stdin.write_all(&[CMD_RENAME])?;
        self.stdin.write_all(&entry.0.to_le_bytes())?;
        write_str(&mut self.stdin, new_name)?;
        self.stdin.flush()?;
        let status = read_u8(&mut self.stdout)?;
        if status == STATUS_OK {
            Ok(())
        } else {
            Err(io::Error::other("sleigh worker rename failed"))
        }
    }

    /// Update an EOL comment inside this worker's live comment database.
    pub fn comment(&mut self, func_entry: Address, addr: Address, text: &str) -> io::Result<()> {
        self.stdin.write_all(&[CMD_COMMENT])?;
        self.stdin.write_all(&func_entry.0.to_le_bytes())?;
        self.stdin.write_all(&addr.0.to_le_bytes())?;
        write_str(&mut self.stdin, text)?;
        self.stdin.flush()?;
        let status = read_u8(&mut self.stdout)?;
        if status == STATUS_OK {
            Ok(())
        } else {
            Err(io::Error::other("sleigh worker comment failed"))
        }
    }

    /// Ask the worker to exit cleanly.
    pub fn shutdown(mut self) {
        let _ = self.stdin.write_all(&[CMD_QUIT]);
        let _ = self.stdin.flush();
        let _ = self.child.wait();
    }
}

impl Drop for WorkerProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn write_u32_vec(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn write_u64_vec(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn write_str_vec(buf: &mut Vec<u8>, s: &str) {
    write_u32_vec(buf, s.len() as u32);
    buf.extend_from_slice(s.as_bytes());
}

fn write_str(w: &mut impl Write, s: &str) -> io::Result<()> {
    w.write_all(&(s.len() as u32).to_le_bytes())?;
    w.write_all(s.as_bytes())
}

fn read_u8(r: &mut impl Read) -> io::Result<u8> {
    let mut b = [0u8; 1];
    r.read_exact(&mut b)?;
    Ok(b[0])
}

fn read_u32(r: &mut impl Read) -> io::Result<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

fn read_u64(r: &mut impl Read) -> io::Result<u64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}

fn read_string(r: &mut impl Read) -> io::Result<String> {
    let len = read_u32(r)? as usize;
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}
