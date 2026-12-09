use std::{
    collections::HashMap,
    io::{self, BufReader, BufWriter, Read, Write},
    path::Path,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
};

use reve_model::{Address, Decompilation, DecompilationStatus};

use crate::{
    markup::MarkupParser,
    protocol::{
        CMD_COMMENT, CMD_DECOMPILE, CMD_QUIT, CMD_RENAME, STATUS_OK, WorkerPayload, read_string,
        read_u8, read_u32, read_u64, write_str,
    },
};

pub(crate) struct WorkerProcess {
    child: Child,
    stdin: BufWriter<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl WorkerProcess {
    pub(crate) fn spawn(
        worker_bin: &Path,
        sleigh_home: &Path,
        arch_id: &str,
        payload: &WorkerPayload,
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

        stdin.write_all(payload.as_bytes())?;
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
                format!(
                    "decompiler worker init failed: {err} ({})",
                    stderr_msg.trim()
                ),
            ));
        }
        if ready[0] != STATUS_OK {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::other("decompiler worker rejected init payload"));
        }

        Ok(Self {
            child,
            stdin,
            stdout,
        })
    }

    pub(crate) fn decompile(&mut self, entry: Address) -> io::Result<Decompilation> {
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
            Ok(MarkupParser::parse(&payload, &op_addrs))
        } else {
            Ok(Decompilation {
                status: DecompilationStatus::Failed,
                signature: String::new(),
                c_code: String::new(),
                error_message: Some(if payload.is_empty() {
                    "Decompiler could not decompile this function.".into()
                } else {
                    payload
                }),
                lines: Vec::new(),
            })
        }
    }

    pub(crate) fn rename(&mut self, entry: Address, new_name: &str) -> io::Result<()> {
        self.stdin.write_all(&[CMD_RENAME])?;
        self.stdin.write_all(&entry.0.to_le_bytes())?;
        write_str(&mut self.stdin, new_name)?;
        self.stdin.flush()?;
        if read_u8(&mut self.stdout)? == STATUS_OK {
            Ok(())
        } else {
            Err(io::Error::other("decompiler worker rename failed"))
        }
    }

    pub(crate) fn comment(
        &mut self,
        func_entry: Address,
        addr: Address,
        text: &str,
    ) -> io::Result<()> {
        self.stdin.write_all(&[CMD_COMMENT])?;
        self.stdin.write_all(&func_entry.0.to_le_bytes())?;
        self.stdin.write_all(&addr.0.to_le_bytes())?;
        write_str(&mut self.stdin, text)?;
        self.stdin.flush()?;
        if read_u8(&mut self.stdout)? == STATUS_OK {
            Ok(())
        } else {
            Err(io::Error::other("decompiler worker comment failed"))
        }
    }

    pub(crate) fn shutdown(mut self) {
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
