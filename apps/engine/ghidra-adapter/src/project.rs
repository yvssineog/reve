//! ```text
//! <projects>/binaries/<sha256 hex>/
//!   reve.lock      the lease: one rêve window at a time runs Ghidra on the binary. Never removed.
//!   kept           "<attempt> <generation>": the project rêve uses, and how many edits rêve sent it.
//!   kept.<id>.tmp  a pointer being written
//!   a-<unique>/    one project per import, created by Ghidra where it stays:
//!                  ReveAnalysis.gpr, ReveAnalysis.rep/, ReveAnalysis.lock, session.log
//! ```
//!
//! Nothing here is ever renamed except `kept`, which is replaced whole.

use std::{
    fmt,
    fs::{self, File, OpenOptions, TryLockError},
    io::{self, Write},
    path::{Path, PathBuf},
    process,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use prost::Message;

use crate::{
    error::ParserError, headless::PROJECT_NAME, proto::reve::engine::v1 as wire,
    stream::patch_program,
};

const LEASE: &str = "reve.lock";
const KEPT: &str = "kept";
const ATTEMPT: &str = "a-";
const JOURNAL_MAGIC: &[u8; 8] = b"REVEEDIT";
const MAX_EDIT_RECORD: usize = 1 << 28;

static NEXT_ATTEMPT: AtomicU64 = AtomicU64::new(0);

/// One binary's directory of Ghidra projects.
#[derive(Debug)]
pub(crate) struct ProjectDir {
    path: PathBuf,
}

/// What `kept` says: which attempt holds the binary's project, and how many edits rêve sent it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Kept {
    attempt: String,
    generation: u64,
}

/// The binary's lease: an OS lock on `reve.lock`, so only its holder runs Ghidra on the binary,
/// changes its projects or writes its saved exports. Two windows in one rêve exclude each other
/// as two rêves do, since the lock belongs to the open file. The OS drops it when rêve dies.
#[derive(Debug)]
pub(crate) struct Lease {
    locked: File,
}

/// One import's project directory, removed when dropped unless it was kept.
#[derive(Debug)]
pub(crate) struct Attempt {
    path: PathBuf,
    kept: bool,
}

impl ProjectDir {
    /// `<projects_dir>/binaries/<hex>`, created and canonical, since Ghidra resolves project paths
    /// absolutely.
    pub(crate) fn create(projects_dir: &Path, hex: &str) -> Result<Self, ParserError> {
        let path = projects_dir.join("binaries").join(hex);
        fs::create_dir_all(&path)
            .and_then(|()| path.canonicalize())
            .map(|path| Self { path })
            .map_err(|source| ParserError::ProjectDirectory { path, source })
    }

    /// Look up an existing `<projects_dir>/binaries/<hex>` without creating it.
    pub(crate) fn existing(projects_dir: &Path, hex: &str) -> Option<Self> {
        let path = projects_dir
            .join("binaries")
            .join(hex)
            .canonicalize()
            .ok()?;
        Some(Self { path })
    }

    /// The binary's lease, or `None` while another window or rêve holds it. Never blocks.
    pub(crate) fn lease(&self) -> Result<Option<Lease>, ParserError> {
        let path = self.path.join(LEASE);
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path);
        let error = |source| ParserError::ProjectDirectory {
            path: path.clone(),
            source,
        };
        let file = file.map_err(error)?;
        match file.try_lock() {
            Ok(()) => Ok(Some(Lease { locked: file })),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(source)) => Err(error(source)),
        }
    }

    /// The kept project and its directory. `None` only when nothing is kept or the attempt `kept`
    /// names has no project; a `kept` that can't be read or parsed is an error, so it never
    /// passes for "nothing kept" and lets an import collect the real project.
    pub(crate) fn kept(&self) -> Result<Option<(Kept, PathBuf)>, ParserError> {
        let Some(kept) = self.read_kept()? else {
            return Ok(None);
        };
        let path = self.path.join(KEPT);
        let location = self.path.join(&kept.attempt);
        match location.join(format!("{PROJECT_NAME}.gpr")).try_exists() {
            Ok(true) => Ok(Some((kept, location))),
            Ok(false) => Ok(None),
            Err(source) => Err(ParserError::ProjectDirectory { path, source }),
        }
    }

    /// A new, empty directory for one import, after removing every attempt but the one `kept`
    /// names and any pointer left half written. Only the lease holder runs Ghidra here, so no live
    /// rêve's Ghidra is in a removed attempt; one orphaned by a crashed rêve only fails to write.
    pub(crate) fn attempt(&self, _: &Lease) -> Result<Attempt, ParserError> {
        let error = |source| ParserError::ProjectDirectory {
            path: self.path.clone(),
            source,
        };
        let kept = self.read_kept()?;
        let named = kept.as_ref().map(|kept| kept.attempt.as_str());
        for entry in fs::read_dir(&self.path).map_err(error)? {
            let entry = entry.map_err(error)?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if name.starts_with(ATTEMPT) && Some(name) != named {
                let _ = fs::remove_dir_all(entry.path());
            } else if name.starts_with("kept.") && name.ends_with(".tmp") {
                let _ = fs::remove_file(entry.path());
            }
        }

        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        loop {
            let id = NEXT_ATTEMPT.fetch_add(1, Ordering::Relaxed);
            let path = self
                .path
                .join(format!("{ATTEMPT}{}-{timestamp}-{id}", process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Attempt { path, kept: false }),
                Err(source) if source.kind() != io::ErrorKind::AlreadyExists => {
                    return Err(error(source));
                }
                Err(_) => {}
            }
        }
    }

    /// Name `attempt` as the kept project, at generation 0. Call only once Serve.java has sent the
    /// program, which it does after saving it into the project.
    pub(crate) fn keep(&self, _: &Lease, attempt: &mut Attempt) -> io::Result<Kept> {
        let name = attempt.path.file_name().and_then(|name| name.to_str());
        let kept = Kept {
            attempt: name.expect("attempt() names its directories").to_owned(),
            generation: 0,
        };
        self.point(&kept)?;
        attempt.kept = true;
        Ok(kept)
    }

    /// Count one more edit to the kept project.
    pub(crate) fn bump(&self, _: &Lease, kept: &Kept) -> io::Result<Kept> {
        let next = Kept {
            attempt: kept.attempt.clone(),
            generation: kept.generation + 1,
        };
        self.point(&next)?;
        Ok(next)
    }

    fn read_kept(&self) -> Result<Option<Kept>, ParserError> {
        let Some(line) = self.pointer()? else {
            return Ok(None);
        };
        let kept = Kept::parse(&line).ok_or_else(|| ParserError::ProjectDirectory {
            path: self.path.join(KEPT),
            source: io::Error::new(io::ErrorKind::InvalidData, format!("{line:?}")),
        })?;
        Ok(Some(kept))
    }

    fn pointer(&self) -> Result<Option<String>, ParserError> {
        let path = self.path.join(KEPT);
        match fs::read_to_string(&path) {
            Ok(line) => Ok(Some(line)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(ParserError::ProjectDirectory { path, source }),
        }
    }

    fn point(&self, kept: &Kept) -> io::Result<()> {
        let temporary = self.path.join(format!("{KEPT}.{}.tmp", process::id()));
        let destination = self.path.join(KEPT);
        write_synced(&temporary, format!("{kept}\n").as_bytes())
            .and_then(|()| replace_file(&temporary, &destination))
            .inspect_err(|_| {
                let _ = fs::remove_file(&temporary);
            })
    }
}

/// A saved export on disk: the base `.pb` snapshot written once per export, and the append-only
/// `.edits` journal replayed over it so edits never rewrite the whole program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Snapshot {
    pub(crate) program: PathBuf,
    pub(crate) edits: PathBuf,
}

impl Kept {
    pub(crate) fn attempt(&self) -> &str {
        &self.attempt
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    fn parse(line: &str) -> Option<Self> {
        let (attempt, generation) = line.trim_end().split_once(' ')?;
        let named = attempt.strip_prefix(ATTEMPT)?;
        if named.is_empty()
            || !named
                .bytes()
                .all(|byte| byte.is_ascii_digit() || byte == b'-')
        {
            return None;
        }
        Some(Self {
            attempt: attempt.to_owned(),
            generation: generation.parse().ok()?,
        })
    }
}

/// The pointer's contents, which also tell saved exports of different project states apart.
impl fmt::Display for Kept {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} {}", self.attempt, self.generation)
    }
}

impl Lease {
    /// Write `program` as the immutable base snapshot at `generation`, followed by a fresh
    /// `.edits` header naming `generation`. Best effort: a binary that can't be saved is
    /// exported again next time.
    pub(crate) fn save_snapshot(
        &self,
        snapshot: &Snapshot,
        generation: u64,
        program: &wire::Program,
    ) {
        let mut header = [0u8; 16];
        header[..8].copy_from_slice(JOURNAL_MAGIC);
        header[8..16].copy_from_slice(&generation.to_le_bytes());
        let _ = write_atomic(&snapshot.program, &program.encode_to_vec())
            .and_then(|()| write_atomic(&snapshot.edits, &header));
    }

    /// Append one edit's `changes` for `generation` to the snapshot's `.edits` journal. Best
    /// effort: if the journal is missing or unwritable, the next open detects the generation
    /// mismatch and exports the kept project again.
    pub(crate) fn append_edit(
        &self,
        snapshot: &Snapshot,
        generation: u64,
        changes: &wire::Changes,
    ) {
        let payload = changes.encode_to_vec();
        let Ok(len) = u32::try_from(payload.len()) else {
            return;
        };
        let mut frame = Vec::with_capacity(12 + payload.len());
        frame.extend_from_slice(&generation.to_le_bytes());
        frame.extend_from_slice(&len.to_le_bytes());
        frame.extend_from_slice(&payload);
        let _ = OpenOptions::new()
            .append(true)
            .open(&snapshot.edits)
            .and_then(|mut file| {
                file.write_all(&frame)?;
                file.sync_data()
            });
    }
}

/// Load `snapshot` and replay its `.edits` journal if and only if the journal cleanly reaches
/// `expected_generation`. Any missing file, partial tail, or generation mismatch returns `None`.
pub(crate) fn load_snapshot(
    snapshot: &Snapshot,
    expected_generation: u64,
) -> Option<wire::Program> {
    let journal = fs::read(&snapshot.edits).ok()?;
    if journal.len() < 16 || &journal[..8] != JOURNAL_MAGIC {
        return None;
    }
    let mut current = u64::from_le_bytes(journal[8..16].try_into().ok()?);
    if current > expected_generation {
        return None;
    }
    let mut cursor = &journal[16..];
    let mut pending = Vec::new();
    while !cursor.is_empty() {
        if cursor.len() < 12 {
            return None;
        }
        let generation = u64::from_le_bytes(cursor[..8].try_into().ok()?);
        let len = u32::from_le_bytes(cursor[8..12].try_into().ok()?) as usize;
        if generation != current.checked_add(1)? || len > MAX_EDIT_RECORD || cursor.len() - 12 < len
        {
            return None;
        }
        let changes = wire::Changes::decode(&cursor[12..12 + len]).ok()?;
        pending.push(changes);
        current = generation;
        cursor = &cursor[12 + len..];
    }
    if current != expected_generation {
        return None;
    }
    let bytes = fs::read(&snapshot.program).ok()?;
    let mut program = wire::Program::decode(bytes.as_slice()).ok()?;
    for changes in &pending {
        patch_program(&mut program, changes);
    }
    Some(program)
}

fn write_atomic(destination: &Path, bytes: &[u8]) -> io::Result<()> {
    let temporary = destination.with_extension(format!("{}.tmp", process::id()));
    destination
        .parent()
        .map_or(Ok(()), fs::create_dir_all)
        .and_then(|()| write_synced(&temporary, bytes))
        .and_then(|()| replace_file(&temporary, destination))
        .inspect_err(|_| {
            let _ = fs::remove_file(&temporary);
        })
}

impl Drop for Lease {
    // Closing the file alone leaves the lock held while a process another thread is spawning
    // still has a copy of the descriptor, for up to tens of milliseconds.
    fn drop(&mut self) {
        let _ = self.locked.unlock();
    }
}

impl Attempt {
    /// The directory to pass as Ghidra's project location.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for Attempt {
    fn drop(&mut self) {
        if !self.kept {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

fn write_synced(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = File::create(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

// On Windows, a concurrent reader on `kept` can briefly make MoveFileExW return PermissionDenied.
#[cfg(windows)]
fn replace_file(from: &Path, to: &Path) -> io::Result<()> {
    for attempt in 0..5 {
        match fs::rename(from, to) {
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied && attempt < 4 => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            result => return result,
        }
    }
    unreachable!()
}

#[cfg(not(windows))]
fn replace_file(from: &Path, to: &Path) -> io::Result<()> {
    fs::rename(from, to)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDirectory;

    fn binary(temp: &TempDirectory) -> ProjectDir {
        ProjectDir::create(&temp.path().join("projects"), "ab12").unwrap()
    }

    fn names(directory: &ProjectDir) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(&directory.path)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn two_leases_on_one_binary_exclude_each_other() {
        let temp = TempDirectory::new("project-lease").unwrap();
        let directory = binary(&temp);

        let lease = directory.lease().unwrap().expect("the binary is free");
        assert!(directory.lease().unwrap().is_none(), "the binary is held");
        drop(lease);
        assert!(
            directory.lease().unwrap().is_some(),
            "a dropped lease frees the binary"
        );
    }

    #[test]
    fn keeping_names_the_attempt_at_generation_zero_and_bumping_counts_edits() {
        let temp = TempDirectory::new("project-keep").unwrap();
        let directory = binary(&temp);
        let lease = directory.lease().unwrap().unwrap();
        let mut attempt = directory.attempt(&lease).unwrap();
        assert!(directory.kept().unwrap().is_none(), "nothing is kept yet");

        fs::write(attempt.path().join("ReveAnalysis.gpr"), "").unwrap();
        let kept = directory.keep(&lease, &mut attempt).unwrap();
        let location = attempt.path().to_owned();
        drop(attempt);
        assert_eq!(directory.kept().unwrap(), Some((kept.clone(), location)));
        assert!(kept.to_string().starts_with("a-") && kept.to_string().ends_with(" 0"));

        let bumped = directory.bump(&lease, &kept).unwrap();
        assert_eq!(directory.kept().unwrap().unwrap().0, bumped);
        assert_eq!(bumped.generation, 1);
        assert_eq!(names(&directory), [&kept.attempt, "kept", "reve.lock"]);
    }

    #[test]
    fn stale_attempts_go_and_the_kept_one_never_does() {
        let temp = TempDirectory::new("project-collect").unwrap();
        let directory = binary(&temp);
        let lease = directory.lease().unwrap().unwrap();
        for stale in ["a-1-1-1", "a-1-1-2"] {
            fs::create_dir_all(directory.path.join(stale).join("ReveAnalysis.rep")).unwrap();
        }
        fs::create_dir(directory.path.join("a-1-1-3")).unwrap();
        fs::write(directory.path.join("a-1-1-3").join("ReveAnalysis.gpr"), "").unwrap();
        fs::write(directory.path.join("kept"), "a-1-1-3 7\n").unwrap();
        fs::write(directory.path.join("kept.99.tmp"), "a-1-1-1 0\n").unwrap();

        let attempt = directory.attempt(&lease).unwrap();

        let fresh = attempt.path().file_name().unwrap().to_str().unwrap();
        assert_eq!(names(&directory), ["a-1-1-3", fresh, "kept", "reve.lock"]);
        drop(attempt);
        assert_eq!(names(&directory), ["a-1-1-3", "kept", "reve.lock"]);
        assert_eq!(directory.kept().unwrap().unwrap().0.generation, 7);
    }

    #[test]
    fn an_unreadable_kept_is_an_error_and_collects_nothing() {
        let temp = TempDirectory::new("project-unreadable").unwrap();
        let directory = binary(&temp);
        let lease = directory.lease().unwrap().unwrap();
        fs::create_dir(directory.path.join("a-1-1-1")).unwrap();

        fs::create_dir(directory.path.join("kept")).unwrap();
        assert!(directory.kept().is_err());
        assert!(directory.attempt(&lease).is_err());
        assert!(directory.path.join("a-1-1-1").is_dir());

        fs::remove_dir(directory.path.join("kept")).unwrap();
        fs::write(directory.path.join("kept"), "../elsewhere 0\n").unwrap();
        assert!(directory.kept().is_err(), "a pointer outside the binary");
        assert!(
            directory.attempt(&lease).is_err(),
            "a corrupt pointer refuses to collect attempts"
        );
        assert!(directory.path.join("a-1-1-1").is_dir());

        fs::write(directory.path.join("kept"), "a- 0\n").unwrap();
        assert!(directory.kept().is_err(), "an empty attempt suffix");
        assert!(directory.attempt(&lease).is_err());
        assert!(directory.path.join("a-1-1-1").is_dir());
    }

    #[test]
    fn snapshot_journal_replays_edits_and_rejects_mismatched_or_truncated_logs() {
        let temp = TempDirectory::new("project-journal").unwrap();
        let directory = binary(&temp);
        let lease = directory.lease().unwrap().unwrap();
        let snapshot = Snapshot {
            program: temp.path().join("cache.pb"),
            edits: temp.path().join("cache.edits"),
        };
        let base = wire::Program {
            name: "demo".into(),
            functions: vec![wire::Function {
                name: "FUN_00001000".into(),
                entry: 0x1000,
                decompilation: Some(wire::Decompilation {
                    status: wire::decompilation::Status::Succeeded as i32,
                    signature: "void FUN_00001000(void)".into(),
                    ..wire::Decompilation::default()
                }),
                ..wire::Function::default()
            }],
            ..wire::Program::default()
        };
        lease.save_snapshot(&snapshot, 0, &base);
        assert_eq!(
            load_snapshot(&snapshot, 0).unwrap().functions[0].name,
            "FUN_00001000"
        );
        assert!(
            load_snapshot(&snapshot, 1).is_none(),
            "future generation misses"
        );

        let rename = wire::Changes {
            functions: vec![wire::Function {
                name: "parse".into(),
                entry: 0x1000,
                decompilation: Some(wire::Decompilation {
                    status: wire::decompilation::Status::Succeeded as i32,
                    signature: "void parse(void)".into(),
                    ..wire::Decompilation::default()
                }),
                ..wire::Function::default()
            }],
            ..wire::Changes::default()
        };
        lease.append_edit(&snapshot, 1, &rename);
        lease.append_edit(&snapshot, 2, &wire::Changes::default());
        assert!(load_snapshot(&snapshot, 0).is_none());
        assert!(load_snapshot(&snapshot, 1).is_none());
        let loaded = load_snapshot(&snapshot, 2).unwrap();
        assert_eq!(loaded.functions[0].name, "parse");

        // A torn write at the end invalidates the journal rather than loading stale data.
        let mut bytes = fs::read(&snapshot.edits).unwrap();
        bytes.extend_from_slice(&[1, 2, 3, 4]);
        fs::write(&snapshot.edits, bytes).unwrap();
        assert!(load_snapshot(&snapshot, 2).is_none());
        assert!(load_snapshot(&snapshot, 3).is_none());
    }
}
