use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::Path,
};

use reve_model::{Address, Edit, EditError, HistoryEntry, Program};
use serde::{Deserialize, Serialize};

use crate::{declaration::FunctionDeclaration, history::Record};

const VERSION: u32 = 2;

#[derive(Deserialize)]
struct Header {
    #[serde(default)]
    version: u32,
}

#[derive(Serialize)]
struct Versioned<'a> {
    version: u32,
    #[serde(flatten)]
    edits: &'a EditStore,
}

#[derive(Debug)]
pub(crate) enum LoadError {
    Unreadable(io::Error),
    Unparseable(serde_json::Error),
    /// Written by a later release, whose format this one cannot be trusted to rewrite.
    Newer(u32),
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
pub(crate) struct EditStore {
    #[serde(default)]
    pub renames: BTreeMap<u64, String>,
    #[serde(default)]
    pub comments: BTreeMap<u64, String>,
    #[serde(default)]
    pub bookmarks: BTreeSet<u64>,
    /// By function entry.
    #[serde(default)]
    pub declarations: BTreeMap<u64, FunctionDeclaration>,
    #[serde(default)]
    history: Vec<Record>,
    /// How many edits were ever made, so that an undone one never gives its id to another.
    #[serde(default)]
    made: u64,
}

impl EditStore {
    /// Empty only when no file exists: any other failure is the caller's to keep from being overwritten.
    pub(crate) fn load(path: &Path) -> Result<Self, LoadError> {
        let raw = match fs::read(path) {
            Ok(raw) => raw,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(err) => return Err(LoadError::Unreadable(err)),
        };
        let header: Header = serde_json::from_slice(&raw).map_err(LoadError::Unparseable)?;
        if header.version > VERSION {
            return Err(LoadError::Newer(header.version));
        }
        serde_json::from_slice(&raw).map_err(LoadError::Unparseable)
    }

    pub(crate) fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let versioned = Versioned {
            version: VERSION,
            edits: self,
        };
        let json = serde_json::to_string_pretty(&versioned)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, json)?;
        fs::rename(&tmp, path)
    }

    pub(crate) fn declaration(&self, function: Address) -> FunctionDeclaration {
        let declared = self.declarations.get(&function.0);
        declared.cloned().unwrap_or_default()
    }

    /// Puts `edit` in the history. `before` is the name or text it replaces.
    pub(crate) fn record(&mut self, edit: &Edit, before: String) -> HistoryEntry {
        self.made += 1;
        let declaration = match edit {
            Edit::Variables { function, .. } => self.declaration(*function),
            _ => FunctionDeclaration::default(),
        };
        let record = Record::new(self.made, edit, before, declaration);
        let entry = record.entry();
        self.history.push(record);
        entry
    }

    /// Takes an edit out of the history, to be undone.
    pub(crate) fn take(&mut self, id: u64) -> Result<Record, EditError> {
        let found = self.history.iter().position(|record| record.id == id);
        let Some(ix) = found else {
            return Err(EditError::Refused("This change is undone already.".into()));
        };
        let record = self.history.remove(ix);
        let mut later = self.history[ix..].iter();
        if later.any(|later| later.overlaps(&record)) {
            let why = "Undo the later change to the same thing first.";
            return Err(EditError::Refused(why.into()));
        }
        Ok(record)
    }

    pub(crate) fn apply_to_program(&self, program: &mut Program) {
        for func in &mut program.functions {
            if let Some(name) = self.renames.get(&func.entry.0) {
                func.name = name.clone();
            }
            if let Some(signature) = &mut func.signature
                && let Some(declaration) = self.declarations.get(&func.entry.0)
                && let Some(prototype) = &declaration.prototype
            {
                prototype.apply_to(signature);
            }
            for insn in &mut func.instructions {
                if let Some(comment) = self.comments.get(&insn.address.0)
                    && !comment.is_empty()
                {
                    insn.comment = Some(comment.clone());
                    insn.strings.clear();
                }
            }
        }
        program.bookmarks = self.bookmarks.iter().copied().map(Address).collect();
        program.history = self.history.iter().map(Record::entry).collect();
    }
}

/// Moves edit files from `old` into `new`, keeping the newer copy when both hold a binary's edits.
pub(crate) fn migrate_dir(old: &Path, new: &Path) -> io::Result<()> {
    if old == new {
        return Ok(());
    }
    let entries = match fs::read_dir(old) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    fs::create_dir_all(new)?;
    for entry in entries {
        let from = entry?.path();
        if from.extension().is_none_or(|ext| ext != "json") {
            continue;
        }
        let to = new.join(from.file_name().expect("directory entries are named"));
        let modified = |path: &Path| fs::metadata(path).and_then(|meta| meta.modified());
        if let Ok(kept) = modified(&to)
            && kept >= modified(&from)?
        {
            continue;
        }
        // The cache and data directories can sit on different filesystems, where rename fails.
        fs::rename(&from, &to)
            .or_else(|_| fs::copy(&from, &to).and_then(|_| fs::remove_file(&from)))?;
    }
    let _ = fs::remove_dir(old);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use reve_model::{Function, Imports, Instruction, References};
    use tempfile::tempdir;

    use super::*;

    fn write_at(path: &Path, text: &str, seconds: u64) {
        fs::write(path, text).unwrap();
        let file = fs::File::options().write(true).open(path).unwrap();
        file.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(seconds))
            .unwrap();
    }

    #[test]
    fn load_treats_only_a_missing_file_as_empty() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("demo.json");
        assert_eq!(EditStore::load(&path).unwrap(), EditStore::default());

        fs::write(&path, r#"{"bookmarks": [4100]}"#).unwrap();
        let unversioned = EditStore::load(&path).expect("files written before versioning load");
        assert_eq!(unversioned.bookmarks, BTreeSet::from([4100]));

        unversioned.save(&path).unwrap();
        assert!(
            fs::read_to_string(&path)
                .unwrap()
                .contains(r#""version": 2"#)
        );
        assert_eq!(EditStore::load(&path).unwrap(), unversioned);

        fs::write(&path, r#"{"bookmarks": [41"#).unwrap();
        assert!(matches!(
            EditStore::load(&path),
            Err(LoadError::Unparseable(_))
        ));
        fs::write(&path, r#"{"version": 3, "bookmarks": {}}"#).unwrap();
        assert!(matches!(EditStore::load(&path), Err(LoadError::Newer(3))));
        assert!(matches!(
            EditStore::load(dir.path()),
            Err(LoadError::Unreadable(_))
        ));
    }

    #[test]
    fn migration_moves_edits_once_and_never_replaces_a_newer_copy() {
        let root = tempdir().unwrap();
        let (old, new) = (root.path().join("cache"), root.path().join("data"));
        fs::create_dir_all(&old).unwrap();
        fs::create_dir_all(&new).unwrap();
        write_at(&old.join("only-old.json"), "only old", 100);
        write_at(&old.join("new-is-newer.json"), "stale", 100);
        write_at(&new.join("new-is-newer.json"), "current", 200);
        write_at(&old.join("old-is-newer.json"), "current", 200);
        write_at(&new.join("old-is-newer.json"), "stale", 100);
        write_at(&old.join("half-written.json.tmp"), "junk", 100);

        let read = |dir: &Path, name: &str| fs::read_to_string(dir.join(name)).ok();
        for _ in 0..2 {
            migrate_dir(&old, &new).unwrap();
            assert_eq!(read(&new, "only-old.json").as_deref(), Some("only old"));
            assert_eq!(read(&old, "only-old.json"), None);
            assert_eq!(read(&new, "new-is-newer.json").as_deref(), Some("current"));
            assert_eq!(read(&old, "new-is-newer.json").as_deref(), Some("stale"));
            assert_eq!(read(&new, "old-is-newer.json").as_deref(), Some("current"));
            assert_eq!(read(&old, "old-is-newer.json"), None);
            assert_eq!(read(&new, "half-written.json.tmp"), None);
        }

        migrate_dir(&new, &new).unwrap();
        assert_eq!(read(&new, "only-old.json").as_deref(), Some("only old"));
        migrate_dir(&root.path().join("never-existed"), &new).unwrap();
    }

    #[test]
    fn edit_store_round_trips_and_applies_to_program() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("demo.json");

        let mut edits = EditStore::default();
        edits.renames.insert(0x1000, "parse_header".into());
        edits.comments.insert(0x1000, "entry point".into());
        edits.bookmarks.insert(0x1004);
        edits.save(&path).unwrap();

        let loaded = EditStore::load(&path).unwrap();
        assert_eq!(loaded, edits);

        let mut program = Program {
            name: "demo".into(),
            architecture: "x86:LE:64:default".into(),
            functions: vec![Function {
                name: "FUN_00001000".into(),
                namespace: Vec::new(),
                entry: Address(0x1000),
                size: 8,
                instructions: vec![
                    Instruction {
                        address: Address(0x1000),
                        size: 4,
                        mnemonic: "MOV".into(),
                        operands: "EAX, 0x1".into(),
                        bytes: vec![0xb8, 1, 0, 0],
                        comment: None,
                        strings: vec!["= \"hello\"".into()],
                    },
                    Instruction {
                        address: Address(0x1004),
                        size: 1,
                        mnemonic: "RET".into(),
                        operands: String::new(),
                        bytes: vec![0xc3],
                        comment: None,
                        strings: Vec::new(),
                    },
                ],
                plate: None,
                signature: None,
                decompilation: None,
            }],
            bookmarks: Vec::new(),
            references: References::default(),
            imports: Imports::default(),
            start: Some(Address(0x1000)),
            history: Vec::new(),
            strings: Vec::new(),
            call_returns: Vec::new(),
            unbounded_switches: Vec::new(),
            sha256: [0; 32],
        };

        loaded.apply_to_program(&mut program);
        assert_eq!(program.functions[0].name, "parse_header");
        assert_eq!(
            program.functions[0].instructions[0].comment.as_deref(),
            Some("entry point")
        );
        assert!(program.functions[0].instructions[0].strings.is_empty());
        assert_eq!(program.bookmarks, vec![Address(0x1004)]);
    }
}
