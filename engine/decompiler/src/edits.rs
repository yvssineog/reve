use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::Path,
};

use reve_model::{Address, Program};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
pub(crate) struct EditStore {
    #[serde(default)]
    pub renames: BTreeMap<u64, String>,
    #[serde(default)]
    pub comments: BTreeMap<u64, String>,
    #[serde(default)]
    pub bookmarks: BTreeSet<u64>,
}

impl EditStore {
    pub(crate) fn load(path: &Path) -> Self {
        let Ok(raw) = fs::read_to_string(path) else {
            return Self::default();
        };
        serde_json::from_str(&raw).unwrap_or_default()
    }

    pub(crate) fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, json)?;
        fs::rename(&tmp, path)
    }

    pub(crate) fn apply_to_program(&self, program: &mut Program) {
        for func in &mut program.functions {
            if let Some(name) = self.renames.get(&func.entry.0) {
                func.name = name.clone();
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
    }
}

#[cfg(test)]
mod tests {
    use reve_model::{Function, Imports, Instruction, References};
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn edit_store_round_trips_and_applies_to_program() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("demo.json");

        let mut edits = EditStore::default();
        edits.renames.insert(0x1000, "parse_header".into());
        edits.comments.insert(0x1000, "entry point".into());
        edits.bookmarks.insert(0x1004);
        edits.save(&path).unwrap();

        let loaded = EditStore::load(&path);
        assert_eq!(loaded, edits);

        let mut program = Program {
            name: "demo".into(),
            format: "ELF".into(),
            architecture: "x86:LE:64:default".into(),
            address_size_bits: 64,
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
