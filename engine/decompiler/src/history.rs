use reve_model::{Address, Edit, HistoryEntry, VariableChange};
use serde::{Deserialize, Serialize};

use crate::declaration::FunctionDeclaration;

/// An edit as saved, with what it replaced.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct Record {
    pub id: u64,
    edit: StoredEdit,
    before: String,
    /// What was declared about the function whose variables the edit changed.
    #[serde(default, skip_serializing_if = "FunctionDeclaration::is_empty")]
    pub declaration: FunctionDeclaration,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum StoredEdit {
    Rename {
        entry: u64,
        name: String,
    },
    Comment {
        address: u64,
        text: String,
    },
    Bookmark {
        address: u64,
        on: bool,
    },
    Variables {
        function: u64,
        /// The variable, its new name and its new type.
        changes: Vec<(String, Option<String>, Option<String>)>,
    },
}

impl Record {
    pub(crate) fn new(
        id: u64,
        edit: &Edit,
        before: String,
        declaration: FunctionDeclaration,
    ) -> Self {
        Self {
            id,
            edit: edit.into(),
            before,
            declaration,
        }
    }

    pub(crate) fn entry(&self) -> HistoryEntry {
        HistoryEntry {
            id: self.id,
            edit: (&self.edit).into(),
            before: self.before.clone(),
        }
    }

    /// Whether both edits change the same thing, so that undoing one alone would undo the other.
    pub(crate) fn overlaps(&self, other: &Self) -> bool {
        use StoredEdit::*;
        match (&self.edit, &other.edit) {
            (Rename { entry: a, .. }, Rename { entry: b, .. })
            | (Comment { address: a, .. }, Comment { address: b, .. })
            | (Bookmark { address: a, .. }, Bookmark { address: b, .. })
            | (Variables { function: a, .. }, Variables { function: b, .. }) => a == b,
            _ => false,
        }
    }
}

impl From<&Edit> for StoredEdit {
    fn from(edit: &Edit) -> Self {
        match edit.clone() {
            Edit::Rename { entry, name } => Self::Rename {
                entry: entry.0,
                name,
            },
            Edit::Comment { address, text } => Self::Comment {
                address: address.0,
                text,
            },
            Edit::Bookmark { address, on } => Self::Bookmark {
                address: address.0,
                on,
            },
            Edit::Variables { function, changes } => Self::Variables {
                function: function.0,
                changes: changes
                    .into_iter()
                    .map(|change| (change.variable, change.name, change.ty))
                    .collect(),
            },
        }
    }
}

impl From<&StoredEdit> for Edit {
    fn from(edit: &StoredEdit) -> Self {
        match edit.clone() {
            StoredEdit::Rename { entry, name } => Self::Rename {
                entry: Address(entry),
                name,
            },
            StoredEdit::Comment { address, text } => Self::Comment {
                address: Address(address),
                text,
            },
            StoredEdit::Bookmark { address, on } => Self::Bookmark {
                address: Address(address),
                on,
            },
            StoredEdit::Variables { function, changes } => Self::Variables {
                function: Address(function),
                changes: changes
                    .into_iter()
                    .map(|(variable, name, ty)| VariableChange { variable, name, ty })
                    .collect(),
            },
        }
    }
}
