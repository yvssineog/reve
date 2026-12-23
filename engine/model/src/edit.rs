use std::{fmt, io};

use crate::{Address, Decompilation, Signature};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Edit {
    Rename {
        entry: Address,
        name: String,
    },
    Comment {
        address: Address,
        text: String,
    },
    Bookmark {
        address: Address,
        on: bool,
    },
    /// Names and types parameters and local variables of a function. All of them go by the names in
    /// the same C, because the decompiler numbers the unnamed ones again after each edit.
    Variables {
        function: Address,
        changes: Vec<VariableChange>,
    },
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct VariableChange {
    pub variable: String,
    /// An empty name brings back what the decompiler makes of the variable.
    pub name: Option<String>,
    pub ty: Option<String>,
}

/// An edit that can be undone.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HistoryEntry {
    pub id: u64,
    pub edit: Edit,
    /// The name or text it replaced, empty when there was none.
    pub before: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HistoryChange {
    Made(HistoryEntry),
    Undone(u64),
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Changes {
    pub functions: Vec<FunctionChange>,
    pub comments: Vec<(Address, Option<String>)>,
    pub bookmarks: Vec<(Address, bool)>,
    pub strings: Vec<(Address, Vec<String>)>,
    pub history: Option<HistoryChange>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FunctionChange {
    pub entry: Address,
    pub name: String,
    /// `None` when it did not change.
    pub signature: Option<Signature>,
    pub decompilation: Option<Decompilation>,
}

#[derive(Debug)]
pub enum EditError {
    Refused(String),
    Lost(io::Error),
}

impl fmt::Display for EditError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(why) => formatter.write_str(why),
            Self::Lost(error) => write!(formatter, "engine session lost: {error}"),
        }
    }
}

impl std::error::Error for EditError {}
