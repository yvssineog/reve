use std::{fmt, io};

use crate::{Address, Decompilation, Imports};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Edit {
    Rename { entry: Address, name: String },
    Comment { address: Address, text: String },
    Bookmark { address: Address, on: bool },
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Changes {
    pub functions: Vec<FunctionChange>,
    pub comments: Vec<(Address, Option<String>)>,
    pub bookmarks: Vec<(Address, bool)>,
    pub imports: Option<Imports>,
    pub strings: Vec<(Address, Vec<String>)>,
    pub start: Option<Address>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FunctionChange {
    pub entry: Address,
    pub name: String,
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
