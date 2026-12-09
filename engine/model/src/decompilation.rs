use crate::Address;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Decompilation {
    pub status: DecompilationStatus,
    pub signature: String,
    pub c_code: String,
    pub error_message: Option<String>,
    pub lines: Vec<Line>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Line {
    pub tokens: Vec<Token>,
    pub addresses: Vec<Address>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Token {
    pub text: String,
    pub kind: TokenKind,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum TokenKind {
    #[default]
    Plain,
    Keyword,
    Comment,
    Type,
    Function,
    Variable,
    Constant,
    Parameter,
    Global,
    Error,
    Special,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DecompilationStatus {
    #[default]
    Unspecified,
    Succeeded,
    Failed,
    TimedOut,
    NotAttempted,
}
