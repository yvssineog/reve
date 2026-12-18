use crate::Address;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Decompilation {
    Succeeded { signature: String, lines: Vec<Line> },
    Failed(String),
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
