use std::collections::VecDeque;
use std::sync::Arc;

use gpui_kit::{AppContext as _, Entity, TestAppContext};
use reve_model::{
    Address, Decompilation, Function, Imports, Instruction, Line, Program, ProgramStream,
    References, Steer, StreamOutcome, Token, TokenKind,
};

use crate::state::{Document, SessionController};

pub fn function(name: &str, entry: u64, instructions: u64) -> Function {
    Function {
        name: name.into(),
        namespace: Vec::new(),
        entry: Address(entry),
        size: 4 * instructions,
        instructions: (0..instructions)
            .map(|ix| Instruction {
                address: Address(entry + 4 * ix),
                size: 4,
                mnemonic: "nop".into(),
                operands: String::new(),
                bytes: vec![0; 4],
                comment: None,
                strings: Vec::new(),
            })
            .collect(),
        plate: None,
        signature: None,
        decompilation: None,
    }
}

pub fn program(functions: Vec<Function>) -> Program {
    Program {
        name: "demo".into(),
        architecture: "AARCH64:LE:64:v8A".into(),
        functions,
        bookmarks: Vec::new(),
        references: References::default(),
        imports: Imports::default(),
        sha256: [0; 32],
        start: None,
    }
}

/// `main` at 0x1000 and `helper` at 0x1010, two instructions each.
pub fn demo_program() -> Program {
    program(vec![
        function("main", 0x1000, 2),
        function("helper", 0x1010, 2),
    ])
}

pub fn decompiled(text: &str) -> Decompilation {
    Decompilation::Succeeded {
        signature: String::new(),
        lines: vec![Line {
            tokens: vec![Token {
                text: text.into(),
                kind: TokenKind::Plain,
            }],
            addresses: Vec::new(),
        }],
    }
}

pub fn open(cx: &mut TestAppContext, program: Program) -> Entity<Document> {
    cx.update(|cx| {
        let session = cx.new(|_| SessionController::new(None));
        cx.new(|cx| Document::new(program, session, None, cx))
    })
}

struct Unsteered;

impl Steer for Unsteered {
    fn focus(&self, _: &[Address]) {}
}

/// A decompilation stream that hands out its batches, then ends with `outcome`.
pub struct FakeStream {
    batches: VecDeque<Vec<(Address, Decompilation)>>,
    outcome: StreamOutcome,
}

impl FakeStream {
    pub fn new(batches: Vec<Vec<(Address, Decompilation)>>, outcome: StreamOutcome) -> Box<Self> {
        Box::new(Self {
            batches: batches.into(),
            outcome,
        })
    }
}

impl ProgramStream for FakeStream {
    fn next_update(&mut self) -> Option<Vec<(Address, Decompilation)>> {
        self.batches.pop_front()
    }

    fn steer(&self) -> Arc<dyn Steer> {
        Arc::new(Unsteered)
    }

    fn outcome(&self) -> Option<&StreamOutcome> {
        self.batches.is_empty().then_some(&self.outcome)
    }
}
