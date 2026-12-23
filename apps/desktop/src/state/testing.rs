use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Mutex};

use gpui_kit::{AppContext as _, Entity, TestAppContext};
use reve_model::{
    Address, Changes, Decompilation, Edit, EditError, EngineSession, Function, FunctionChange,
    HistoryChange, HistoryEntry, Imports, Instruction, Line, Program, ProgramStream, Reference,
    ReferenceKind, References, Site, Steer, Stopper, StreamOutcome, Token, TokenKind,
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
        history: Vec::new(),
        strings: Vec::new(),
        call_returns: Vec::new(),
        unbounded_switches: Vec::new(),
    }
}

/// `main` at 0x1000 and `helper` at 0x1010, two instructions each.
pub fn demo_program() -> Program {
    program(vec![
        function("main", 0x1000, 2),
        function("helper", 0x1010, 2),
    ])
}

pub fn reference(from: u64, to: u64, kind: ReferenceKind) -> Reference {
    Reference {
        from: Site::Memory(Address(from)),
        operand: 0,
        to: Address(to),
        kind,
    }
}

/// `main` calls `helper` and an import, `helper` calls itself, `dispatch` calls through a register.
pub fn calling_program() -> Program {
    use ReferenceKind::*;
    let with_code = |name, entry, code: &[(&str, &str)]| {
        let mut function = function(name, entry, code.len() as u64);
        for (instruction, &(mnemonic, operands)) in function.instructions.iter_mut().zip(code) {
            instruction.mnemonic = mnemonic.into();
            instruction.operands = operands.into();
        }
        function
    };
    Program {
        references: References::new(vec![
            reference(0x3000, 0x1010, Data),
            reference(0x1000, 0x1010, UnconditionalCall),
            Reference {
                from: Site::EntryPoint,
                ..reference(0, 0x1010, External)
            },
            reference(0x1004, 0x2000, UnconditionalCall),
            reference(0x1014, 0x1010, UnconditionalCall),
            reference(0x1020, 0x1010, ComputedCall),
        ]),
        ..program(vec![
            with_code(
                "main",
                0x1000,
                &[("bl", "0x1010"), ("bl", "0x2000"), ("ret", "")],
            ),
            with_code("helper", 0x1010, &[("mov", "x0, #0x1"), ("bl", "0x1010")]),
            with_code("dispatch", 0x1020, &[("blr", "x8")]),
        ])
    }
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

pub fn open_editable(
    cx: &mut TestAppContext,
    program: Program,
    session: Box<FakeSession>,
) -> Entity<Document> {
    cx.update(|cx| {
        let session = cx.new(|_| SessionController::new(Some(session)));
        cx.new(|cx| Document::new(program, session, None, cx))
    })
}

struct Unstoppable;

impl Stopper for Unstoppable {
    fn stop(&self) {}
}

/// An engine session that answers edits from a script, then by doing what was asked.
pub struct FakeSession {
    replies: VecDeque<Result<Changes, EditError>>,
    asked: Arc<Mutex<Vec<Edit>>>,
}

impl FakeSession {
    pub fn new(replies: Vec<Result<Changes, EditError>>) -> Box<Self> {
        Box::new(Self {
            replies: replies.into(),
            asked: Arc::default(),
        })
    }

    /// The edits that reached the engine, shared so a test can read them after handing the session over.
    pub fn asked(&self) -> Arc<Mutex<Vec<Edit>>> {
        self.asked.clone()
    }

    fn carry_out(edit: &Edit) -> Changes {
        match edit.clone() {
            Edit::Rename { entry, name } => Changes {
                functions: vec![FunctionChange {
                    entry,
                    name,
                    signature: None,
                    decompilation: None,
                }],
                ..Changes::default()
            },
            Edit::Comment { address, text } => Changes {
                comments: vec![(address, (!text.is_empty()).then_some(text))],
                ..Changes::default()
            },
            Edit::Bookmark { address, on } => Changes {
                bookmarks: vec![(address, on)],
                ..Changes::default()
            },
            Edit::Variables { .. } => Changes::default(),
        }
    }
}

impl EngineSession for FakeSession {
    fn updates(&mut self) -> Option<Box<dyn ProgramStream>> {
        None
    }

    fn edit(&mut self, edit: &Edit) -> Result<Changes, EditError> {
        let mut asked = self.asked.lock().unwrap();
        asked.push(edit.clone());
        let entry = HistoryEntry {
            id: asked.len() as u64,
            edit: edit.clone(),
            before: String::new(),
        };
        let scripted = self.replies.pop_front();
        scripted.unwrap_or_else(|| {
            Ok(Changes {
                history: Some(HistoryChange::Made(entry)),
                ..Self::carry_out(edit)
            })
        })
    }

    fn undo(&mut self, id: u64) -> Result<Changes, EditError> {
        Ok(Changes {
            history: Some(HistoryChange::Undone(id)),
            ..Changes::default()
        })
    }

    fn stopper(&self) -> Arc<dyn Stopper> {
        Arc::new(Unstoppable)
    }

    fn close(self: Box<Self>) -> io::Result<()> {
        Ok(())
    }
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
