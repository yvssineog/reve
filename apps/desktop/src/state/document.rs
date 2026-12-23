use std::borrow::Cow;
use std::collections::HashSet;
use std::sync::Arc;

use gpui_kit::*;
use reve_model::{
    Address, Changes, Decompilation, Edit, Function, HistoryEntry, Instruction, Program,
    ProgramStream, Steer,
};

use crate::state::format;
use crate::state::session::{EditOutcome, SessionController};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DocumentEvent {
    /// The cursor was placed, and views that show it should scroll this way.
    CursorMoved(ScrollStrategy),
    FunctionsRenamed,
    /// Comments, bookmarks or the strings beside an instruction changed.
    AnnotationsChanged,
    /// Streamed decompilations arrived, or the stream ended.
    DecompilationsFilled,
    /// An edit was made or undone.
    HistoryChanged,
}

/// How functions are on screen, in the order the decompiler serves them.
#[derive(Clone, Copy)]
pub enum InView {
    AsCode,
    ByName,
}

#[derive(Default)]
pub struct NavigationHistory {
    back: Vec<Address>,
    forward: Vec<Address>,
}

impl NavigationHistory {
    pub fn can_go_back(&self) -> bool {
        !self.back.is_empty()
    }

    pub fn can_go_forward(&self) -> bool {
        !self.forward.is_empty()
    }

    pub fn leave(&mut self, from: Address) {
        self.back.push(from);
        self.forward.clear();
    }

    pub fn back(&mut self, from: Address) -> Option<Address> {
        let to = self.back.pop()?;
        self.forward.push(from);
        Some(to)
    }

    pub fn forward(&mut self, from: Address) -> Option<Address> {
        let to = self.forward.pop()?;
        self.back.push(from);
        Some(to)
    }
}

/// Shared program state, cursor, navigation history, and decompiler steering; panes subscribe to its events.
pub struct Document {
    program: Program,
    addresses: Vec<(Address, usize, usize)>,
    cursor: Address,
    digits: usize,
    history: NavigationHistory,
    steer: Option<Arc<dyn Steer>>,
    focused: Vec<Address>,
    in_view: [Vec<Address>; 2],
    session: Entity<SessionController>,
}

impl Document {
    pub fn new(
        program: Program,
        session: Entity<SessionController>,
        updates: Option<Box<dyn ProgramStream>>,
        cx: &mut Context<Self>,
    ) -> Self {
        let weak = cx.weak_entity();
        let steer = updates.map(|u| session.update(cx, |s, cx| s.stream(u, weak, cx)));
        let digits = format::address_digits(&program);
        let addresses = Self::build_address_index(&program);
        let cursor = program
            .start
            .and_then(|start| Self::snap_address(&addresses, start))
            .or_else(|| Self::first_instruction_address(&program))
            .unwrap_or(Address(0));

        Self {
            program,
            addresses,
            cursor,
            digits,
            history: NavigationHistory::default(),
            steer,
            focused: Vec::new(),
            in_view: Default::default(),
            session,
        }
    }

    pub fn program(&self) -> &Program {
        &self.program
    }

    /// Every instruction in address order, with the indexes of its function and of itself in there.
    pub fn addresses(&self) -> &[(Address, usize, usize)] {
        &self.addresses
    }

    pub fn session(&self) -> &Entity<SessionController> {
        &self.session
    }

    pub fn address(&self) -> Address {
        self.cursor
    }

    pub fn digits(&self) -> usize {
        self.digits
    }

    pub fn decompiling(&self) -> bool {
        self.steer.is_some()
    }

    pub fn can_go_back(&self) -> bool {
        self.history.can_go_back()
    }

    pub fn can_go_forward(&self) -> bool {
        self.history.can_go_forward()
    }

    pub fn hex(&self, address: Address) -> String {
        format::hex(address, self.digits)
    }

    pub fn is_bookmarked(&self, address: Address) -> bool {
        self.program.bookmarks.binary_search(&address).is_ok()
    }

    pub fn function_at(&self, entry: Address) -> Option<&Function> {
        let ix = self
            .program
            .functions
            .binary_search_by_key(&entry, |function| function.entry)
            .ok()?;
        Some(&self.program.functions[ix])
    }

    pub fn at(&self, address: Address) -> Option<(&Function, &Instruction)> {
        let ix = self
            .addresses
            .binary_search_by_key(&address, |&(addr, _, _)| addr)
            .ok()?;
        let (_, f_ix, i_ix) = self.addresses[ix];
        let func = &self.program.functions[f_ix];
        Some((func, &func.instructions[i_ix]))
    }

    pub fn at_or_after(&self, address: Address) -> Option<(&Function, &Instruction)> {
        let ix = self.addresses.partition_point(|&(at, _, _)| at < address);
        let &(_, f_ix, i_ix) = self.addresses.get(ix)?;
        let func = &self.program.functions[f_ix];
        Some((func, &func.instructions[i_ix]))
    }

    /// Whether `address` lies between the first and the last instruction.
    pub fn spans(&self, address: Address) -> bool {
        match (self.addresses.first(), self.addresses.last()) {
            (Some(&(first, ..)), Some(&(last, ..))) => (first..=last).contains(&address),
            _ => false,
        }
    }

    pub fn current_code(&self) -> (&Function, &Instruction) {
        self.at(self.cursor)
            .expect("document cursor points to a valid instruction")
    }

    pub fn function(&self) -> &Function {
        self.current_code().0
    }

    pub fn named_function(&self) -> &Function {
        let (function, instruction) = self.current_code();
        self.callee(instruction).unwrap_or(function)
    }

    pub fn subject(&self) -> Address {
        let (function, instruction) = self.current_code();
        let (references, at) = (&self.program.references, instruction.address);
        let len = u64::from(instruction.size);
        references
            .target(at)
            .or_else(|| references.to_unit(at, len).next().map(|_| at))
            .unwrap_or(function.entry)
    }

    pub fn label(&self, address: Address) -> String {
        if let Some(function) = self.function_at(address) {
            return function.name.clone();
        }
        let string = self.program.string_at(address);
        string.map_or_else(|| self.hex(address), |string| format!("{:?}", string.text))
    }

    pub fn callee(&self, instruction: &Instruction) -> Option<&Function> {
        if instruction.operands.contains(',') {
            return None;
        }
        let flow = self
            .program
            .references
            .flow(instruction.address)
            .filter(|flow| !flow.kind.is_computed() && flow.operand <= 0)?;
        self.function_at(flow.to)
    }

    pub fn operands<'a>(&'a self, instruction: &'a Instruction) -> Cow<'a, str> {
        match self.callee(instruction) {
            Some(function) => format::qualified_name(function).into(),
            None => instruction.operands.as_str().into(),
        }
    }

    pub fn code_text(&self, instruction: &Instruction) -> String {
        let code = format!("{} {}", instruction.mnemonic, self.operands(instruction));
        code.trim_end().to_owned()
    }

    /// Jumps to `address`, recording the previous location for Back navigation.
    pub fn go_to(&mut self, address: Address, cx: &mut Context<Self>) {
        if self.at(address).is_none() {
            return;
        }
        if address != self.cursor {
            self.history.leave(self.cursor);
        }
        self.set_cursor(address, ScrollStrategy::Center, cx);
    }

    /// Moves the cursor to `address` without recording a history jump.
    pub fn move_to(&mut self, address: Address, cx: &mut Context<Self>) {
        if self.at(address).is_some() {
            self.set_cursor(address, ScrollStrategy::Nearest, cx);
        }
    }

    pub fn follow_cursor(&mut self, cx: &mut Context<Self>) {
        if let Some(to) = self.program.references.target(self.cursor) {
            self.go_to(to, cx);
        }
    }

    pub fn back(&mut self, cx: &mut Context<Self>) {
        if let Some(to) = self.history.back(self.cursor) {
            self.set_cursor(to, ScrollStrategy::Center, cx);
        }
    }

    pub fn forward(&mut self, cx: &mut Context<Self>) {
        if let Some(to) = self.history.forward(self.cursor) {
            self.set_cursor(to, ScrollStrategy::Center, cx);
        }
    }

    pub fn toggle_bookmark(&mut self, cx: &mut Context<Self>) -> Task<EditOutcome> {
        let address = self.cursor;
        let edit = Edit::Bookmark {
            address,
            on: !self.is_bookmarked(address),
        };
        let document = cx.entity();
        self.session.update(cx, |s, cx| s.edit(edit, document, cx))
    }

    /// Takes back `entry`, or the last change without one.
    pub fn undo(
        &mut self,
        entry: Option<HistoryEntry>,
        cx: &mut Context<Self>,
    ) -> Task<EditOutcome> {
        let Some(entry) = entry.or_else(|| self.program.history.last().cloned()) else {
            return Task::ready(Err("There is no change to undo.".into()));
        };
        let document = cx.entity();
        self.session.update(cx, |s, cx| s.undo(entry, document, cx))
    }

    /// Where a change was made.
    pub fn place(edit: &Edit) -> Address {
        match edit {
            Edit::Rename { entry, .. } => *entry,
            Edit::Comment { address, .. } | Edit::Bookmark { address, .. } => *address,
            Edit::Variables { function, .. } => *function,
        }
    }

    pub fn apply(&mut self, changes: &Changes, cx: &mut Context<Self>) {
        self.program.apply(changes);
        let Changes {
            functions,
            comments,
            bookmarks,
            strings,
            history,
        } = changes;
        if !functions.is_empty() {
            cx.emit(DocumentEvent::FunctionsRenamed);
        }
        if !(comments.is_empty() && bookmarks.is_empty() && strings.is_empty()) {
            cx.emit(DocumentEvent::AnnotationsChanged);
        }
        if history.is_some() {
            cx.emit(DocumentEvent::HistoryChanged);
        }
    }

    pub fn fill(&mut self, decompiled: Vec<(Address, Decompilation)>, cx: &mut Context<Self>) {
        self.program.fill(decompiled);
        cx.emit(DocumentEvent::DecompilationsFilled);
    }

    pub fn finish_stream(&mut self, cx: &mut Context<Self>) {
        self.steer = None;
        cx.emit(DocumentEvent::DecompilationsFilled);
    }

    pub fn set_in_view(&mut self, shown: InView, entries: Vec<Address>) {
        self.in_view[shown as usize] = entries;
        self.send_focus();
    }

    fn set_cursor(&mut self, address: Address, strategy: ScrollStrategy, cx: &mut Context<Self>) {
        self.cursor = address;
        self.send_focus();
        cx.emit(DocumentEvent::CursorMoved(strategy));
    }

    fn send_focus(&mut self) {
        let Some(steer) = &self.steer else {
            return;
        };
        let cursor_fn = self.at(self.cursor).map(|(f, _)| f.entry);
        let wanted = Self::prioritize_focus(cursor_fn, &self.in_view);
        if wanted != self.focused {
            steer.focus(&wanted);
            self.focused = wanted;
        }
    }

    fn prioritize_focus(cursor_fn: Option<Address>, in_view: &[Vec<Address>]) -> Vec<Address> {
        let mut seen = HashSet::new();
        cursor_fn
            .into_iter()
            .chain(in_view.iter().flatten().copied())
            .filter(|entry| seen.insert(*entry))
            .collect()
    }

    pub fn build_address_index(program: &Program) -> Vec<(Address, usize, usize)> {
        let mut addresses = Vec::new();
        for (f_ix, func) in program.functions.iter().enumerate() {
            for (i_ix, insn) in func.instructions.iter().enumerate() {
                addresses.push((insn.address, f_ix, i_ix));
            }
        }
        addresses.sort_unstable_by_key(|&(addr, _, _)| addr);
        addresses
    }

    fn snap_address(addresses: &[(Address, usize, usize)], target: Address) -> Option<Address> {
        let ix = addresses.partition_point(|&(addr, _, _)| addr < target);
        addresses.get(ix).map(|&(addr, _, _)| addr)
    }

    fn first_instruction_address(program: &Program) -> Option<Address> {
        program
            .functions
            .iter()
            .flat_map(|f| &f.instructions)
            .next()
            .map(|i| i.address)
    }
}

impl EventEmitter<DocumentEvent> for Document {}

#[cfg(test)]
mod tests {
    use gpui_kit::{ScrollStrategy, TestAppContext};
    use reve_model::{
        Address, Changes, Decompilation, FunctionChange, Program, ReferenceKind, References,
    };

    use super::{Document, DocumentEvent, NavigationHistory};
    use crate::state::testing::{self, reference};

    #[gpui::test]
    fn opens_at_programs_start_address(cx: &mut TestAppContext) {
        let opens = |cx: &mut TestAppContext, start: Option<u64>| {
            let doc = testing::open(
                cx,
                Program {
                    start: start.map(Address),
                    ..testing::calling_program()
                },
            );
            cx.read(|cx| {
                let doc = doc.read(cx);
                assert!(!doc.can_go_back());
                doc.address().0
            })
        };
        assert_eq!(opens(cx, Some(0x1010)), 0x1010);
        assert_eq!(opens(cx, Some(0x100c)), 0x1010);
        assert_eq!(opens(cx, None), 0x1000);
        assert_eq!(opens(cx, Some(0x2000)), 0x1000);
    }

    #[gpui::test]
    fn calls_resolve_to_function_entries(cx: &mut TestAppContext) {
        let doc = testing::open(cx, testing::calling_program());
        let operands = |cx: &mut TestAppContext, f: usize, i: usize| {
            cx.read(|cx| {
                let doc = doc.read(cx);
                let insn = &doc.program().functions[f].instructions[i];
                doc.operands(insn).into_owned()
            })
        };
        assert_eq!(operands(cx, 0, 0), "helper");
        assert_eq!(operands(cx, 0, 1), "0x2000");
        assert_eq!(operands(cx, 1, 0), "x0, #0x1");
        assert_eq!(operands(cx, 2, 0), "x8");

        let mut multi = testing::calling_program();
        multi.functions[0].instructions[0].operands = "x0, 0x1010".into();
        let multi = testing::open(cx, multi);
        cx.read(|cx| {
            let doc = multi.read(cx);
            assert_eq!(
                doc.operands(&doc.program().functions[0].instructions[0]),
                "x0, 0x1010"
            );
        });

        let named = |cx: &mut TestAppContext, addr| {
            doc.update(cx, |doc, cx| {
                doc.go_to(Address(addr), cx);
                doc.named_function().name.clone()
            })
        };
        assert_eq!(named(cx, 0x1020), "dispatch");
        assert_eq!(named(cx, 0x1004), "main");

        doc.update(cx, |doc, cx| {
            doc.go_to(Address(0x1000), cx);
            doc.follow_cursor(cx);
            assert_eq!(doc.address(), Address(0x1010));
        });
    }

    #[gpui::test]
    fn callees_include_namespaces_while_labels_do_not(cx: &mut TestAppContext) {
        let mut program = testing::calling_program();
        program.functions[1].namespace = vec!["<EXTERNAL>".into(), "std".into()];
        let doc = testing::open(cx, program);
        cx.read(|cx| {
            let doc = doc.read(cx);
            let call = &doc.program().functions[0].instructions[0];
            assert_eq!(doc.operands(call), "<EXTERNAL>::std::helper");
            assert_eq!(doc.label(Address(0x1010)), "helper");
        });
    }

    #[gpui::test]
    fn subject_prefers_target_then_instruction_then_function(cx: &mut TestAppContext) {
        let mut program = testing::calling_program();
        program.references = References::new(vec![
            reference(0x1000, 0x1010, ReferenceKind::UnconditionalCall),
            reference(0x3000, 0x1004, ReferenceKind::Data),
            reference(0x3000, 0x1016, ReferenceKind::Data),
        ]);
        let doc = testing::open(cx, program);
        let subject = |cx: &mut TestAppContext, addr| {
            doc.update(cx, |doc, cx| {
                doc.go_to(Address(addr), cx);
                doc.label(doc.subject())
            })
        };
        assert_eq!(subject(cx, 0x1000), "helper");
        assert_eq!(subject(cx, 0x1004), "00001004");
        assert_eq!(subject(cx, 0x1014), "00001014");
        assert_eq!(subject(cx, 0x1008), "main");
    }

    #[gpui::test]
    fn each_change_announces_only_what_it_touched(cx: &mut TestAppContext) {
        use DocumentEvent::*;
        let doc = testing::open(cx, testing::calling_program());
        let mut events = cx.events(&doc);
        let mut announced = || std::iter::from_fn(|| events.try_recv().ok()).collect::<Vec<_>>();

        doc.update(cx, |doc, cx| doc.go_to(Address(0x1010), cx));
        assert_eq!(announced(), [CursorMoved(ScrollStrategy::Center)]);
        doc.update(cx, |doc, cx| doc.move_to(Address(0x1014), cx));
        assert_eq!(announced(), [CursorMoved(ScrollStrategy::Nearest)]);
        doc.update(cx, |doc, cx| doc.go_to(Address(0x1012), cx));
        assert_eq!(announced(), [], "0x1012 is inside an instruction");
        doc.update(cx, |doc, cx| doc.back(cx));
        assert_eq!(announced(), [CursorMoved(ScrollStrategy::Center)]);

        let rename = Changes {
            functions: vec![FunctionChange {
                entry: Address(0x1010),
                name: "parse".into(),
                signature: None,
                decompilation: None,
            }],
            ..Changes::default()
        };
        let comment = Changes {
            comments: vec![(Address(0x1000), Some("entry".into()))],
            strings: vec![(Address(0x1000), Vec::new())],
            ..Changes::default()
        };
        let bookmark = Changes {
            bookmarks: vec![(Address(0x1004), true)],
            ..Changes::default()
        };
        doc.update(cx, |doc, cx| doc.apply(&rename, cx));
        assert_eq!(announced(), [FunctionsRenamed]);
        doc.update(cx, |doc, cx| doc.apply(&comment, cx));
        assert_eq!(announced(), [AnnotationsChanged]);
        doc.update(cx, |doc, cx| doc.apply(&bookmark, cx));
        assert_eq!(announced(), [AnnotationsChanged]);
        doc.update(cx, |doc, cx| doc.apply(&Changes::default(), cx));
        assert_eq!(announced(), []);
        cx.read(|cx| {
            let doc = doc.read(cx);
            assert_eq!(doc.label(Address(0x1010)), "parse");
            assert!(doc.is_bookmarked(Address(0x1004)));
        });

        let streamed = Decompilation::Succeeded {
            signature: "int main(void)".into(),
            lines: Vec::new(),
        };
        doc.update(cx, |doc, cx| {
            doc.fill(vec![(Address(0x1000), streamed.clone())], cx)
        });
        assert_eq!(announced(), [DecompilationsFilled]);
        cx.read(|cx| {
            let main = doc.read(cx).function_at(Address(0x1000));
            assert_eq!(main.unwrap().decompilation, Some(streamed));
        });
    }

    #[test]
    fn focus_priority_orders_cursor_then_code_then_names() {
        let ordered = Document::prioritize_focus(
            Some(Address(0x1010)),
            &[
                vec![Address(0x1000), Address(0x1010), Address(0x1020)],
                vec![Address(0x1000), Address(0x1030)],
            ],
        );
        assert_eq!(ordered, [0x1010, 0x1000, 0x1020, 0x1030].map(Address));
    }

    #[test]
    fn history_walks_jumps_back_and_forward() {
        let mut history = NavigationHistory::default();
        history.leave(Address(0x1000));
        history.leave(Address(0x1010));
        assert_eq!(history.back(Address(0x1020)), Some(Address(0x1010)));
        assert_eq!(history.back(Address(0x1010)), Some(Address(0x1000)));
        assert_eq!(history.back(Address(0x1000)), None);
        assert_eq!(history.forward(Address(0x1000)), Some(Address(0x1010)));
        history.leave(Address(0x1010));
        assert_eq!(history.forward(Address(0x1020)), None);
        assert_eq!(history.back(Address(0x1020)), Some(Address(0x1010)));
    }
}
