use std::borrow::Cow;
use std::ops::Range;
use std::sync::Arc;

use gpui_kit::base::actions::{
    Cancel, Confirm, SelectDown, SelectPageDown, SelectPageUp, SelectUp,
};
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::component::{Sizable as _, StyledExt as _, h_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use reve_model::{
    Address, Changes, Decompilation, Edit, Function, Instruction, Program, ProgramStream, Site,
    Steer,
};

use super::{monospace, pressable};
use crate::ghidra::{Ghidra, Status};
use crate::palette::Palette;

// The key context the listing binds its shortcuts under.
const CONTEXT: &str = "Code";
// The same, while no comment field in it has the keyboard, so typing there types.
const KEYS: &str = "Code && !Input";
// Instructions a page key moves the cursor.
const PAGE: isize = 24;
// The height of every row.
pub const ROW: Pixels = px(18.);
// One 12px monospace character.
pub const CHAR: Pixels = px(7.2);
// Column widths, in characters: address as long as the program's addresses plus 2, bytes 13,
// mnemonic 7, operands 30. Labels start on the mnemonic column.
const BYTES: usize = 13;
const MNEMONIC: usize = 7;
const OPERANDS: usize = 30;
const EOL_GAP: usize = 2;
const STRINGS_BESIDE_FIELD: f32 = 0.45;
pub const GUTTER: Pixels = px(12.);

actions!(listing, [HalfPageDown, HalfPageUp, Comment]);

pub fn init(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new("up", SelectUp, Some(KEYS)),
        KeyBinding::new("k", SelectUp, Some(KEYS)),
        KeyBinding::new("down", SelectDown, Some(KEYS)),
        KeyBinding::new("j", SelectDown, Some(KEYS)),
        KeyBinding::new("pageup", SelectPageUp, Some(KEYS)),
        KeyBinding::new("pagedown", SelectPageDown, Some(KEYS)),
        KeyBinding::new("ctrl-d", HalfPageDown, Some(KEYS)),
        KeyBinding::new("ctrl-u", HalfPageUp, Some(KEYS)),
        KeyBinding::new(";", Comment, Some(KEYS)),
        KeyBinding::new("enter", Confirm { secondary: false }, Some(CONTEXT)),
        KeyBinding::new("escape", Cancel, Some(CONTEXT)),
    ]);
}

// One 18px row, as the listing shows it. Functions and instructions are indices into the
// program.
#[derive(Debug, PartialEq)]
enum Row {
    // The hairline between two functions.
    Gap,
    Plate(usize),
    Signature(usize),
    // A function's name and its XREF summary.
    Label(usize),
    // A function's instruction.
    Code(usize, usize),
}

struct Xrefs {
    text: String,
    entries: Vec<Entry>,
}

struct Entry {
    range: Range<usize>,
    goes_to: Option<Address>,
}

// The program's disassembly, with a cursor on one instruction.
pub struct Listing {
    program: Program,
    rows: Vec<Row>,
    // Each instruction's row, in row order.
    instructions: Vec<usize>,
    // Each instruction's address and row, in address order. A function's body can be split
    // around other functions, so this order isn't row order.
    addresses: Vec<(Address, usize)>,
    // A row index, always one of `instructions`.
    cursor: usize,
    // Hex digits every address shows with, so the address column fits the longest.
    digits: usize,
    history: History,
    // Edits the program has taken, so panes can tell when to show it again.
    edits: usize,
    filled: usize,
    steer: Option<Arc<dyn Steer>>,
    focused: Vec<Address>,
    functions_view: Vec<Address>,
    // Makes the user's edits.
    ghidra: Entity<Ghidra>,
    commenting: Option<Commenting>,
    scroll: UniformListScrollHandle,
    focus: FocusHandle,
}

// A field in place of an instruction's end-of-line comment, open until Ghidra has saved what
// it holds.
struct Commenting {
    // The instruction's row.
    row: usize,
    address: Address,
    field: Entity<InputState>,
    // The comment it opened with.
    was: String,
    saving: bool,
    _subscriptions: [Subscription; 2],
}

// The rows jumps left the cursor on, so Back and Forward can return. Steps aren't jumps.
#[derive(Default)]
struct History {
    back: Vec<usize>,
    forward: Vec<usize>,
}

impl History {
    // A jump from row `from`: Back returns there, and Forward has nowhere left to go.
    fn leave(&mut self, from: usize) {
        self.back.push(from);
        self.forward.clear();
    }

    // Back from row `from`: where the last jump left, with `from` kept for Forward.
    fn back(&mut self, from: usize) -> Option<usize> {
        let to = self.back.pop()?;
        self.forward.push(from);
        Some(to)
    }

    // Forward from row `from`: where the last Back left.
    fn forward(&mut self, from: usize) -> Option<usize> {
        let to = self.forward.pop()?;
        self.back.push(from);
        Some(to)
    }
}

impl Listing {
    pub fn new(
        program: Program,
        ghidra: Entity<Ghidra>,
        updates: Option<Box<dyn ProgramStream>>,
        cx: &mut Context<Self>,
    ) -> Self {
        let listing = cx.weak_entity();
        let steer = updates.map(|u| ghidra.update(cx, |ghidra, cx| ghidra.stream(u, listing, cx)));
        let digits = digits(&program);
        let rows = layout(&program);
        let (instructions, addresses) = index(&program, &rows);
        let cursor = program
            .start
            .and_then(|start| row_from(&addresses, start))
            .or_else(|| instructions.first().copied())
            .unwrap_or(0);
        let scroll = UniformListScrollHandle::new();
        scroll.scroll_to_item(cursor, ScrollStrategy::Center);
        Self {
            program,
            rows,
            instructions,
            addresses,
            cursor,
            scroll,
            digits,
            history: History::default(),
            edits: 0,
            filled: 0,
            steer,
            focused: Vec::new(),
            functions_view: Vec::new(),
            ghidra,
            commenting: None,
            focus: cx.focus_handle(),
        }
    }

    // The address column's width.
    pub fn address_width(&self) -> Pixels {
        CHAR * (self.digits + 2) as f32
    }

    // `address` in hex, padded like every address the listing shows.
    pub fn hex(&self, address: Address) -> String {
        hex(address, self.digits)
    }

    // Puts the cursor on row `ix` and scrolls it into view.
    // Leaving the row of a comment being written drops what it holds.
    fn jump(&mut self, ix: usize, strategy: ScrollStrategy, cx: &mut Context<Self>) {
        if self.commenting.as_ref().is_some_and(|c| c.row != ix) {
            self.commenting = None;
        }
        self.cursor = ix;
        self.scroll.scroll_to_item(ix, strategy);
        cx.notify();
    }

    // The row of the instruction `by` instructions from the cursor, held at both ends.
    fn moved(&self, by: isize) -> usize {
        let at = self.instructions.binary_search(&self.cursor).unwrap_or(0);
        let at = at
            .saturating_add_signed(by)
            .min(self.instructions.len() - 1);
        self.instructions[at]
    }

    // Moves the cursor `by` instructions, scrolling no more than needed.
    fn step(&mut self, by: isize, cx: &mut Context<Self>) {
        self.jump(self.moved(by), ScrollStrategy::Nearest, cx);
    }

    // Vim's ctrl-d and ctrl-u: the view and the cursor move half a screen together, so the
    // cursor keeps its place on screen.
    fn half_page(&mut self, direction: isize, cx: &mut Context<Self>) {
        let view = self.scroll.0.borrow().base_handle.clone();
        let half = (view.bounds().size.height / ROW / 2.).max(1.) as isize;
        let to = self.moved(direction * half);
        let mut offset = view.offset();
        offset.y -= ROW * (to as f32 - self.cursor as f32);
        view.set_offset(offset);
        self.jump(to, ScrollStrategy::Nearest, cx);
    }

    fn follow(&mut self, cx: &mut Context<Self>) {
        if let Some(to) = self.program.references.target(self.address()) {
            self.go_to(to, cx);
        }
    }

    // Jumps the cursor to the instruction at `address`, centered, and remembers where it left
    // for Back. Every pane follows the cursor, so this is how any of them goes somewhere.
    pub fn go_to(&mut self, address: Address, cx: &mut Context<Self>) {
        let Some(ix) = row_at(&self.addresses, address) else {
            return;
        };
        if ix != self.cursor {
            self.history.leave(self.cursor);
        }
        self.jump(ix, ScrollStrategy::Center, cx);
    }

    // Moves the cursor to the instruction at `address` the way a step does: scrolled no more
    // than needed, and not a jump Back returns from.
    pub fn move_to(&mut self, address: Address, cx: &mut Context<Self>) {
        if let Some(ix) = row_at(&self.addresses, address) {
            self.jump(ix, ScrollStrategy::Nearest, cx);
        }
    }

    pub fn back(&mut self, cx: &mut Context<Self>) {
        if let Some(ix) = self.history.back(self.cursor) {
            self.jump(ix, ScrollStrategy::Center, cx);
        }
    }

    pub fn forward(&mut self, cx: &mut Context<Self>) {
        if let Some(ix) = self.history.forward(self.cursor) {
            self.jump(ix, ScrollStrategy::Center, cx);
        }
    }

    pub fn can_go_back(&self) -> bool {
        !self.history.back.is_empty()
    }

    pub fn can_go_forward(&self) -> bool {
        !self.history.forward.is_empty()
    }

    // The instruction at `address` and its function.
    pub fn at(&self, address: Address) -> Option<(&Function, &Instruction)> {
        row_at(&self.addresses, address).map(|ix| self.code(ix))
    }

    pub fn operands<'a>(&'a self, instruction: &'a Instruction) -> Cow<'a, str> {
        match self.callee(instruction) {
            Some(function) => qualified(function).into(),
            None => instruction.operands.as_str().into(),
        }
    }

    fn callee(&self, instruction: &Instruction) -> Option<&Function> {
        if instruction.operands.contains(',') {
            return None;
        }
        let references = &self.program.references;
        let flow = references
            .flow(instruction.address)
            .filter(|flow| !flow.kind.is_computed() && flow.operand <= 0)?;
        self.function_at(flow.to)
    }

    // The hue Ghidra's Listing draws a function's name in, as a label or a call's operand
    // (SymbolInspector.getColorAndStyle): an external reference's for a thunk whose chain ends at
    // an import, else a function's.
    fn name_hue(&self, function: &Function, palette: &Palette) -> Hsla {
        if self.program.imports.is_import_thunk(function.entry) {
            palette.external
        } else {
            palette.symbol
        }
    }

    fn function_at(&self, entry: Address) -> Option<&Function> {
        let functions = &self.program.functions;
        let ix = functions
            .binary_search_by_key(&entry, |function| function.entry)
            .ok()?;
        Some(&functions[ix])
    }

    fn xrefs(&self, entry: Address) -> Xrefs {
        let len = self
            .at(entry)
            .map_or(0, |(_, instruction)| u64::from(instruction.size));
        let field = self.program.references.xref_field(entry, len);
        let mut text = match field.offcuts {
            0 => format!("XREF[{}]:", field.count),
            m => format!("XREF[{},{m}]:", field.count),
        };
        let mut entries = Vec::new();
        for (n, reference) in field.shown.into_iter().enumerate() {
            text.push_str(if n == 0 { " " } else { ", " });
            let at = match reference.from {
                Site::Memory(at) => Some(at),
                Site::EntryPoint | Site::Named(..) => None,
            };
            let caller = at.and_then(|at| self.at(at)).map(|(function, _)| function);
            let start = text.len();
            if let Some(caller) = caller.filter(|caller| caller.entry != entry) {
                text.push_str(&caller.name);
                text.push(':');
            }
            text.push_str(&self.site_text(reference.from));
            text.push_str(reference.kind.mark());
            entries.push(Entry {
                range: start..text.len(),
                goes_to: caller.and(at),
            });
        }
        // Ghidra drops the last comma unless `[more]` follows.
        if field.more {
            text.push_str(", [more]");
        }
        Xrefs { text, entries }
    }

    // ponytail: Ghidra pads an address to its space's hex width, at most 8 digits, so spaces
    // narrower than 32 bits or word-addressed pad differently; neither sample has one. Export the
    // space's size if one turns up.
    pub fn site_text(&self, site: Site) -> String {
        match site {
            Site::EntryPoint => "Entry Point".to_owned(),
            Site::Memory(at) => format!("{:08x}", at.0),
            Site::Named(space, at) => {
                format!("{}::{:08x}", self.program.references.space(space), at.0)
            }
        }
    }

    pub fn bookmarked(&self, address: Address) -> bool {
        self.program.bookmarks.binary_search(&address).is_ok()
    }

    // Has Ghidra bookmark the cursor's instruction, or take its bookmark off, once Ghidra can.
    // Until then the footer says why not.
    pub fn toggle_bookmark(&mut self, cx: &mut Context<Self>) {
        if !self.ghidra.read(cx).ready() {
            return;
        }
        let address = self.address();
        let edit = Edit::Bookmark {
            address,
            on: !self.bookmarked(address),
        };
        let listing = cx.entity();
        if let Err(why) = self
            .ghidra
            .update(cx, |ghidra, cx| ghidra.edit(edit, listing, cx))
        {
            eprintln!("bookmarking: {why}");
        }
    }

    // The instruction at `address`, or else the first one after it, and its function.
    pub fn at_or_after(&self, address: Address) -> Option<(&Function, &Instruction)> {
        row_from(&self.addresses, address).map(|ix| self.code(ix))
    }

    pub fn program(&self) -> &Program {
        &self.program
    }

    pub fn apply(&mut self, changes: &Changes, cx: &mut Context<Self>) {
        self.program.apply(changes);
        self.edits += 1;
        cx.notify();
    }

    /// Seamlessly upgrades the displayed program to a richer stage while preserving the cursor
    /// address and jump history.
    pub fn replace(&mut self, program: Program, cx: &mut Context<Self>) {
        if program.functions.iter().all(|f| f.instructions.is_empty()) {
            return;
        }
        let cursor_address = self.address();
        let back_addresses: Vec<Address> = self
            .history
            .back
            .iter()
            .map(|&row| self.code(row).1.address)
            .collect();
        let forward_addresses: Vec<Address> = self
            .history
            .forward
            .iter()
            .map(|&row| self.code(row).1.address)
            .collect();
        let digits = digits(&program);
        let rows = layout(&program);
        let (instructions, addresses) = index(&program, &rows);
        let cursor = row_from(&addresses, cursor_address)
            .or_else(|| program.start.and_then(|start| row_from(&addresses, start)))
            .or_else(|| instructions.first().copied())
            .unwrap_or(0);
        self.history.back = back_addresses
            .into_iter()
            .filter_map(|address| row_from(&addresses, address))
            .collect();
        self.history.forward = forward_addresses
            .into_iter()
            .filter_map(|address| row_from(&addresses, address))
            .collect();
        self.program = program;
        self.digits = digits;
        self.rows = rows;
        self.instructions = instructions;
        self.addresses = addresses;
        self.cursor = cursor;
        self.commenting = None;
        self.focused.clear();
        self.edits += 1;
        self.scroll.scroll_to_item(cursor, ScrollStrategy::Center);
        self.send_focus();
        cx.notify();
    }

    pub fn edits(&self) -> usize {
        self.edits
    }

    pub fn fill(&mut self, decompiled: Vec<(Address, Decompilation)>, cx: &mut Context<Self>) {
        self.program.fill(decompiled);
        self.filled += 1;
        cx.notify();
    }

    pub fn filled(&self) -> usize {
        self.filled
    }

    pub fn decompiling(&self) -> bool {
        self.steer.is_some()
    }

    pub fn streamed(&mut self, cx: &mut Context<Self>) {
        self.steer = None;
        cx.notify();
    }

    pub fn set_functions_view(&mut self, entries: Vec<Address>) {
        self.functions_view = entries;
        self.send_focus();
    }

    fn send_focus(&mut self) {
        let Some(steer) = &self.steer else {
            return;
        };
        let view = &self.rows[in_view(&self.scroll, ROW, self.rows.len())];
        let wanted = wanted(
            &self.program,
            &self.rows[self.cursor],
            view,
            &self.functions_view,
        );
        if wanted != self.focused {
            steer.focus(&wanted);
            self.focused = wanted;
        }
    }

    // Opens a field on the cursor's instruction holding its comment, once Ghidra can save one.
    // Until then the footer says why not.
    fn comment(&mut self, _: &Comment, window: &mut Window, cx: &mut Context<Self>) {
        if !self.ghidra.read(cx).ready() {
            return;
        }
        let (_, instruction) = self.code(self.cursor);
        let (address, was) = (instruction.address, instruction.comment.clone());
        // ponytail: a one-line field flattens a multi-line comment once it's edited; take a
        // multi-line field if Ghidra's own long comments get edited here.
        let was = was.unwrap_or_default();
        let field = cx.new(|cx| InputState::new(window, cx).default_value(was.clone()));
        let end = was.len();
        field.update(cx, |field, cx| {
            field.focus(window, cx);
            field.set_selected_range(end..end, cx);
        });
        self.commenting = Some(Commenting {
            row: self.cursor,
            address,
            was,
            saving: false,
            _subscriptions: [
                cx.subscribe_in(&field, window, |this, _, event, window, cx| {
                    if let InputEvent::Blur = event {
                        this.cancel(&Cancel, window, cx);
                    }
                }),
                cx.observe_in(&self.ghidra, window, Self::saved),
            ],
            field,
        });
        cx.notify();
    }

    fn confirm(&mut self, _: &Confirm, window: &mut Window, cx: &mut Context<Self>) {
        let Some(commenting) = &mut self.commenting else {
            self.follow(cx);
            return;
        };
        if commenting.saving {
            return;
        }
        let text = commenting.field.read(cx).value().trim().to_owned();
        if text == commenting.was {
            self.cancel(&Cancel, window, cx);
            return;
        }
        let edit = Edit::Comment {
            address: commenting.address,
            text,
        };
        let listing = cx.entity();
        match self
            .ghidra
            .update(cx, |ghidra, cx| ghidra.edit(edit, listing, cx))
        {
            Ok(()) => {
                commenting.saving = true;
                let field = commenting.field.clone();
                field.update(cx, |field, cx| field.set_readonly(true, cx));
            }
            // Ghidra was ready when the field opened, so this is rare; the field stays.
            Err(why) => eprintln!("saving a comment: {why}"),
        }
    }

    // Drops the comment being written, unless Ghidra is saving it, and hands the keyboard back.
    fn cancel(&mut self, _: &Cancel, window: &mut Window, cx: &mut Context<Self>) {
        match &self.commenting {
            Some(commenting) if !commenting.saving => {
                self.commenting = None;
                window.focus(&self.focus, cx);
                cx.notify();
            }
            Some(_) => {}
            None => cx.propagate(),
        }
    }

    // Closes the field once Ghidra has saved its comment. A refusal leaves it open to change,
    // and the footer says why.
    fn saved(&mut self, ghidra: Entity<Ghidra>, window: &mut Window, cx: &mut Context<Self>) {
        let Some(commenting) = &mut self.commenting else {
            return;
        };
        if !commenting.saving {
            return;
        }
        match ghidra.read(cx).status() {
            Status::Edited(_) => {
                self.commenting = None;
                window.focus(&self.focus, cx);
            }
            Status::Failed(_) => {
                commenting.saving = false;
                let field = commenting.field.clone();
                field.update(cx, |field, cx| field.set_readonly(false, cx));
            }
            Status::Ready | Status::Editing(_) => return,
        }
        cx.notify();
    }

    // The function the cursor names: the one its instruction calls, or else the one it's in.
    pub fn named(&self) -> &Function {
        let (function, instruction) = self.code(self.cursor);
        self.callee(instruction).unwrap_or(function)
    }

    pub fn subject(&self) -> Address {
        let (function, instruction) = self.code(self.cursor);
        let (references, at) = (&self.program.references, instruction.address);
        let len = u64::from(instruction.size);
        references
            .target(at)
            .or_else(|| references.to_unit(at, len).next().map(|_| at))
            .unwrap_or(function.entry)
    }

    pub fn label(&self, address: Address) -> String {
        self.function_at(address)
            .map_or_else(|| self.hex(address), |function| function.name.clone())
    }

    // The function the cursor is in.
    pub fn function(&self) -> &Function {
        self.code(self.cursor).0
    }

    // The address of the instruction under the cursor.
    pub fn address(&self) -> Address {
        self.code(self.cursor).1.address
    }

    // The instruction on row `ix`, and its function. The cursor is always on one.
    fn code(&self, ix: usize) -> (&Function, &Instruction) {
        let Row::Code(function, instruction) = self.rows[ix] else {
            unreachable!("row {ix} holds no instruction");
        };
        let function = &self.program.functions[function];
        (function, &function.instructions[instruction])
    }

    fn heading(&self) -> Div {
        h_flex()
            .w_full()
            .h(ROW)
            .pl(GUTTER + self.address_width() + CHAR * BYTES as f32)
            .pr(GUTTER)
            .truncate()
    }

    // Row `ix`, inset by the gutter, which marks bookmarks.
    fn row(&self, ix: usize, palette: &Palette, cx: &mut Context<Self>) -> AnyElement {
        let line = |text: String| {
            self.heading()
                .text_color(palette.fg_3)
                .child(div().min_w_0().truncate().child(text))
                .into_any_element()
        };
        match &self.rows[ix] {
            Row::Gap => h_flex()
                .h(ROW)
                .w_full()
                .child(div().flex_1().h_px().bg(palette.hairline))
                .into_any_element(),
            Row::Plate(function) => {
                let text = self.program.functions[*function].plate.as_deref();
                line(text.map(plate).unwrap_or_default())
            }
            Row::Signature(function) => line(signature(&self.program.functions[*function])),
            Row::Label(function) => {
                let function = &self.program.functions[*function];
                let Xrefs { text, entries } = self.xrefs(function.entry);
                self.heading()
                    .gap_4()
                    .child(
                        div()
                            .flex_none()
                            .font_semibold()
                            .text_color(self.name_hue(function, palette))
                            .child(simplified(&function.name)),
                    )
                    .when(!entries.is_empty(), |label| {
                        let (pressable, goes_to): (Vec<_>, Vec<_>) = entries
                            .iter()
                            .filter_map(|entry| Some((entry.range.clone(), entry.goes_to?)))
                            .unzip();
                        let hues = entries
                            .into_iter()
                            .map(|entry| (entry.range, ink(palette.fg_3)));
                        let listing = cx.entity().downgrade();
                        let xrefs = InteractiveText::new(
                            ("xrefs", ix),
                            StyledText::new(text).with_highlights(hues),
                        )
                        .on_click(pressable, move |n, _, cx| {
                            listing
                                .update(cx, |listing, cx| listing.go_to(goes_to[n], cx))
                                .ok();
                        });
                        label.child(
                            div()
                                .ml_auto()
                                .min_w_0()
                                .truncate()
                                .text_color(palette.fg_4)
                                .child(xrefs),
                        )
                    })
                    .into_any_element()
            }
            Row::Code(function, instruction) => {
                let instruction = &self.program.functions[*function].instructions[*instruction];
                self.instruction(ix, instruction, palette, cx)
            }
        }
    }

    fn instruction(
        &self,
        ix: usize,
        instruction: &Instruction,
        palette: &Palette,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let (operands, hue) = match self.callee(instruction) {
            Some(function) => (
                Cow::Owned(qualified(function)),
                self.name_hue(function, palette),
            ),
            None => (Cow::Borrowed(instruction.operands.as_str()), palette.fg),
        };
        let bytes: Vec<String> = instruction
            .bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let mut columns = Columns::default();
        columns.push(
            &hex(instruction.address, self.digits),
            self.digits + 2,
            palette.fg_3,
        );
        columns.push(&bytes.join(" "), BYTES, palette.fg_4);
        columns.push(&instruction.mnemonic, MNEMONIC, palette.mnemonic);
        columns.push(&operands, OPERANDS, hue);
        let field = self.commenting.as_ref().filter(|c| c.row == ix);
        let beside = eol(&mut columns, instruction, field.is_some(), palette);

        let row = h_flex().id(ix).relative().w_full().h(ROW).px(GUTTER);
        pressable(row, ix == self.cursor, palette)
            .whitespace_nowrap()
            .children(self.bookmarked(instruction.address).then(|| {
                div()
                    .absolute()
                    .left(px(4.))
                    .top(px(3.))
                    .w(px(3.))
                    .h(ROW - px(6.))
                    .rounded(px(1.5))
                    .bg(palette.comment)
            }))
            .child(columns.text())
            // The field is a little taller than a row; centered, its text sits on the row's line.
            .children(field.map(|field| {
                h_flex()
                    .flex_1()
                    .min_w_0()
                    .h(ROW)
                    .gap(CHAR * EOL_GAP as f32)
                    .children(beside.map(|strings| {
                        div()
                            .flex_none()
                            .max_w(relative(STRINGS_BESIDE_FIELD))
                            .truncate()
                            .child(strings.text())
                    }))
                    .child(
                        h_flex()
                            .flex_1()
                            .min_w_0()
                            .h(ROW)
                            .overflow_hidden()
                            .text_color(palette.comment)
                            .child("; ")
                            .child(
                                Input::new(&field.field)
                                    .appearance(false)
                                    .p_0()
                                    .xsmall()
                                    .text_size(px(12.)),
                            ),
                    )
            }))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, _, cx| this.jump(ix, ScrollStrategy::Nearest, cx)),
            )
            .on_click(cx.listener(|this, event: &ClickEvent, _, cx| {
                if event.click_count() == 2 {
                    this.follow(cx);
                }
            }))
            .into_any_element()
    }
}

impl Focusable for Listing {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus.clone()
    }
}

impl Render for Listing {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.send_focus();
        monospace(cx)
            .size_full()
            .key_context(CONTEXT)
            // A press anywhere in the listing focuses it.
            .track_focus(&self.focus)
            .on_action(cx.listener(|this, _: &SelectUp, _, cx| this.step(-1, cx)))
            .on_action(cx.listener(|this, _: &SelectDown, _, cx| this.step(1, cx)))
            .on_action(cx.listener(|this, _: &SelectPageUp, _, cx| this.step(-PAGE, cx)))
            .on_action(cx.listener(|this, _: &SelectPageDown, _, cx| this.step(PAGE, cx)))
            .on_action(cx.listener(|this, _: &HalfPageDown, _, cx| this.half_page(1, cx)))
            .on_action(cx.listener(|this, _: &HalfPageUp, _, cx| this.half_page(-1, cx)))
            .on_action(cx.listener(Self::confirm))
            .on_action(cx.listener(Self::cancel))
            .on_action(cx.listener(Self::comment))
            .child(
                uniform_list(
                    "listing",
                    self.rows.len(),
                    cx.processor(|this, range: Range<usize>, _, cx| {
                        let palette = Palette::of(cx);
                        range.map(|ix| this.row(ix, &palette, cx)).collect()
                    }),
                )
                .track_scroll(&self.scroll)
                .size_full()
                .pt_1()
                .pb_10(),
            )
            .vertical_scrollbar(&self.scroll)
    }
}

// A row's columns as one run of text, each cut with an ellipsis to its width in characters
// and padded to it, so a row shapes and lays out once rather than once per column.
#[derive(Default)]
struct Columns {
    text: String,
    hues: Vec<(Range<usize>, HighlightStyle)>,
    // Spaces still owed to the last column's width.
    pad: usize,
}

impl Columns {
    fn push(&mut self, cell: &str, width: usize, hue: Hsla) {
        self.pad_out();
        let start = self.text.len();
        if cell.chars().count() > width {
            let kept: String = cell.chars().take(width - 1).collect();
            self.text.push_str(kept.trim_end());
            self.text.push('…');
        } else {
            self.text.push_str(cell);
        }
        self.pad = width - self.text[start..].chars().count();
        if self.text.len() > start {
            self.hues.push((start..self.text.len(), ink(hue)));
        }
    }

    fn pad_out(&mut self) {
        self.text.extend(std::iter::repeat_n(' ', self.pad));
        self.pad = 0;
    }

    fn text(self) -> StyledText {
        StyledText::new(self.text).with_highlights(self.hues)
    }
}

// A highlight's color blends over the text's and keeps its alpha, which would turn the palette's
// translucent inks opaque. So `hue` goes opaque, then fades back.
fn ink(hue: Hsla) -> HighlightStyle {
    HighlightStyle {
        color: Some(Hsla { a: 1., ..hue }),
        fade_out: Some(1. - hue.a),
        ..HighlightStyle::default()
    }
}

fn eol(
    columns: &mut Columns,
    instruction: &Instruction,
    field_open: bool,
    palette: &Palette,
) -> Option<Columns> {
    let comment = (!field_open).then(|| instruction.comment.as_deref().map(remark));
    let comment = comment.flatten();
    let comment = comment.iter().map(|text| (text.as_str(), palette.comment));
    let strings = instruction.strings.iter();
    let strings = strings.map(|line| (line.as_str(), palette.string));
    let mut beside = Columns::default();
    let cells = if field_open {
        columns.pad_out();
        &mut beside
    } else {
        columns
    };
    for (cell, hue) in comment.chain(strings) {
        cells.push(cell, cell.chars().count() + EOL_GAP, hue);
    }
    (field_open && !instruction.strings.is_empty()).then_some(beside)
}

// An end-of-line comment as its row shows it: the first line after a semicolon, the rest
// marked as cut.
fn remark(comment: &str) -> String {
    match comment.split_once('\n') {
        Some((first, _)) => format!("; {}…", first.trim_end()),
        None => format!("; {comment}"),
    }
}

pub fn in_view(scroll: &UniformListScrollHandle, row: Pixels, rows: usize) -> Range<usize> {
    let state = scroll.0.borrow();
    let height = (state.base_handle.bounds().size.height / row).ceil() as usize;
    let top = (-state.base_handle.offset().y / row).max(0.) as usize;
    let pending = state.deferred_scroll_to_item.map(|to| to.item_index);
    // ponytail: takes a pending scroll as centering its row; follow its strategy if edges matter.
    let top = match pending {
        Some(to) if !(top..top + height).contains(&to) => to.saturating_sub(height / 2),
        _ => top,
    };
    top.min(rows)..(top + height).min(rows)
}

fn wanted(
    program: &Program,
    cursor: &Row,
    view: &[Row],
    functions_view: &[Address],
) -> Vec<Address> {
    let entry = |row: &Row| match row {
        Row::Gap => None,
        Row::Plate(ix) | Row::Signature(ix) | Row::Label(ix) | Row::Code(ix, _) => {
            Some(program.functions[*ix].entry)
        }
    };
    let mut seen = std::collections::HashSet::new();
    [cursor]
        .into_iter()
        .chain(view)
        .filter_map(entry)
        .chain(functions_view.iter().copied())
        .filter(|entry| seen.insert(*entry))
        .collect()
}

// A function's name after its namespaces, as Ghidra's Listing names a callee:
// `<EXTERNAL>::operator.delete`.
fn qualified(function: &Function) -> String {
    let mut name = function.namespace.join("::");
    if !name.is_empty() {
        name.push_str("::");
    }
    simplified(&(name + &function.name))
}

// FunctionSignatureFieldFactory.getField writes the name unscoped by default (line 75) and
// simplified, as the label shows it, between the head and `(` (lines 142-153); `)` closes the
// parameters (lines 219-221).
fn signature(function: &Function) -> String {
    function
        .signature
        .as_ref()
        .map_or_else(String::new, |signature| {
            let name = simplified(&function.name);
            format!("{}{name}({})", signature.head, signature.parameters)
        })
}

// A name as Ghidra's Listing writes it, with its default TemplateSimplifier options: each
// outermost `<…>` reads `<>` unless what it holds is at most 10 UTF-16 units long.
fn simplified(name: &str) -> String {
    let mut out = String::new();
    let mut at = 0;
    while let Some((open, close)) = template(name, at) {
        let held = &name[open + 1..close];
        out.push_str(&name[at..open]);
        out.push('<');
        if held.encode_utf16().count() <= 10 {
            out.push_str(held);
        }
        out.push('>');
        at = close + 1;
    }
    out + &name[at..]
}

fn template(name: &str, from: usize) -> Option<(usize, usize)> {
    let bytes = name.as_bytes();
    (from..bytes.len())
        .filter(|&open| bytes[open] == b'<')
        .find_map(|open| {
            let mut depth = 0;
            for (close, &byte) in bytes.iter().enumerate().skip(open + 1) {
                match byte {
                    b'>' if depth == 0 => return Some((open, close)),
                    b'>' => depth -= 1,
                    b'<' => depth += 1,
                    _ => {}
                }
            }
            None
        })
}

// ponytail: one row per plate; give each line a row if multi-line plates turn up (sleigh has
// none).
fn plate(text: &str) -> String {
    match text.split_once('\n') {
        Some((first, _)) => format!("/* {}… */", first.trim_end()),
        None => format!("/* {text} */"),
    }
}

fn layout(program: &Program) -> Vec<Row> {
    let mut rows = Vec::new();
    for (ix, function) in program.functions.iter().enumerate() {
        if ix > 0 {
            rows.push(Row::Gap);
        }
        if function.plate.is_some() {
            rows.push(Row::Plate(ix));
        }
        if function.signature.is_some() {
            rows.push(Row::Signature(ix));
        }
        rows.push(Row::Label(ix));
        rows.extend((0..function.instructions.len()).map(|instruction| Row::Code(ix, instruction)));
    }
    rows
}

// Each instruction's row in row order, and its address and row in address order.
fn index(program: &Program, rows: &[Row]) -> (Vec<usize>, Vec<(Address, usize)>) {
    let mut addresses: Vec<_> = rows
        .iter()
        .enumerate()
        .filter_map(|(ix, row)| match *row {
            Row::Code(function, instruction) => Some((
                program.functions[function].instructions[instruction].address,
                ix,
            )),
            _ => None,
        })
        .collect();
    let instructions = addresses.iter().map(|&(_, row)| row).collect();
    addresses.sort_unstable();
    (instructions, addresses)
}

// The row of the instruction at `address`.
fn row_at(addresses: &[(Address, usize)], address: Address) -> Option<usize> {
    let at = addresses
        .binary_search_by_key(&address, |&(address, _)| address)
        .ok()?;
    Some(addresses[at].1)
}

// The row of the instruction at `address`, or else of the first one after it.
fn row_from(addresses: &[(Address, usize)], address: Address) -> Option<usize> {
    let at = addresses.partition_point(|&(at, _)| at < address);
    addresses.get(at).map(|&(_, row)| row)
}

// Hex digits for the program's highest instruction address, at least 8.
fn digits(program: &Program) -> usize {
    let instructions = program.functions.iter().flat_map(|f| &f.instructions);
    let highest = instructions.map(|i| i.address.0).max().unwrap_or(0);
    format!("{highest:x}").len().max(8)
}

// `address` in hex, zero-padded to `digits`.
fn hex(address: Address, digits: usize) -> String {
    format!("{:0digits$x}", address.0)
}

#[cfg(test)]
mod tests {

    use gpui_kit::{AppContext as _, Entity, Hsla, TestAppContext, white};
    use reve_model::{
        Address, Decompilation, Function, Import, Imports, Instruction, Library, LibraryEntry,
        Program, Reference, ReferenceKind, References, Signature, Site, Space,
    };

    use super::{
        Columns, History, Listing, Row, Xrefs, digits, eol, hex, index, layout, plate, remark,
        row_at, row_from, signature, simplified, wanted,
    };
    use crate::ghidra::Ghidra;
    use crate::palette::Palette;

    fn function(name: &str, entry: u64, code: &[(&str, &str)]) -> Function {
        let instructions: Vec<_> = (0..)
            .zip(code)
            .map(|(ix, &(mnemonic, operands))| Instruction {
                address: Address(entry + 4 * ix),
                size: 4,
                mnemonic: mnemonic.into(),
                operands: operands.into(),
                bytes: vec![0; 4],
                comment: None,
                strings: Vec::new(),
            })
            .collect();
        Function {
            name: name.into(),
            entry: Address(entry),
            size: 4 * instructions.len() as u64,
            instructions,
            namespace: Vec::new(),
            plate: None,
            signature: None,
            decompilation: None,
        }
    }

    fn reference(from: u64, to: u64, kind: ReferenceKind) -> Reference {
        Reference {
            from: Site::Memory(Address(from)),
            operand: 0,
            to: Address(to),
            kind,
        }
    }

    fn program() -> Program {
        use ReferenceKind::*;
        Program {
            name: "demo".into(),
            format: "ELF".into(),
            architecture: "AARCH64:LE:64:v8A".into(),
            address_size_bits: 64,
            functions: vec![
                function(
                    "main",
                    0x1000,
                    &[("bl", "0x1010"), ("bl", "0x2000"), ("ret", "")],
                ),
                function("helper", 0x1010, &[("mov", "x0, #0x1"), ("bl", "0x1010")]),
                function("dispatch", 0x1020, &[("blr", "x8")]),
            ],
            bookmarks: Vec::new(),
            references: References::new(
                vec![
                    reference(0x3000, 0x1010, Data),
                    reference(0x1000, 0x1010, UnconditionalCall),
                    Reference {
                        from: Site::EntryPoint,
                        operand: 0,
                        to: Address(0x1010),
                        kind: External,
                    },
                    reference(0x1004, 0x2000, UnconditionalCall),
                    reference(0x1014, 0x1010, UnconditionalCall),
                    reference(0x1020, 0x1010, ComputedCall),
                    Reference {
                        from: Site::Named(Space(0), Address(0x40)),
                        operand: 0,
                        to: Address(0x1010),
                        kind: Data,
                    },
                ],
                vec![".symtab".into()],
            ),
            imports: reve_model::Imports::default(),
            sha256: [0; 32],
            start: None,
        }
    }

    fn open(cx: &mut TestAppContext, program: Program) -> Entity<Listing> {
        cx.update(|cx| {
            let ghidra = cx.new(|_| Ghidra::new(None));
            cx.new(|cx| Listing::new(program, ghidra, None, cx))
        })
    }

    #[gpui::test]
    fn the_listing_opens_at_the_programs_start(cx: &mut TestAppContext) {
        let opens = |cx: &mut TestAppContext, start: Option<u64>| {
            let listing = open(
                cx,
                Program {
                    start: start.map(Address),
                    ..program()
                },
            );
            cx.read(|cx| {
                let listing = listing.read(cx);
                assert!(!listing.can_go_back(), "opening isn't a jump");
                listing.address().0
            })
        };
        assert_eq!(opens(cx, Some(0x1010)), 0x1010, "on the start");
        assert_eq!(
            opens(cx, Some(0x100c)),
            0x1010,
            "else on the next instruction"
        );
        assert_eq!(opens(cx, None), 0x1000, "else on the first");
        assert_eq!(opens(cx, Some(0x2000)), 0x1000, "as past the last");
    }

    #[gpui::test]
    fn calls_resolve_to_function_entries(cx: &mut TestAppContext) {
        let listing = open(cx, program());
        let operands = |cx: &mut TestAppContext, f: usize, i: usize| {
            cx.read(|cx| {
                let listing = listing.read(cx);
                let instruction = &listing.program().functions[f].instructions[i];
                listing.operands(instruction).into_owned()
            })
        };
        assert_eq!(operands(cx, 0, 0), "helper");
        assert_eq!(
            operands(cx, 0, 1),
            "0x2000",
            "an address no function starts at"
        );
        assert_eq!(operands(cx, 1, 0), "x0, #0x1", "no call");
        assert_eq!(
            operands(cx, 2, 0),
            "x8",
            "a computed call keeps its operands"
        );

        let mut multi = program();
        multi.functions[0].instructions[0].operands = "x0, 0x1010".into();
        let multi = open(cx, multi);
        cx.read(|cx| {
            let listing = multi.read(cx);
            let instruction = &listing.program().functions[0].instructions[0];
            assert_eq!(
                listing.operands(instruction),
                "x0, 0x1010",
                "a multi-operand branch keeps its non-target operands"
            );
        });

        let named = |cx: &mut TestAppContext, address| {
            listing.update(cx, |listing, cx| {
                listing.go_to(Address(address), cx);
                listing.named().name.clone()
            })
        };
        assert_eq!(
            named(cx, 0x1020),
            "dispatch",
            "a computed call names no callee, as its row shows none"
        );
        assert_eq!(named(cx, 0x1004), "main", "else the cursor's function");

        listing.update(cx, |listing, cx| {
            listing.go_to(Address(0x1000), cx);
            listing.follow(cx);
            assert_eq!(listing.address(), Address(0x1010), "enter follows the call");
        });
    }

    #[test]
    fn templates_read_as_ghidras_listing_simplifies_them() {
        let cases = [
            (
                "std::vector<std::__cxx11::string,std::allocator<std::__cxx11::string>>::~vector",
                "std::vector<>::~vector",
            ),
            ("pair<int,longer>", "pair<int,longer>"),
            ("pair<int,longest>", "pair<>"),
            ("cast<é123456789>", "cast<é123456789>"),
            ("a<b<c>>::d<e>", "a<b<c>>::d<e>"),
            ("operator<", "operator<"),
            ("operator<<<char,std::char_traits<char>>", "operator<<<>"),
            ("plain", "plain"),
        ];
        for (name, shown) in cases {
            assert_eq!(simplified(name), shown, "{name}");
        }
    }

    #[gpui::test]
    fn callees_read_after_their_namespaces(cx: &mut TestAppContext) {
        let mut program = program();
        program.functions[1].namespace = vec!["<EXTERNAL>".into(), "std".into()];
        let listing = open(cx, program);
        cx.read(|cx| {
            let listing = listing.read(cx);
            let call = &listing.program().functions[0].instructions[0];
            assert_eq!(listing.operands(call), "<EXTERNAL>::std::helper");
            assert_eq!(
                listing.label(Address(0x1010)),
                "helper",
                "labels go unqualified"
            );
        });
    }

    #[gpui::test]
    fn calls_to_imports_read_in_the_import_hue(cx: &mut TestAppContext) {
        let mut program = program();
        program.functions.push(Function {
            namespace: vec!["<EXTERNAL>".into()],
            ..function("strlen", 0x2000, &[("br", "x16")])
        });
        program.imports = Imports::new(vec![Library {
            name: "<EXTERNAL>".into(),
            entries: vec![LibraryEntry::Import(Import {
                name: "strlen".into(),
                original: None,
                thunks: vec![Address(0x2000), Address(0x3000)],
            })],
        }]);
        cx.update(gpui_kit::init);
        let listing = open(cx, program);
        cx.read(|cx| {
            let palette = Palette::of(cx);
            let listing = listing.read(cx);
            let functions = &listing.program().functions;
            let call = |n| {
                let callee = listing.callee(&functions[0].instructions[n]);
                callee.map(|function| listing.name_hue(function, &palette))
            };
            assert_eq!(
                call(1),
                Some(palette.external),
                "a call to a thunk of an import"
            );
            assert_eq!(
                call(0),
                Some(palette.symbol),
                "a call to any other function"
            );
            assert_eq!(call(2), None, "no call");
            assert_eq!(
                listing.name_hue(&functions[3], &palette),
                palette.external,
                "the thunk's own label"
            );
        });
    }

    #[gpui::test]
    fn the_subject_is_where_the_cursor_points_else_what_it_is_on(cx: &mut TestAppContext) {
        let mut program = program();
        program.references = References::new(
            vec![
                reference(0x1000, 0x1010, ReferenceKind::UnconditionalCall),
                reference(0x3000, 0x1004, ReferenceKind::Data),
                reference(0x3000, 0x1016, ReferenceKind::Data),
            ],
            Vec::new(),
        );
        let listing = open(cx, program);
        let subject = |cx: &mut TestAppContext, address| {
            listing.update(cx, |listing, cx| {
                listing.go_to(Address(address), cx);
                listing.label(listing.subject())
            })
        };
        assert_eq!(subject(cx, 0x1000), "helper", "where it points");
        assert_eq!(subject(cx, 0x1004), "00001004", "what something refers to");
        assert_eq!(
            subject(cx, 0x1014),
            "00001014",
            "what something refers into"
        );
        assert_eq!(subject(cx, 0x1008), "main", "else its function");
    }

    #[gpui::test]
    fn xrefs_list_where_references_are_made(cx: &mut TestAppContext) {
        let xrefs = |cx: &mut TestAppContext, program, entry| {
            let listing = open(cx, program);
            cx.read(|cx| {
                let Xrefs { text, entries } = listing.read(cx).xrefs(Address(entry));
                let entries: Vec<_> = entries
                    .into_iter()
                    .map(|entry| {
                        let goes_to = entry.goes_to.map(|at| at.0);
                        (text[entry.range].to_owned(), goes_to)
                    })
                    .collect();
                (text, entries)
            })
        };

        let (text, entries) = xrefs(cx, program(), 0x1010);
        assert_eq!(
            text,
            "XREF[6]: Entry Point(*), main:00001000(c), 00001014(c), dispatch:00001020(c), \
             00003000(*), .symtab::00000040(*)",
            "by where they're made; helper's own call and data go without a function"
        );
        assert_eq!(
            entries,
            [
                ("Entry Point(*)".into(), None),
                ("main:00001000(c)".into(), Some(0x1000)),
                ("00001014(c)".into(), Some(0x1014)),
                ("dispatch:00001020(c)".into(), Some(0x1020)),
                ("00003000(*)".into(), None),
                (".symtab::00000040(*)".into(), None),
            ],
            "only instructions are pressable"
        );

        let mut crowded = program();
        let data = (0..21).map(|n| reference(0x4000 + n, 0x1000, ReferenceKind::Data));
        let offcut = reference(0x5000, 0x1001, ReferenceKind::Read);
        crowded.references = References::new(data.chain([offcut]).collect(), Vec::new());
        let (text, entries) = xrefs(cx, crowded, 0x1000);
        assert_eq!(entries.len(), 20);
        assert!(
            text.starts_with("XREF[21,1]: 00004000(*), 00004001(*),"),
            "{text}"
        );
        assert!(
            text.ends_with("00004013(*), [more]"),
            "the last keeps its comma before [more]: {text}"
        );
    }

    #[test]
    fn split_functions_find_every_instruction() {
        let mut program = program();
        program.functions[0].instructions[2].address = Address(0x1030);
        let rows = layout(&program);
        let (instructions, addresses) = index(&program, &rows);
        for &(address, row) in &addresses {
            assert_eq!(row_at(&addresses, address), Some(row), "{:x}", address.0);
        }
        assert_eq!(instructions, [1, 2, 3, 6, 7, 10], "steps follow rows");
        assert_eq!(
            row_from(&addresses, Address(0x1002)),
            Some(2),
            "snaps to 0x1004"
        );
        assert_eq!(
            row_from(&addresses, Address(0x1008)),
            Some(6),
            "the next address, in helper, not the next row"
        );
        assert_eq!(row_from(&addresses, Address(0x1031)), None, "past the last");
    }

    #[test]
    fn ghidra_is_asked_for_the_cursors_function_then_those_in_view_then_the_other_panes() {
        let (program, also) = (program(), [Address(0x1000)]);
        let rows = layout(&program);
        let first = [0x1010, 0x1000, 0x1020].map(Address);
        assert_eq!(wanted(&program, &rows[6], &rows[2..], &also), first);
        let mut program = program;
        program.functions[1].plate = Some("helper".into());
        program.functions[1].signature = Some(Signature {
            head: "void ".into(),
            parameters: String::new(),
        });
        let rows = layout(&program);
        assert_eq!(
            [&rows[5], &rows[6]].map(|row| wanted(&program, row, &[], &[])),
            [[Address(0x1010)], [Address(0x1010)]],
            "a plate or signature row stands for its function"
        );
    }

    #[test]
    fn signature_rows_ignore_decompilations() {
        let mut program = program();
        program.functions[1].plate = Some("helper".into());
        program.functions[1].signature = Some(Signature {
            head: "void ".into(),
            parameters: String::new(),
        });
        let rows = layout(&program);
        assert_eq!(
            rows[4..8],
            [Row::Gap, Row::Plate(1), Row::Signature(1), Row::Label(1)],
            "with no decompilation"
        );
        for function in &mut program.functions {
            function.decompilation = Some(Decompilation {
                signature: "void f(void)".into(),
                ..Decompilation::default()
            });
        }
        assert_eq!(layout(&program), rows);
        assert_eq!(
            signature(&program.functions[0]),
            "",
            "the decompiler's signature isn't the Listing's"
        );
    }

    #[test]
    fn signatures_read_as_ghidras_listing_writes_them() {
        let cases = [
            ("int __stdcall ", "_init", "EVP_PKEY_CTX * ctx"),
            ("undefined ", "FUN_004043c0", ""),
            ("thunk void * ", "operator.new[]", "ulong param_1"),
            ("thunk undefined ", "put", "char param_1"),
            (
                "basic_ostream<> * ",
                "operator<<<char,std::char_traits<char>>",
                "basic_ostream<> * param_1, char * param_2",
            ),
            ("void ", "_fini", "void"),
        ];
        let shown = cases.map(|(head, name, parameters)| {
            let mut exported = function(name, 0x1000, &[]);
            exported.signature = Some(Signature {
                head: head.into(),
                parameters: parameters.into(),
            });
            signature(&exported)
        });
        assert_eq!(
            shown,
            [
                "int __stdcall _init(EVP_PKEY_CTX * ctx)",
                "undefined FUN_004043c0()",
                "thunk void * operator.new[](ulong param_1)",
                "thunk undefined put(char param_1)",
                "basic_ostream<> * operator<<<>(basic_ostream<> * param_1, char * param_2)",
                "void _fini(void)",
            ]
        );
        assert_eq!(
            signature(&function("put", 0x1000, &[])),
            "",
            "without one, an empty row"
        );
    }

    #[test]
    fn history_walks_jumps_back_and_forward() {
        let mut history = History::default();
        history.leave(1);
        history.leave(5);
        assert_eq!(history.back(9), Some(5));
        assert_eq!(history.back(5), Some(1));
        assert_eq!(history.back(1), None, "nothing before the first jump");
        assert_eq!(history.forward(1), Some(5));
        history.leave(5);
        assert_eq!(
            history.forward(7),
            None,
            "a new jump drops what Forward held"
        );
        assert_eq!(history.back(7), Some(5));
    }

    #[test]
    fn comments_show_their_first_line() {
        assert_eq!(remark("checks the magic"), "; checks the magic");
        assert_eq!(remark("annobin note \nversion 3"), "; annobin note…");
        assert_eq!(plate("ghidra::ATTRIB_FIRST"), "/* ghidra::ATTRIB_FIRST */");
        assert_eq!(plate("first \nsecond"), "/* first… */");
    }

    #[gpui::test]
    fn strings_follow_the_comment_and_sit_before_an_open_field(cx: &mut TestAppContext) {
        cx.update(gpui_kit::init);
        let instruction = Instruction {
            strings: vec!["= \"a\"".into(), "= \"b\"".into()],
            ..program().functions[0].instructions[0].clone()
        };
        let commented = Instruction {
            comment: Some("note".into()),
            ..instruction.clone()
        };
        cx.read(|cx| {
            let palette = Palette::of(cx);
            let kinds = |columns: &Columns| -> Vec<_> {
                let ink = |hue: Hsla| Some(Hsla { a: 1., ..hue });
                let kind = |color| match color {
                    color if color == ink(palette.string) => "string",
                    color if color == ink(palette.comment) => "comment",
                    _ => "other",
                };
                let hues = columns.hues.iter();
                hues.map(|(range, style)| (range.clone(), kind(style.color)))
                    .collect()
            };
            let column = |instruction: &Instruction, field_open| {
                let mut columns = Columns::default();
                columns.push("rax", 5, palette.fg);
                let beside = eol(&mut columns, instruction, field_open, &palette);
                (columns, beside)
            };

            let (closed, beside) = column(&instruction, false);
            assert_eq!(
                closed.text, "rax  = \"a\"  = \"b\"",
                "each line its own cell, in Ghidra's order"
            );
            assert_eq!(
                kinds(&closed),
                [(0..3, "other"), (5..10, "string"), (12..17, "string")]
            );
            assert!(beside.is_none());
            assert_eq!(
                column(&commented, false).0.text,
                "rax  ; note  = \"a\"  = \"b\"",
                "after the comment, should Ghidra show both"
            );

            let (open, beside) = column(&commented, true);
            assert_eq!(open.text, "rax  ", "the field takes the comment's place");
            let beside = beside.expect("the strings stay");
            assert_eq!(beside.text, "= \"a\"  = \"b\"");
            assert_eq!(kinds(&beside), [(0..5, "string"), (7..12, "string")]);
            let plain = &program().functions[0].instructions[0];
            assert!(column(plain, true).1.is_none(), "nothing beside the field");
        });
    }

    #[test]
    fn addresses_pad_to_the_longest() {
        let mut program = program();
        assert_eq!(digits(&program), 8, "never fewer than 8");
        program.functions[2].instructions[0].address = Address(0xffff_8000_0000_1020);
        let digits = digits(&program);
        assert_eq!(digits, 16);
        assert_eq!(hex(Address(0x1000), digits), "0000000000001000");
    }

    #[test]
    fn columns_cut_and_pad_to_their_widths() {
        let mut columns = Columns::default();
        let ink = white().opacity(0.5);
        columns.push("48 8b bc 24 c0 00", 5, ink);
        columns.push("", 3, ink);
        columns.push("MOV", 7, white());
        columns.push("RDI", 4, ink);
        assert_eq!(columns.text, "48 8…   MOV    RDI");
        let ranges: Vec<_> = columns
            .hues
            .iter()
            .map(|(range, _)| range.clone())
            .collect();
        assert_eq!(
            ranges,
            [0..7, 10..13, 17..20],
            "byte ranges; empty cells take no hue"
        );
        let hue = columns.hues[0].1;
        assert_eq!(hue.color, Some(Hsla { a: 1., ..ink }));
        assert_eq!(
            hue.fade_out,
            Some(0.5),
            "translucent inks fade back to their alpha"
        );
    }
}
