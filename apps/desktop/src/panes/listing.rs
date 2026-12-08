use std::collections::HashMap;
use std::ops::Range;

use gpui_kit::base::actions::{
    Cancel, Confirm, SelectDown, SelectPageDown, SelectPageUp, SelectUp,
};
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::component::{Sizable as _, StyledExt as _, h_flex};
use gpui_kit::*;
use reve_ghidra_adapter::{Decompilations, Steer};
use reve_model::{Address, Changes, Decompilation, Edit, Function, Instruction, Program};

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
const CHAR: Pixels = px(7.2);
// Column widths, in characters: address as long as the program's addresses plus 2, bytes 13,
// mnemonic 7, operands 30. Labels start on the mnemonic column.
const BYTES: usize = 13;
const MNEMONIC: usize = 7;
const OPERANDS: usize = 30;
pub const GUTTER: Pixels = px(12.);

actions!(listing, [HalfPageDown, HalfPageUp, Comment]);

// Arrows or j/k step one instruction, page keys a page, ctrl-d and ctrl-u half a screen,
// enter follows a call. Semicolon writes the instruction's comment; enter saves it and escape
// leaves it as it was.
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
enum Row {
    // The hairline between two functions.
    Gap,
    // A function's name and its XREF summary.
    Label(usize, Option<SharedString>),
    // A function's instruction.
    Code(usize, usize),
}

// The function `instruction` calls: the one whose entry its operands name.
fn callee<'a>(program: &'a Program, instruction: &Instruction) -> Option<&'a Function> {
    let address = target(&instruction.operands)?;
    let ix = program
        .functions
        .binary_search_by_key(&address, |function| function.entry)
        .ok()?;
    Some(&program.functions[ix])
}

// The address an operand names, in Ghidra's `0x` form.
fn target(operands: &str) -> Option<Address> {
    let hex = operands.strip_prefix("0x")?;
    u64::from_str_radix(hex, 16).ok().map(Address)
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
    steer: Option<Steer>,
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
        decompilations: Option<Decompilations>,
        cx: &mut Context<Self>,
    ) -> Self {
        let listing = cx.weak_entity();
        let steer =
            decompilations.map(|d| ghidra.update(cx, |ghidra, cx| ghidra.stream(d, listing, cx)));
        let digits = digits(&program);
        let rows = layout(&program, digits);
        let (instructions, addresses) = index(&program, &rows);
        let cursor = instructions.first().copied().unwrap_or(0);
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

    // Follows the call under the cursor to the function's entry.
    fn follow(&mut self, cx: &mut Context<Self>) {
        let (_, instruction) = self.code(self.cursor);
        if let Some(function) = callee(&self.program, instruction) {
            self.go_to(function.entry, cx);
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

    // What `instruction`'s operands read as: the function a call names, or else the operands.
    pub fn operands<'a>(&'a self, instruction: &'a Instruction) -> &'a str {
        callee(&self.program, instruction).map_or(&instruction.operands, |function| &function.name)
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

    // Takes in what an edit changed. Names show in labels and XREFs, so a rename lays the rows
    // out again; it moves no instruction, so the cursor stays put.
    pub fn apply(&mut self, changes: &Changes, cx: &mut Context<Self>) {
        self.program.apply(changes);
        if !changes.functions.is_empty() {
            self.rows = layout(&self.program, self.digits);
        }
        self.edits += 1;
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

    // Saves the comment being written, or else follows the call under the cursor.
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
        callee(&self.program, instruction).unwrap_or(function)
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

    // Row `ix`, inset by the gutter, which marks bookmarks.
    fn row(&self, ix: usize, palette: &Palette, cx: &mut Context<Self>) -> AnyElement {
        match &self.rows[ix] {
            Row::Gap => h_flex()
                .h(ROW)
                .w_full()
                .child(div().flex_1().h_px().bg(palette.hairline))
                .into_any_element(),
            // Started on the mnemonic column and cut with an ellipsis.
            Row::Label(function, xrefs) => h_flex()
                .w_full()
                .h(ROW)
                .pl(GUTTER + self.address_width() + CHAR * BYTES as f32)
                .pr(GUTTER)
                .truncate()
                .gap_4()
                .child(
                    div()
                        .flex_none()
                        .font_semibold()
                        .text_color(palette.symbol)
                        .child(self.program.functions[*function].name.clone()),
                )
                .children(xrefs.clone().map(|xrefs| {
                    div()
                        .ml_auto()
                        .min_w_0()
                        .truncate()
                        .text_color(palette.fg_4)
                        .child(xrefs)
                }))
                .into_any_element(),
            Row::Code(function, instruction) => {
                let instruction = &self.program.functions[*function].instructions[*instruction];
                self.instruction(ix, instruction, palette, cx)
            }
        }
    }

    // Pressing puts the cursor on the row; a double click follows a call.
    fn instruction(
        &self,
        ix: usize,
        instruction: &Instruction,
        palette: &Palette,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let (operands, hue) = match callee(&self.program, instruction) {
            Some(function) => (&function.name, palette.symbol),
            None => (&instruction.operands, palette.fg),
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
        columns.push(operands, OPERANDS, hue);
        let field = self.commenting.as_ref().filter(|c| c.row == ix);
        let comment = match (field, &instruction.comment) {
            (Some(_), _) => Some("; ".to_owned()),
            (None, Some(comment)) => Some(remark(comment)),
            (None, None) => None,
        };
        if let Some(comment) = comment {
            columns.push(&comment, comment.chars().count(), palette.comment);
        }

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
                    .overflow_hidden()
                    .text_color(palette.comment)
                    .child(
                        Input::new(&field.field)
                            .appearance(false)
                            .p_0()
                            .xsmall()
                            .text_size(px(12.)),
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
        self.text.extend(std::iter::repeat_n(' ', self.pad));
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
            // A highlight's color blends over the text's and keeps its alpha, which would turn
            // the palette's translucent inks opaque. Set the hue opaque, then fade it back.
            let hue = HighlightStyle {
                color: Some(Hsla { a: 1., ..hue }),
                fade_out: Some(1. - hue.a),
                ..HighlightStyle::default()
            };
            self.hues.push((start..self.text.len(), hue));
        }
    }

    fn text(self) -> StyledText {
        StyledText::new(self.text).with_highlights(self.hues)
    }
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
        Row::Label(ix, _) | Row::Code(ix, _) => Some(program.functions[*ix].entry),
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

// Each function's label over its instructions, a gap between functions.
fn layout(program: &Program, digits: usize) -> Vec<Row> {
    let mut xrefs = xrefs(program, digits);
    let mut rows = Vec::new();
    for (ix, function) in program.functions.iter().enumerate() {
        if ix > 0 {
            rows.push(Row::Gap);
        }
        rows.push(Row::Label(ix, xrefs.remove(&function.entry)));
        rows.extend((0..function.instructions.len()).map(|instruction| Row::Code(ix, instruction)));
    }
    rows
}

// Who calls each function, by its entry: `XREF[n]: caller:address(c), ...`, in address order.
fn xrefs(program: &Program, digits: usize) -> HashMap<Address, SharedString> {
    let mut callers: HashMap<Address, Vec<String>> = HashMap::new();
    for function in &program.functions {
        for instruction in &function.instructions {
            if let Some(callee) = callee(program, instruction) {
                let caller = format!("{}:{}(c)", function.name, hex(instruction.address, digits));
                callers.entry(callee.entry).or_default().push(caller);
            }
        }
    }
    callers
        .into_iter()
        .map(|(entry, callers)| {
            let xrefs = format!("XREF[{}]: {}", callers.len(), callers.join(", "));
            (entry, xrefs.into())
        })
        .collect()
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
    use reve_model::{Address, Function, Instruction, Program};

    use gpui_kit::{Hsla, white};

    use super::{
        Columns, History, callee, digits, hex, index, layout, remark, row_at, row_from, wanted,
        xrefs,
    };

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
            })
            .collect();
        Function {
            name: name.into(),
            entry: Address(entry),
            size: 4 * instructions.len() as u64,
            instructions,
            decompilation: None,
        }
    }

    fn program() -> Program {
        Program {
            name: "demo".into(),
            format: "ELF".into(),
            architecture: "AARCH64:LE:64:v8A".into(),
            address_size_bits: 64,
            functions: vec![
                function(
                    "main",
                    0x1000,
                    &[("bl", "0x1010"), ("bl", "0x1010"), ("ret", "")],
                ),
                function("helper", 0x1010, &[("mov", "x0, #0x1"), ("bl", "0x2000")]),
                function("leaf", 0x1020, &[("ret", "")]),
            ],
            bookmarks: Vec::new(),
            sha256: [0; 32],
        }
    }

    #[test]
    fn calls_resolve_to_function_entries() {
        let program = program();
        let name = |f: usize, i: usize| {
            callee(&program, &program.functions[f].instructions[i]).map(|f| f.name.as_str())
        };
        assert_eq!(name(0, 0), Some("helper"));
        assert_eq!(name(1, 0), None, "operands that aren't one address");
        assert_eq!(name(1, 1), None, "an address no function starts at");
    }

    #[test]
    fn xrefs_name_callers() {
        let xrefs = xrefs(&program(), 8);
        assert_eq!(
            &*xrefs[&Address(0x1010)],
            "XREF[2]: main:00001000(c), main:00001004(c)"
        );
        assert_eq!(xrefs.len(), 1, "nothing calls main or leaf");
    }

    #[test]
    fn split_functions_find_every_instruction() {
        let mut program = program();
        program.functions[0].instructions[2].address = Address(0x1030);
        let rows = layout(&program, 8);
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
        let rows = layout(&program, 8);
        let first = [0x1010, 0x1000, 0x1020].map(Address);
        assert_eq!(wanted(&program, &rows[6], &rows[2..], &also), first);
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
