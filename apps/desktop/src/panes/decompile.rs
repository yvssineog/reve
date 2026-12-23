use std::ops::Range;

use gpui_kit::base::actions::{Confirm, SelectLeft, SelectRight};
use gpui_kit::component::input::Copy;
use gpui_kit::component::scroll::{ScrollableElement as _, ScrollbarAxis};
use gpui_kit::*;
use reve_model::{Address, Decompilation, TokenKind};

use crate::app::actions::GoToListing;
use crate::app::theme::ThemeColors;
use crate::panes::{self, GUTTER, ROW_HEIGHT, Step};
use crate::state::{Document, DocumentEvent};

#[derive(Debug, PartialEq)]
struct DecompileLine {
    text: SharedString,
    spans: Vec<(Range<usize>, TokenKind)>,
    addresses: Vec<Address>,
}

impl DecompileLine {
    fn from_model(line: &reve_model::Line) -> Self {
        let mut text = String::new();
        let mut spans = Vec::new();
        for token in &line.tokens {
            let start = text.len();
            text.push_str(&token.text);
            spans.push((start..text.len(), token.kind));
        }
        Self {
            text: text.into(),
            spans,
            addresses: line.addresses.clone(),
        }
    }

    fn contains(&self, address: Address) -> bool {
        self.addresses.binary_search(&address).is_ok()
    }

    /// The variables and parameters named in the line.
    fn variables(&self) -> impl DoubleEndedIterator<Item = Range<usize>> + '_ {
        let named = |kind| matches!(kind, TokenKind::Variable | TokenKind::Parameter);
        let spans = self.spans.iter().filter(move |(_, kind)| named(*kind));
        spans.map(|(span, _)| span.clone())
    }

    /// The type written before the name at `span`, in a declaration.
    fn declared_type(&self, span: Range<usize>) -> String {
        let before = &self.text[..span.start];
        let start = before.rfind(['(', ',']).map_or(0, |ix| ix + 1);
        let rest = self.text[span.end..].trim_start();
        let count = rest
            .split_once(']')
            .filter(|(count, _)| count.starts_with('['));
        let count = count.map_or(String::new(), |(count, _)| format!("{count}]"));
        format!("{}{count}", before[start..].trim())
    }

    fn target(&self, cursor: Address) -> Option<Address> {
        if self.contains(cursor) {
            None
        } else {
            self.addresses.first().copied()
        }
    }
}

pub struct DecompilePane {
    document: Entity<Document>,
    focus: FocusHandle,
    entry: Address,
    address: Address,
    name: SharedString,
    code: Result<Vec<DecompileLine>, SharedString>,
    /// The line the keys are on. Several lines can hold the cursor's instruction, or none.
    line: usize,
    /// The variable or parameter that commands act on: a place in `line`.
    picked: Option<Range<usize>>,
    waiting: bool,
    scroll: UniformListScrollHandle,
    _events: Subscription,
}

impl DecompilePane {
    pub fn new(document: Entity<Document>, cx: &mut Context<Self>) -> Self {
        let events = cx.subscribe(&document, Self::on_document_event);
        let doc = document.read(cx);
        let function = doc.function();
        let waiting = function.decompilation.is_none() && doc.decompiling();
        let mut this = Self {
            entry: function.entry,
            address: doc.address(),
            name: function.name.clone().into(),
            code: Self::build_lines(function.decompilation.as_ref(), waiting),
            line: 0,
            picked: None,
            waiting,
            document,
            focus: cx.focus_handle(),
            scroll: UniformListScrollHandle::new(),
            _events: events,
        };
        this.show_cursor();
        this
    }

    pub fn name(&self) -> SharedString {
        self.name.clone()
    }

    /// The whole function, or why there is none.
    pub fn text(&self) -> Result<String, SharedString> {
        let lines = self.code.as_deref().map_err(SharedString::clone)?;
        let lines: Vec<_> = lines.iter().map(|line| line.text.as_ref()).collect();
        Ok(lines.join("\n"))
    }

    /// The function, and the picked variable in it with its type.
    pub fn variable(&self) -> Option<(Address, String, String)> {
        let name = self.picked_name()?;
        let lines = self.code.as_deref().ok()?;
        // Parameters and variables are declared before anything uses them.
        let ty = lines.iter().find_map(|line| {
            let span = line
                .variables()
                .find(|span| &line.text[span.clone()] == name)?;
            Some(line.declared_type(span))
        });
        Some((self.entry, name.to_owned(), ty?))
    }

    fn picked_name(&self) -> Option<&str> {
        let line = self.code.as_deref().ok()?.get(self.line)?;
        line.text.get(self.picked.clone()?)
    }

    fn on_document_event(
        &mut self,
        document: Entity<Document>,
        event: &DocumentEvent,
        cx: &mut Context<Self>,
    ) {
        let doc = document.read(cx);
        let function = doc.function();
        let waiting = function.decompilation.is_none() && doc.decompiling();
        let moved = function.entry != self.entry;
        let reload = match event {
            DocumentEvent::CursorMoved(_) => moved,
            DocumentEvent::FunctionsRenamed => true,
            DocumentEvent::DecompilationsFilled if self.waiting && !waiting => true,
            DocumentEvent::DecompilationsFilled
            | DocumentEvent::AnnotationsChanged
            | DocumentEvent::HistoryChanged => return,
        };
        if reload {
            (self.entry, self.waiting) = (function.entry, waiting);
            self.name = function.name.clone().into();
            self.code = Self::build_lines(function.decompilation.as_ref(), waiting);
            self.picked = None;
        }
        if moved {
            self.line = 0;
            self.scroll
                .0
                .borrow()
                .base_handle
                .set_offset(Point::default());
        }
        self.address = doc.address();
        self.show_cursor();
        cx.notify();
    }

    fn show_cursor(&mut self) {
        let lines = self.code.as_deref().unwrap_or_default();
        let holds = |line: &DecompileLine| line.contains(self.address);
        let held = if lines.get(self.line).is_some_and(holds) {
            Some(self.line)
        } else {
            lines.iter().position(holds)
        };
        if let Some(ix) = held {
            self.line = ix;
            self.scroll.scroll_to_item(ix, ScrollStrategy::Nearest);
        }
    }

    fn step(&mut self, step: &Step, _: &mut Window, cx: &mut Context<Self>) {
        let count = self.code.as_ref().map_or(0, Vec::len);
        if let Some(ix) = step.target(Some(self.line), count, &self.scroll, ROW_HEIGHT) {
            self.scroll.scroll_to_item(ix, ScrollStrategy::Nearest);
            self.pick(ix, cx);
        }
    }

    fn step_variable(&mut self, forward: bool, cx: &mut Context<Self>) {
        let Some(line) = self
            .code
            .as_deref()
            .ok()
            .and_then(|lines| lines.get(self.line))
        else {
            return;
        };
        let next = match &self.picked {
            Some(at) if forward => line.variables().find(|span| span.start > at.start),
            Some(at) => line.variables().rfind(|span| span.start < at.start),
            None if forward => line.variables().next(),
            None => line.variables().next_back(),
        };
        if next.is_some() {
            self.picked = next;
            cx.notify();
        }
    }

    fn copy(&mut self, _: &Copy, _: &mut Window, cx: &mut Context<Self>) {
        let lines = self.code.as_deref().unwrap_or_default();
        if let Some(line) = lines.get(self.line) {
            let text = line.text.trim().to_owned();
            cx.write_to_clipboard(ClipboardItem::new_string(text));
        }
    }

    fn pick(&mut self, ix: usize, cx: &mut Context<Self>) {
        self.line = ix;
        self.picked = None;
        cx.notify();
        let lines = self.code.as_deref().unwrap_or_default();
        if let Some(address) = lines.get(ix).and_then(|line| line.target(self.address)) {
            self.document.update(cx, |doc, cx| doc.move_to(address, cx));
        }
    }

    fn token_hue(kind: TokenKind, colors: &ThemeColors) -> Option<Hsla> {
        match kind {
            TokenKind::Keyword => Some(colors.mnemonic),
            TokenKind::Function => Some(colors.symbol),
            TokenKind::Constant => Some(colors.number),
            TokenKind::Comment => Some(colors.comment),
            TokenKind::Global => Some(colors.external),
            TokenKind::Type | TokenKind::Special => Some(colors.fg_3),
            TokenKind::Plain | TokenKind::Variable | TokenKind::Parameter | TokenKind::Error => {
                None
            }
        }
    }

    fn build_lines(
        decompilation: Option<&Decompilation>,
        waiting: bool,
    ) -> Result<Vec<DecompileLine>, SharedString> {
        let Some(decompilation) = decompilation else {
            return Err(if waiting {
                "Decompiling…".into()
            } else {
                "No decompilation.".into()
            });
        };
        let lines = match decompilation {
            Decompilation::Succeeded { lines, .. } => lines,
            Decompilation::Failed(why) => return Err(why.clone().into()),
        };
        let is_blank =
            |line: &reve_model::Line| line.tokens.iter().all(|t| t.text.trim().is_empty());
        let start = lines
            .iter()
            .position(|line| !is_blank(line))
            .unwrap_or(lines.len());
        let end = lines
            .iter()
            .rposition(|line| !is_blank(line))
            .map_or(start, |end| end + 1);
        let lines = &lines[start..end];
        if lines.is_empty() {
            return Err("No decompilation.".into());
        }
        Ok(lines.iter().map(DecompileLine::from_model).collect())
    }

    fn render_code(&self, cx: &Context<Self>) -> AnyElement {
        let lines = match &self.code {
            Ok(lines) => lines,
            Err(why) => {
                return panes::note(why.clone(), cx).into_any_element();
            }
        };
        let longest = (0..lines.len()).max_by_key(|&ix| lines[ix].text.len());

        panes::monospace(cx)
            .size_full()
            .whitespace_nowrap()
            .text_color(ThemeColors::of(cx).fg)
            .child(
                uniform_list(
                    "decompile",
                    lines.len(),
                    cx.processor(|this, range: Range<usize>, window, cx| {
                        let focused = this.focus.is_focused(window);
                        let colors = ThemeColors::of(cx);
                        let lines = this.code.as_deref().unwrap_or_default();
                        let picked = this.picked_name();
                        range
                            .map(|ix| {
                                let line = &lines[ix];
                                let variables: Vec<_> = line.variables().collect();
                                let is_picked =
                                    |span: &Range<usize>| line.text.get(span.clone()) == picked;
                                let spans = line.spans.iter().filter_map(|(span, kind)| {
                                    let hue = Self::token_hue(*kind, &colors);
                                    let style = match hue {
                                        Some(hue) => panes::ink(hue),
                                        None if variables.contains(span) && is_picked(span) => {
                                            HighlightStyle {
                                                background_color: Some(colors.cursor),
                                                underline: Some(UnderlineStyle {
                                                    thickness: px(1.),
                                                    color: Some(colors.mnemonic),
                                                    wavy: false,
                                                }),
                                                ..HighlightStyle::default()
                                            }
                                        }
                                        None => return None,
                                    };
                                    Some((span.clone(), style))
                                });
                                let text =
                                    StyledText::new(line.text.clone()).with_highlights(spans);
                                let pane = cx.weak_entity();
                                let text = InteractiveText::new(("code", ix), text).on_click(
                                    variables.clone(),
                                    move |span, _, cx| {
                                        let span = variables[span].clone();
                                        pane.update(cx, |this, cx| {
                                            this.picked = Some(span);
                                            cx.notify();
                                        })
                                        .ok();
                                    },
                                );
                                let marked = if focused {
                                    ix == this.line
                                } else {
                                    line.contains(this.address)
                                };
                                let row = div().id(ix).h(ROW_HEIGHT).w_full().px(GUTTER);
                                panes::pressable(row, marked, &colors)
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(move |this, _, _, cx| this.pick(ix, cx)),
                                    )
                                    .child(text)
                                    .into_any_element()
                            })
                            .collect()
                    }),
                )
                .with_horizontal_sizing_behavior(ListHorizontalSizingBehavior::Unconstrained)
                .with_width_from_item(longest)
                .track_scroll(&self.scroll)
                .size_full()
                .pt_1()
                .pb_10(),
            )
            .scrollbar(&self.scroll, ScrollbarAxis::Both)
            .into_any_element()
    }
}

impl Focusable for DecompilePane {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus.clone()
    }
}

impl Render for DecompilePane {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .size_full()
            .key_context(panes::CONTEXT)
            .track_focus(&self.focus)
            .on_action(cx.listener(Self::copy))
            .on_action(cx.listener(Self::step))
            .on_action(cx.listener(|this, _: &SelectLeft, _, cx| this.step_variable(false, cx)))
            .on_action(cx.listener(|this, _: &SelectRight, _, cx| this.step_variable(true, cx)))
            .on_action(|_: &Confirm, window, cx| {
                window.dispatch_action(GoToListing.boxed_clone(), cx);
            })
            .child(self.render_code(cx))
    }
}

#[cfg(test)]
mod tests {
    use gpui_kit::{AppContext as _, Focusable as _, SharedString, TestAppContext, WindowOptions};
    use reve_model::{
        Address, Changes, Decompilation, FunctionChange, StreamOutcome, Token, TokenKind,
    };

    use super::{DecompileLine, DecompilePane};
    use crate::panes;
    use crate::state::testing::{self, FakeStream};
    use crate::state::{Document, SessionController};

    fn line(tokens: &[(&str, TokenKind)]) -> reve_model::Line {
        reve_model::Line {
            tokens: tokens
                .iter()
                .map(|&(text, kind)| Token {
                    text: text.into(),
                    kind,
                })
                .collect(),
            addresses: Vec::new(),
        }
    }

    fn succeeded(lines: &[&str]) -> Decompilation {
        Decompilation::Succeeded {
            signature: String::new(),
            lines: lines
                .iter()
                .map(|text| line(&[(text, TokenKind::Plain)]))
                .collect(),
        }
    }

    #[test]
    fn decompilations_map_to_code_or_reason() {
        let mapped = |decompilation: Decompilation| {
            DecompilePane::build_lines(Some(&decompilation), false)
                .map(|lines| lines.into_iter().map(|line| line.text).collect::<Vec<_>>())
        };
        let reason = |text: &str| Err(SharedString::from(text.to_owned()));
        assert_eq!(
            mapped(succeeded(&["", "", "int f(void)", "{", "", "}", " ", ""])),
            Ok(vec![
                "int f(void)".into(),
                "{".into(),
                "".into(),
                "}".into()
            ]),
        );
        assert_eq!(
            mapped(Decompilation::Failed("Low-level Error".into())),
            reason("Low-level Error"),
        );
        assert_eq!(
            DecompilePane::build_lines(None, false).map(|_| vec![]),
            reason("No decompilation.")
        );
        assert_eq!(
            DecompilePane::build_lines(None, true).map(|_| vec![]),
            reason("Decompiling…"),
        );
        assert_eq!(
            mapped(succeeded(&[" ", "", " "])),
            reason("No decompilation."),
        );
    }

    #[test]
    fn lines_hold_the_instructions_they_came_from() {
        let mut source = line(&[("x = 1;", TokenKind::Plain)]);
        source.addresses = vec![Address(0x1004), Address(0x1008)];
        let mapped = DecompileLine::from_model(&source);
        assert!(mapped.contains(Address(0x1004)) && mapped.contains(Address(0x1008)));
        assert!(!mapped.contains(Address(0x1006)));

        assert_eq!(mapped.target(Address(0x1000)), Some(Address(0x1004)));
        assert_eq!(mapped.target(Address(0x1008)), None);
        let declaration = DecompileLine::from_model(&line(&[("int x;", TokenKind::Plain)]));
        assert_eq!(declaration.target(Address(0x1000)), None);
    }

    #[test]
    fn spans_cover_each_token() {
        let line = DecompileLine::from_model(&line(&[
            ("  ", TokenKind::Plain),
            ("return", TokenKind::Keyword),
            (" ", TokenKind::Plain),
            ("x", TokenKind::Parameter),
        ]));
        assert_eq!(&*line.text, "  return x");
        assert_eq!(
            line.spans,
            [
                (0..2, TokenKind::Plain),
                (2..8, TokenKind::Keyword),
                (8..9, TokenKind::Plain),
                (9..10, TokenKind::Parameter),
            ]
        );
    }

    fn shown(cx: &TestAppContext, pane: &gpui_kit::Entity<DecompilePane>) -> (String, String) {
        cx.read(|cx| {
            let pane = pane.read(cx);
            let code = match &pane.code {
                Ok(lines) => lines.iter().map(|line| &*line.text).collect(),
                Err(why) => why.to_string(),
            };
            (pane.name().to_string(), code)
        })
    }

    #[gpui::test]
    fn the_pane_shows_what_the_stream_fills_and_what_it_never_reaches(cx: &mut TestAppContext) {
        let stream = FakeStream::new(
            vec![vec![(
                Address(0x1000),
                testing::decompiled("int main(void)"),
            )]],
            StreamOutcome::Whole,
        );
        let document = cx.update(|cx| {
            let session = cx.new(|_| SessionController::new(None));
            cx.new(|cx| Document::new(testing::demo_program(), session, Some(stream), cx))
        });
        let pane = cx.update(|cx| cx.new(|cx| DecompilePane::new(document.clone(), cx)));
        assert_eq!(shown(cx, &pane), ("main".into(), "Decompiling…".into()));

        cx.run_until_parked();
        assert_eq!(shown(cx, &pane), ("main".into(), "int main(void)".into()));

        document.update(cx, |doc, cx| doc.go_to(Address(0x1010), cx));
        assert_eq!(
            shown(cx, &pane),
            ("helper".into(), "No decompilation.".into())
        );
    }

    #[gpui::test]
    fn keys_step_over_every_line_and_take_the_cursor_along(cx: &mut TestAppContext) {
        let text = ["int main(void)", "  a();", "  b();", "  a();", "}"];
        let mut code = succeeded(&text);
        if let Decompilation::Succeeded { lines, .. } = &mut code {
            for (ix, address) in [(1, 0x1004), (2, 0x1000), (3, 0x1004)] {
                lines[ix].addresses = vec![Address(address)];
            }
        }
        let mut program = testing::demo_program();
        program.functions[0].decompilation = Some(code);
        let document = testing::open(cx, program);
        let (window, pane) = cx
            .update(|cx| {
                gpui_kit::init(cx);
                panes::init(cx);
                gpui_kit::open_window(WindowOptions::default(), cx, |window, cx| {
                    let pane = cx.new(|cx| DecompilePane::new(document.clone(), cx));
                    window.focus(&pane.focus_handle(cx), cx);
                    pane
                })
            })
            .unwrap();
        let after = |cx: &mut TestAppContext, keys: &str| {
            cx.simulate_keystrokes(window, keys);
            cx.read(|cx| (pane.read(cx).line, document.read(cx).address().0))
        };

        assert_eq!(after(cx, "k"), (1, 0x1004), "opens on the cursor's line");
        assert_eq!(after(cx, "k"), (0, 0x1004), "a line without code");
        assert_eq!(after(cx, "j j"), (2, 0x1000));
        assert_eq!(after(cx, "j"), (3, 0x1004), "not back on the first a()");
        assert_eq!(after(cx, "j down"), (4, 0x1004), "the last");
        assert_eq!(after(cx, "pageup"), (0, 0x1004));

        document.update(cx, |doc, cx| doc.move_to(Address(0x1000), cx));
        assert_eq!(after(cx, "k"), (1, 0x1004), "from the cursor's line");
    }

    #[gpui::test]
    fn a_rename_reloads_the_name_and_code(cx: &mut TestAppContext) {
        let document = testing::open(cx, testing::demo_program());
        let pane = cx.update(|cx| cx.new(|cx| DecompilePane::new(document.clone(), cx)));

        let rename = Changes {
            functions: vec![FunctionChange {
                entry: Address(0x1000),
                name: "start".into(),
                signature: None,
                decompilation: Some(testing::decompiled("void start(void)")),
            }],
            ..Changes::default()
        };
        document.update(cx, |doc, cx| doc.apply(&rename, cx));
        assert_eq!(
            shown(cx, &pane),
            ("start".into(), "void start(void)".into())
        );
    }
}
