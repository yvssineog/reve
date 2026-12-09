use std::ops::Range;

use gpui_kit::component::scroll::{ScrollableElement as _, ScrollbarAxis};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use reve_model::{Address, Decompilation, DecompilationStatus, TokenKind};

use crate::app::theme::ThemeColors;
use crate::panes::{GUTTER, PaneChrome, ROW_HEIGHT};
use crate::state::Document;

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
    entry: Address,
    address: Address,
    edits: usize,
    name: SharedString,
    code: Result<Vec<DecompileLine>, SharedString>,
    waiting: bool,
    scroll: UniformListScrollHandle,
    _sync: Subscription,
}

impl DecompilePane {
    pub fn new(document: Entity<Document>, cx: &mut Context<Self>) -> Self {
        let sync = cx.observe(&document, |this, _, cx| this.sync(cx));
        let doc = document.read(cx);
        let function = doc.function();
        let waiting = function.decompilation.is_none() && doc.decompiling();
        Self {
            entry: function.entry,
            address: doc.address(),
            edits: doc.edits(),
            name: function.name.clone().into(),
            code: Self::build_lines(function.decompilation.as_ref(), waiting),
            waiting,
            document,
            scroll: UniformListScrollHandle::new(),
            _sync: sync,
        }
    }

    pub fn name(&self) -> SharedString {
        self.name.clone()
    }

    fn sync(&mut self, cx: &mut Context<Self>) {
        let doc = self.document.read(cx);
        let (function, address, edits) = (doc.function(), doc.address(), doc.edits());
        let moved = function.entry != self.entry;
        let waiting = function.decompilation.is_none() && doc.decompiling();
        let arrived = self.waiting && !waiting;
        if !moved && address == self.address && edits == self.edits && !arrived {
            return;
        }
        if moved || edits != self.edits || arrived {
            (self.entry, self.edits, self.waiting) = (function.entry, edits, waiting);
            self.name = function.name.clone().into();
            self.code = Self::build_lines(function.decompilation.as_ref(), waiting);
        }
        if moved {
            self.scroll
                .0
                .borrow()
                .base_handle
                .set_offset(Point::default());
        }
        self.address = address;
        let lines = self.code.as_deref().unwrap_or_default();
        if let Some(ix) = lines.iter().position(|line| line.contains(address)) {
            self.scroll.scroll_to_item(ix, ScrollStrategy::Nearest);
        }
        cx.notify();
    }

    fn pick(&mut self, ix: usize, window: &mut Window, cx: &mut Context<Self>) {
        let lines = self.code.as_deref().unwrap_or_default();
        if let Some(address) = lines.get(ix).and_then(|line| line.target(self.address)) {
            self.document.update(cx, |doc, cx| doc.move_to(address, cx));
        }
        let focus = self.document.read(cx).focus_handle();
        window.focus(&focus, cx);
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
        let is_blank =
            |line: &reve_model::Line| line.tokens.iter().all(|t| t.text.trim().is_empty());
        let lines = &decompilation.lines;
        let start = lines
            .iter()
            .position(|line| !is_blank(line))
            .unwrap_or(lines.len());
        let end = lines
            .iter()
            .rposition(|line| !is_blank(line))
            .map_or(start, |end| end + 1);
        let lines = &lines[start..end];
        let diagnostic = |fallback: &str| {
            decompilation
                .error_message
                .as_deref()
                .unwrap_or(fallback)
                .to_owned()
                .into()
        };
        match decompilation.status {
            DecompilationStatus::Succeeded if !lines.is_empty() => {
                Ok(lines.iter().map(DecompileLine::from_model).collect())
            }
            DecompilationStatus::Failed => Err(diagnostic("Could not decompile this function.")),
            DecompilationStatus::TimedOut => Err(diagnostic("Decompilation timed out.")),
            DecompilationStatus::NotAttempted => Err("Not decompiled.".into()),
            _ => Err("No decompilation.".into()),
        }
    }
}

impl Render for DecompilePane {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let lines = match &self.code {
            Ok(lines) => lines,
            Err(why) => {
                return PaneChrome::note(why.clone(), cx)
                    .size_full()
                    .into_any_element();
            }
        };
        let longest = (0..lines.len()).max_by_key(|&ix| lines[ix].text.len());

        PaneChrome::monospace(cx)
            .size_full()
            .whitespace_nowrap()
            .text_color(ThemeColors::of(cx).fg)
            .child(
                uniform_list(
                    "decompile",
                    lines.len(),
                    cx.processor(|this, range: Range<usize>, _, cx| {
                        let colors = ThemeColors::of(cx);
                        let lines = this.code.as_deref().unwrap_or_default();
                        range
                            .map(|ix| {
                                let line = &lines[ix];
                                let spans = line.spans.iter().filter_map(|(span, kind)| {
                                    Some((span.clone(), Self::token_hue(*kind, &colors)?.into()))
                                });
                                let text =
                                    StyledText::new(line.text.clone()).with_highlights(spans);
                                div()
                                    .id(ix)
                                    .h(ROW_HEIGHT)
                                    .w_full()
                                    .px(GUTTER)
                                    .when(!line.addresses.is_empty(), |row| {
                                        PaneChrome::pressable(
                                            row,
                                            line.contains(this.address),
                                            &colors,
                                        )
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(move |this, _, window, cx| {
                                                this.pick(ix, window, cx)
                                            }),
                                        )
                                    })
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

#[cfg(test)]
mod tests {
    use gpui_kit::SharedString;
    use reve_model::{Address, Decompilation, DecompilationStatus, Token, TokenKind};

    use super::{DecompileLine, DecompilePane};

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

    fn decompilation(
        status: DecompilationStatus,
        lines: &[&str],
        error_message: Option<&str>,
    ) -> Decompilation {
        Decompilation {
            status,
            lines: lines
                .iter()
                .map(|text| line(&[(text, TokenKind::Plain)]))
                .collect(),
            error_message: error_message.map(Into::into),
            ..Decompilation::default()
        }
    }

    #[test]
    fn statuses_map_to_code_or_reason() {
        let mapped = |status, lines: &[&str], error_message| {
            DecompilePane::build_lines(Some(&decompilation(status, lines, error_message)), false)
                .map(|lines| lines.into_iter().map(|line| line.text).collect::<Vec<_>>())
        };
        let reason = |text: &str| Err(SharedString::from(text.to_owned()));
        assert_eq!(
            mapped(
                DecompilationStatus::Succeeded,
                &["", "", "int f(void)", "{", "", "}", " ", ""],
                None
            ),
            Ok(vec![
                "int f(void)".into(),
                "{".into(),
                "".into(),
                "}".into()
            ]),
        );
        assert_eq!(
            mapped(DecompilationStatus::Failed, &[], Some("Low-level Error")),
            reason("Low-level Error"),
        );
        assert_eq!(
            mapped(DecompilationStatus::TimedOut, &[], None),
            reason("Decompilation timed out."),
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
            mapped(DecompilationStatus::Succeeded, &[" ", "", " "], None),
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
}
