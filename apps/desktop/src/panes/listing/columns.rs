use std::ops::Range;

use gpui_kit::*;
use reve_model::Instruction;

use crate::app::theme::ThemeColors;
use crate::state::format;

pub const EOL_GAP: usize = 2;

#[derive(Default)]
pub struct CodeColumns {
    pub text: String,
    pub hues: Vec<(Range<usize>, HighlightStyle)>,
    pad: usize,
}

impl CodeColumns {
    pub fn push(&mut self, cell: &str, width: usize, hue: Hsla) {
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
            self.hues.push((start..self.text.len(), Self::ink(hue)));
        }
    }

    /// Adds the comment and strings that follow `instruction`. While a comment field is open in their
    /// place, the comment is left out and the strings are returned to stand beside the field.
    pub fn push_remarks(
        &mut self,
        instruction: &Instruction,
        field_open: bool,
        colors: &ThemeColors,
    ) -> Option<Self> {
        let comment = (!field_open)
            .then(|| instruction.comment.as_deref().map(format::remark))
            .flatten();
        let comment_cells = comment.iter().map(|text| (text.as_str(), colors.comment));
        let string_cells = instruction
            .strings
            .iter()
            .map(|line| (line.as_str(), colors.string));
        let mut beside = Self::default();
        let target = if field_open {
            self.pad_out();
            &mut beside
        } else {
            self
        };
        for (cell, hue) in comment_cells.chain(string_cells) {
            target.push(cell, cell.chars().count() + EOL_GAP, hue);
        }
        (field_open && !instruction.strings.is_empty()).then_some(beside)
    }

    pub fn into_text(self) -> StyledText {
        StyledText::new(self.text).with_highlights(self.hues)
    }

    /// Highlights blend over base text alpha; force opaque color then fade back to preserve translucency.
    pub fn ink(hue: Hsla) -> HighlightStyle {
        HighlightStyle {
            color: Some(Hsla { a: 1., ..hue }),
            fade_out: Some(1. - hue.a),
            ..HighlightStyle::default()
        }
    }

    fn pad_out(&mut self) {
        self.text.extend(std::iter::repeat_n(' ', self.pad));
        self.pad = 0;
    }
}

#[cfg(test)]
mod tests {
    use gpui_kit::{Hsla, TestAppContext, white};
    use reve_model::Instruction;

    use super::CodeColumns;
    use crate::app::theme::ThemeColors;
    use crate::state::testing;

    fn instruction() -> Instruction {
        testing::function("main", 0x1000, 1).instructions.remove(0)
    }

    #[test]
    fn columns_cut_and_pad_to_widths() {
        let mut columns = CodeColumns::default();
        let ink = white().opacity(0.5);
        columns.push("48 8b bc 24 c0 00", 5, ink);
        columns.push("", 3, ink);
        columns.push("MOV", 7, white());
        columns.push("RDI", 4, ink);
        assert_eq!(columns.text, "48 8…   MOV    RDI");
        let ranges: Vec<_> = columns.hues.iter().map(|(r, _)| r.clone()).collect();
        assert_eq!(ranges, [0..7, 10..13, 17..20]);
        let hue = columns.hues[0].1;
        assert_eq!(hue.color, Some(Hsla { a: 1., ..ink }));
        assert_eq!(hue.fade_out, Some(0.5));
    }

    #[gpui::test]
    fn strings_follow_comment_and_stay_beside_open_field(cx: &mut TestAppContext) {
        cx.update(gpui_kit::init);
        let insn = Instruction {
            strings: vec!["= \"a\"".into(), "= \"b\"".into()],
            ..instruction()
        };
        let commented = Instruction {
            comment: Some("note".into()),
            ..insn.clone()
        };
        cx.read(|cx| {
            let colors = ThemeColors::of(cx);
            let kinds = |columns: &CodeColumns| -> Vec<_> {
                let opaque = |hue: Hsla| Some(Hsla { a: 1., ..hue });
                columns
                    .hues
                    .iter()
                    .map(|(range, style)| {
                        let kind = match style.color {
                            c if c == opaque(colors.string) => "string",
                            c if c == opaque(colors.comment) => "comment",
                            _ => "other",
                        };
                        (range.clone(), kind)
                    })
                    .collect()
            };
            let run = |insn: &Instruction, field_open| {
                let mut columns = CodeColumns::default();
                columns.push("rax", 5, colors.fg);
                let beside = columns.push_remarks(insn, field_open, &colors);
                (columns, beside)
            };

            let (closed, beside) = run(&insn, false);
            assert_eq!(closed.text, "rax  = \"a\"  = \"b\"");
            assert_eq!(
                kinds(&closed),
                [(0..3, "other"), (5..10, "string"), (12..17, "string")]
            );
            assert!(beside.is_none());
            assert_eq!(
                run(&commented, false).0.text,
                "rax  ; note  = \"a\"  = \"b\""
            );

            let (open, beside) = run(&commented, true);
            assert_eq!(open.text, "rax  ");
            let beside = beside.expect("strings remain beside open field");
            assert_eq!(beside.text, "= \"a\"  = \"b\"");
            assert_eq!(kinds(&beside), [(0..5, "string"), (7..12, "string")]);
            assert!(run(&instruction(), true).1.is_none());
        });
    }
}
