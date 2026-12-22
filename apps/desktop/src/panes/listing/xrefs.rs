use std::ops::Range;

use gpui_kit::*;
use reve_model::{Address, Site};

use crate::app::theme::ThemeColors;
use crate::panes::listing::columns::CodeColumns;
use crate::state::{Document, format};

/// The references to an address as its label line shows them, and where each one leads.
pub struct XrefSummary {
    text: String,
    entries: Vec<XrefLink>,
}

struct XrefLink {
    range: Range<usize>,
    target: Option<Address>,
}

impl XrefSummary {
    pub fn new(doc: &Document, entry: Address) -> Self {
        let len = doc
            .at(entry)
            .map_or(0, |(_, instruction)| u64::from(instruction.size));
        let field = doc.program().references.xref_field(entry, len);
        let mut text = match field.offcuts {
            0 => format!("XREF[{}]:", field.count),
            m => format!("XREF[{},{m}]:", field.count),
        };
        let mut entries = Vec::new();
        for (n, reference) in field.shown.into_iter().enumerate() {
            text.push_str(if n == 0 { " " } else { ", " });
            let at = match reference.from {
                Site::Memory(at) => Some(at),
                Site::EntryPoint => None,
            };
            let caller = at.and_then(|at| doc.at(at)).map(|(function, _)| function);
            let start = text.len();
            if let Some(caller) = caller.filter(|caller| caller.entry != entry) {
                text.push_str(&caller.name);
                text.push(':');
            }
            text.push_str(&format::site_text(reference.from));
            text.push_str(reference.kind.mark());
            entries.push(XrefLink {
                range: start..text.len(),
                target: caller.and(at),
            });
        }
        if field.more {
            text.push_str(", [more]");
        }
        Self { text, entries }
    }

    /// The references as text that goes to an address when it is pressed, or nothing without any.
    pub fn render(
        self,
        row: usize,
        document: WeakEntity<Document>,
        colors: &ThemeColors,
    ) -> Option<Div> {
        if self.entries.is_empty() {
            return None;
        }
        let (pressable, targets): (Vec<_>, Vec<_>) = self
            .entries
            .iter()
            .filter_map(|entry| Some((entry.range.clone(), entry.target?)))
            .unzip();
        let ink = CodeColumns::ink(colors.fg_3);
        let hues = self.entries.into_iter().map(|entry| (entry.range, ink));
        let text = StyledText::new(self.text).with_highlights(hues);
        let text =
            InteractiveText::new(("xrefs", row), text).on_click(pressable, move |n, _, cx| {
                document
                    .update(cx, |doc, cx| doc.go_to(targets[n], cx))
                    .ok();
            });
        let line = div().ml_auto().min_w_0().truncate();
        Some(line.text_color(colors.fg_4).child(text))
    }
}

#[cfg(test)]
mod tests {
    use gpui_kit::TestAppContext;
    use reve_model::{Address, ReferenceKind, References};

    use super::XrefSummary;
    use crate::state::testing::{self, reference};

    #[gpui::test]
    fn xrefs_list_sources_and_clickable_targets(cx: &mut TestAppContext) {
        let xrefs = |cx: &mut TestAppContext, program, entry| {
            let doc = testing::open(cx, program);
            cx.read(|cx| {
                let XrefSummary { text, entries } = XrefSummary::new(doc.read(cx), Address(entry));
                let items: Vec<_> = entries
                    .into_iter()
                    .map(|e| (text[e.range].to_owned(), e.target.map(|a| a.0)))
                    .collect();
                (text, items)
            })
        };

        let (text, entries) = xrefs(cx, testing::calling_program(), 0x1010);
        assert_eq!(
            text,
            "XREF[5]: Entry Point(*), main:00001000(c), 00001014(c), dispatch:00001020(c), \
             00003000(*)"
        );
        assert_eq!(
            entries,
            [
                ("Entry Point(*)".into(), None),
                ("main:00001000(c)".into(), Some(0x1000)),
                ("00001014(c)".into(), Some(0x1014)),
                ("dispatch:00001020(c)".into(), Some(0x1020)),
                ("00003000(*)".into(), None),
            ]
        );

        let mut crowded = testing::calling_program();
        let data = (0..21).map(|n| reference(0x4000 + n, 0x1000, ReferenceKind::Data));
        let offcut = reference(0x5000, 0x1001, ReferenceKind::Read);
        crowded.references = References::new(data.chain([offcut]).collect());
        let (text, entries) = xrefs(cx, crowded, 0x1000);
        assert_eq!(entries.len(), 20);
        assert!(text.starts_with("XREF[21,1]: 00004000(*), 00004001(*),"));
        assert!(text.ends_with("00004013(*), [more]"));
    }
}
