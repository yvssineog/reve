use gpui_kit::*;

use crate::app::theme::ThemeColors;
use crate::panes;
use crate::panes::table::{Column, Row, Table, cell};
use crate::state::{Document, DocumentEvent};

pub struct BookmarksPane {
    document: Entity<Document>,
    table: Table,
    _events: Subscription,
}

impl BookmarksPane {
    pub fn new(document: Entity<Document>, cx: &mut Context<Self>) -> Self {
        let events = cx.subscribe(&document, |_, _, event, cx| match event {
            DocumentEvent::CursorMoved(_)
            | DocumentEvent::FunctionsRenamed
            | DocumentEvent::AnnotationsChanged => cx.notify(),
            DocumentEvent::DecompilationsFilled => {}
        });
        Self {
            table: Table::new(document.clone()),
            _events: events,
            document,
        }
    }

    fn row(&self, ix: usize, doc: &Document, colors: &ThemeColors) -> Row {
        let address = doc.program().bookmarks[ix];
        let (function, instruction, comment) = match doc.at(address) {
            Some((function, instruction)) => (
                function.name.as_str(),
                format!("{} {}", instruction.mnemonic, doc.operands(instruction)),
                instruction.comment.as_deref().unwrap_or_default(),
            ),
            None => ("", String::new(), ""),
        };
        let comment = comment.lines().next().unwrap_or_default();
        Row {
            cells: [
                cell(doc.hex(address), colors.fg_3),
                cell(function.to_owned(), colors.function_name(function)),
                cell(instruction, colors.fg),
                cell(comment.to_owned(), colors.comment),
            ],
            to: Some(address),
            marked: address == doc.address(),
        }
    }
}

impl Render for BookmarksPane {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let doc = self.document.read(cx);
        let count = doc.program().bookmarks.len();
        if count == 0 {
            let key = if cfg!(target_os = "macos") {
                "⌘D"
            } else {
                "Ctrl+D"
            };
            return panes::note(
                format!("No bookmarks. {key} bookmarks the cursor's instruction."),
                cx,
            );
        }
        let columns = [
            Column::new("Location", doc.address_width()),
            Column::new("Function", px(220.)),
            Column::new("Instruction", px(280.)),
            Column::new("Comment", None),
        ];
        self.table
            .render("bookmarks", columns, count, Self::row, cx)
    }
}
