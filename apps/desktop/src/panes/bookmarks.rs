use gpui_kit::*;

use crate::app::actions::ToggleBookmark;
use crate::app::commands;
use crate::app::theme::ThemeColors;
use crate::panes::table::{Cell, Column, Row, Table};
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
            DocumentEvent::DecompilationsFilled | DocumentEvent::HistoryChanged => {}
        });
        Self {
            table: Table::new(document.clone(), cx),
            _events: events,
            document,
        }
    }

    fn row(&self, ix: usize, doc: &Document, colors: &ThemeColors) -> Row {
        let address = doc.program().bookmarks[ix];
        let (function, instruction, comment) = match doc.at(address) {
            Some((function, instruction)) => (
                function.name.as_str(),
                doc.code_text(instruction),
                instruction.comment.as_deref().unwrap_or_default(),
            ),
            None => ("", String::new(), ""),
        };
        let comment = comment.lines().next().unwrap_or_default();
        Row {
            cells: [
                Cell::new(doc.hex(address), colors.fg_3),
                Cell::new(function.to_owned(), colors.function_name(function)),
                Cell::new(instruction, colors.fg),
                Cell::new(comment.to_owned(), colors.comment),
            ],
            to: Some(address),
        }
    }
}

impl Focusable for BookmarksPane {
    fn focus_handle(&self, cx: &App) -> FocusHandle {
        self.table.focus_handle(cx)
    }
}

impl Render for BookmarksPane {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let doc = self.document.read(cx);
        let count = doc.program().bookmarks.len();
        let selected = doc.program().bookmarks.binary_search(&doc.address()).ok();
        if count == 0 {
            let key = commands::of(&ToggleBookmark).key(cx);
            let note = format!("No bookmarks. {key} bookmarks the cursor's instruction.");
            return self.table.note(note, cx);
        }
        let columns = [
            Column::chars("Location", doc.digits()),
            Column::new("Function", px(220.)),
            Column::new("Instruction", px(280.)),
            Column::new("Comment", None),
        ];
        self.table
            .render(columns, count, selected, Self::row, window, cx)
    }
}
