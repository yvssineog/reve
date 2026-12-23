use gpui_kit::*;
use reve_model::HistoryEntry;

use crate::app::theme::ThemeColors;
use crate::panes::table::{Cell, Column, Row, Table};
use crate::state::{Document, DocumentEvent, SessionController};

/// The changes made to the program, the last one first.
pub struct ChangesPane {
    document: Entity<Document>,
    table: Table,
    _events: Subscription,
}

impl ChangesPane {
    pub fn new(document: Entity<Document>, cx: &mut Context<Self>) -> Self {
        let events = cx.subscribe(&document, |_, _, event, cx| match event {
            DocumentEvent::CursorMoved(_)
            | DocumentEvent::FunctionsRenamed
            | DocumentEvent::HistoryChanged => cx.notify(),
            DocumentEvent::AnnotationsChanged | DocumentEvent::DecompilationsFilled => {}
        });
        Self {
            table: Table::new(document.clone(), cx),
            _events: events,
            document,
        }
    }

    pub fn picked(&self, cx: &App) -> Option<HistoryEntry> {
        let ix = self.table.picked(cx)?;
        Self::entry(self.document.read(cx), ix).cloned()
    }

    fn entry(doc: &Document, ix: usize) -> Option<&HistoryEntry> {
        doc.program().history.iter().rev().nth(ix)
    }

    fn row(&self, ix: usize, doc: &Document, colors: &ThemeColors) -> Row {
        let entry = Self::entry(doc, ix).expect("the table counts the changes");
        let place = Document::place(&entry.edit);
        let function = doc.at(place).map_or("", |(function, _)| &function.name);
        let before = entry.before.lines().next().unwrap_or_default().to_owned();
        Row {
            cells: [
                Cell::new(doc.hex(place), colors.fg_3),
                Cell::new(function.to_owned(), colors.function_name(function)),
                Cell::new(before, colors.fg_3),
                Cell::new(
                    SessionController::describe(&entry.edit, doc.program()),
                    colors.fg,
                ),
            ],
            to: Some(place),
        }
    }
}

impl Focusable for ChangesPane {
    fn focus_handle(&self, cx: &App) -> FocusHandle {
        self.table.focus_handle(cx)
    }
}

impl Render for ChangesPane {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let doc = self.document.read(cx);
        let count = doc.program().history.len();
        if count == 0 {
            let note =
                "No changes. Names, types, comments and bookmarks show here, and can be undone.";
            return self.table.note(note.into(), cx);
        }
        let columns = [
            Column::chars("Location", doc.digits()),
            Column::new("Function", px(220.)),
            Column::new("Before", px(220.)),
            Column::new("Change", None),
        ];
        self.table
            .render(columns, count, None, Self::row, window, cx)
    }
}
