use gpui_kit::*;
use reve_model::{Reference, Site};

use crate::app::theme::ThemeColors;
use crate::panes::table::{Cell, Column, Row, Table};
use crate::state::{Document, DocumentEvent};

/// The program's strings. A row goes to the first code that uses its string.
pub struct StringsPane {
    document: Entity<Document>,
    table: Table,
    _events: Subscription,
}

impl StringsPane {
    pub fn new(document: Entity<Document>, cx: &mut Context<Self>) -> Self {
        let events = cx.subscribe(&document, |_, _, event, cx| match event {
            DocumentEvent::CursorMoved(_) | DocumentEvent::FunctionsRenamed => cx.notify(),
            DocumentEvent::AnnotationsChanged
            | DocumentEvent::DecompilationsFilled
            | DocumentEvent::HistoryChanged => {}
        });
        Self {
            table: Table::new(document.clone(), cx),
            _events: events,
            document,
        }
    }

    fn row(&self, ix: usize, doc: &Document, colors: &ThemeColors) -> Row {
        let program = doc.program();
        let string = &program.strings[ix];
        let in_code = |reference: &Reference| match reference.from {
            Site::Memory(from) => doc.at(from),
            Site::EntryPoint => None,
        };
        let first_use = program.string_uses(string).find_map(in_code);
        let uses = program.string_uses(string).count();
        let function = first_use.map_or("", |(function, _)| function.name.as_str());
        Row {
            cells: [
                Cell::new(doc.hex(string.address), colors.fg_3),
                Cell::new(uses.to_string(), colors.fg_3),
                Cell::new(function.to_owned(), colors.function_name(function)),
                Cell::new(format!("{:?}", string.text), colors.string),
            ],
            to: first_use.map(|(_, instruction)| instruction.address),
        }
    }
}

impl Focusable for StringsPane {
    fn focus_handle(&self, cx: &App) -> FocusHandle {
        self.table.focus_handle(cx)
    }
}

impl Render for StringsPane {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let doc = self.document.read(cx);
        let count = doc.program().strings.len();
        if count == 0 {
            return self.table.note("No strings.".into(), cx);
        }
        let columns = [
            Column::chars("Location", doc.digits()),
            Column::new("References", px(76.)).right(),
            Column::new("Function", px(220.)),
            Column::new("String", None),
        ];
        self.table
            .render(columns, count, None, Self::row, window, cx)
    }
}
