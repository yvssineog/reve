use gpui_kit::*;
use reve_model::{Address, Reference, Site};

use crate::app::actions::ShowReferences;
use crate::app::commands;
use crate::app::theme::ThemeColors;
use crate::panes::table::{Cell, Column, Row, Table};
use crate::state::{Document, DocumentEvent, format};

const LOCATION_HEADING: &str = "From Location";

pub struct ReferencesPane {
    document: Entity<Document>,
    target: Option<Address>,
    rows: Vec<Reference>,
    table: Table,
    _events: Subscription,
}

impl ReferencesPane {
    pub fn new(document: Entity<Document>, cx: &mut Context<Self>) -> Self {
        let events = cx.subscribe(&document, |_, _, event, cx| match event {
            DocumentEvent::CursorMoved(_) | DocumentEvent::FunctionsRenamed => cx.notify(),
            DocumentEvent::AnnotationsChanged
            | DocumentEvent::DecompilationsFilled
            | DocumentEvent::HistoryChanged => {}
        });
        Self {
            target: None,
            rows: Vec::new(),
            table: Table::new(document.clone(), cx),
            _events: events,
            document,
        }
    }

    pub fn show(&mut self, target: Address, cx: &mut Context<Self>) {
        let doc = self.document.read(cx);
        let len = match doc.program().string_at(target) {
            Some(string) => string.text.len() as u64,
            None => doc.at(target).map_or(0, |(_, code)| u64::from(code.size)),
        };
        let references = &doc.program().references;
        self.rows = references.to_unit(target, len).copied().collect();
        self.rows.sort();
        self.target = Some(target);
        // An entry point is a row that leads nowhere.
        let leads =
            |row: &Reference| matches!(row.from, Site::Memory(from) if doc.at(from).is_some());
        let first = self
            .cursor_row(doc)
            .or_else(|| self.rows.iter().position(leads));
        self.table.pick(first.unwrap_or(0), cx);
        let scroll = self.table.scroll();
        scroll.scroll_to_item(first.unwrap_or(0), ScrollStrategy::Center);
        cx.notify();
    }

    #[cfg(test)]
    pub fn count(&self) -> usize {
        self.rows.len()
    }

    pub fn detail(&self, cx: &App) -> Option<SharedString> {
        let target = self.target?;
        Some(format!("to {}", self.document.read(cx).label(target)).into())
    }

    fn cursor_row(&self, doc: &Document) -> Option<usize> {
        let cursor = Site::Memory(doc.address());
        self.rows.iter().position(|row| row.from == cursor)
    }

    fn row(&self, ix: usize, doc: &Document, colors: &ThemeColors) -> Row {
        let reference = self.rows[ix];
        let code = match reference.from {
            Site::Memory(from) => doc.at(from),
            Site::EntryPoint => None,
        };
        let (function, code_unit) = match code {
            Some((function, instruction)) => (
                function.name.as_str(),
                Cell::new(doc.code_text(instruction), colors.fg)
                    .lead(instruction.mnemonic.len(), colors.mnemonic),
            ),
            None => ("", Cell::new("", colors.fg)),
        };
        Row {
            cells: [
                Cell::new(format::site_text(reference.from), colors.fg_3),
                Cell::new(function.to_owned(), colors.function_name(function)),
                code_unit,
                Cell::new(reference.kind.name(), colors.fg_3),
            ],
            to: code.map(|(_, instruction)| instruction.address),
        }
    }
}

impl Focusable for ReferencesPane {
    fn focus_handle(&self, cx: &App) -> FocusHandle {
        self.table.focus_handle(cx)
    }
}

impl Render for ReferencesPane {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let Some(target) = self.target else {
            let key = commands::of(&ShowReferences).key(cx);
            let hint = "lists the references to what the cursor points at.";
            let note = format!("No references shown. {key} {hint}");
            return self.table.note(note, cx);
        };
        let Some(last) = self.rows.last() else {
            let target = self.document.read(cx).label(target);
            return self.table.note(format!("No references to {target}"), cx);
        };
        let cursor_row = self.cursor_row(self.document.read(cx));
        // Rows are sorted by location, so the last one is the widest.
        let widest = format::site_text(last.from).len();
        let widest = widest.max(LOCATION_HEADING.len());
        let columns = [
            Column::chars(LOCATION_HEADING, widest),
            Column::new("Function", px(220.)),
            Column::new("Code Unit", px(280.)),
            Column::new("Ref Type", None),
        ];
        self.table
            .render(columns, self.rows.len(), cursor_row, Self::row, window, cx)
    }
}
