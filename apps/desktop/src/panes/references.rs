use gpui_kit::*;
use reve_model::{Address, Reference, Site};

use crate::app::actions::ShowReferences;
use crate::app::commands;
use crate::app::theme::ThemeColors;
use crate::panes;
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
            DocumentEvent::AnnotationsChanged | DocumentEvent::DecompilationsFilled => {}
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
        let len = doc
            .at(target)
            .map_or(0, |(_, instruction)| u64::from(instruction.size));
        let references = &doc.program().references;
        self.rows = references.to_unit(target, len).copied().collect();
        self.rows.sort();
        self.target = Some(target);
        self.table.scroll().scroll_to_item(0, ScrollStrategy::Top);
        cx.notify();
    }

    pub fn detail(&self, cx: &App) -> Option<SharedString> {
        let target = self.target?;
        Some(format!("to {}", self.document.read(cx).label(target)).into())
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
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let Some(target) = self.target else {
            let key = commands::of(&ShowReferences).key(cx);
            let hint = "lists the references to what the cursor points at.";
            return panes::note(format!("No references shown. {key} {hint}"), cx);
        };
        let Some(last) = self.rows.last() else {
            let target = self.document.read(cx).label(target);
            return panes::note(format!("No references to {target}"), cx);
        };
        let cursor = Site::Memory(self.document.read(cx).address());
        let selected = self.rows.iter().position(|row| row.from == cursor);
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
            .render(columns, self.rows.len(), selected, Self::row, cx)
    }
}
