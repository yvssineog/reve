use gpui_kit::*;
use reve_model::{Address, Decompilation};

use crate::app::theme::ThemeColors;
use crate::panes::table::{Cell, Column, Row, Table};
use crate::state::{Document, DocumentEvent, InView};

pub struct FunctionsPane {
    document: Entity<Document>,
    current: Address,
    table: Table,
    _events: Subscription,
}

impl FunctionsPane {
    pub fn new(document: Entity<Document>, cx: &mut Context<Self>) -> Self {
        let this = Self {
            current: document.read(cx).function().entry,
            table: Table::new(document.clone(), cx),
            _events: cx.subscribe(&document, Self::on_document_event),
            document,
        };
        this.scroll_to_current(ScrollStrategy::Center, cx);
        this
    }

    fn on_document_event(
        &mut self,
        document: Entity<Document>,
        event: &DocumentEvent,
        cx: &mut Context<Self>,
    ) {
        match event {
            DocumentEvent::CursorMoved(_) => {
                let entry = document.read(cx).function().entry;
                if entry == self.current {
                    return;
                }
                self.current = entry;
                self.scroll_to_current(ScrollStrategy::Nearest, cx);
            }
            DocumentEvent::FunctionsRenamed | DocumentEvent::DecompilationsFilled => {}
            DocumentEvent::AnnotationsChanged | DocumentEvent::HistoryChanged => return,
        }
        cx.notify();
    }

    fn current_row(&self, doc: &Document) -> Option<usize> {
        let functions = &doc.program().functions;
        functions
            .binary_search_by_key(&self.current, |function| function.entry)
            .ok()
    }

    fn scroll_to_current(&self, strategy: ScrollStrategy, cx: &App) {
        if let Some(ix) = self.current_row(self.document.read(cx)) {
            self.table.scroll().scroll_to_item(ix, strategy);
        }
    }

    fn share_view(&self, cx: &mut Context<Self>) {
        self.document.update(cx, |doc, _| {
            let functions = &doc.program().functions;
            let shown = &functions[self.table.visible_rows(functions.len())];
            let entries = shown.iter().map(|function| function.entry);
            doc.set_in_view(InView::ByName, entries.collect());
        });
    }

    fn row(&self, ix: usize, doc: &Document, colors: &ThemeColors) -> Row {
        let function = &doc.program().functions[ix];
        let signature = match &function.decompilation {
            Some(Decompilation::Succeeded { signature, .. }) => signature.clone(),
            Some(Decompilation::Failed(_)) | None => String::new(),
        };
        Row {
            cells: [
                Cell::new(function.name.clone(), colors.function_name(&function.name)),
                Cell::new(doc.hex(function.entry), colors.fg_3),
                Cell::new(signature, colors.fg),
                Cell::new(function.size.to_string(), colors.fg_3),
            ],
            to: Some(function.entry),
        }
    }
}

impl Focusable for FunctionsPane {
    fn focus_handle(&self, cx: &App) -> FocusHandle {
        self.table.focus_handle(cx)
    }
}

impl Render for FunctionsPane {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.share_view(cx);
        let doc = self.document.read(cx);
        let columns = [
            Column::new("Name", px(220.)),
            Column::chars("Location", doc.digits()),
            Column::new("Signature", None),
            Column::new("Size", px(48.)).right(),
        ];
        let count = doc.program().functions.len();
        self.table
            .render(columns, count, self.current_row(doc), Self::row, window, cx)
    }
}

#[cfg(test)]
mod tests {
    use gpui_kit::component::scroll::Scrollbar;
    use gpui_kit::{
        AppContext as _, Modifiers, ScrollStrategy, TestAppContext, VisualTestContext,
        WindowOptions,
    };
    use reve_model::Address;

    use super::FunctionsPane;
    use crate::state::testing;

    #[gpui::test]
    fn the_table_opens_on_and_follows_the_cursors_function(cx: &mut TestAppContext) {
        let mut program = testing::demo_program();
        program.start = Some(Address(0x1010));
        let document = testing::open(cx, program);
        let pane = cx.update(|cx| cx.new(|cx| FunctionsPane::new(document.clone(), cx)));
        let pending = |cx: &TestAppContext| {
            cx.read(|cx| {
                let pane = pane.read(cx);
                let to = pane.table.scroll().0.borrow().deferred_scroll_to_item;
                (pane.current, to.map(|to| (to.item_index, to.strategy)))
            })
        };
        let opened = (Address(0x1010), Some((1, ScrollStrategy::Center)));
        assert_eq!(pending(cx), opened, "opens on the cursor's function");

        document.update(cx, |doc, cx| doc.move_to(Address(0x1014), cx));
        assert_eq!(pending(cx), opened);

        document.update(cx, |doc, cx| doc.go_to(Address(0x1004), cx));
        let moved = (Address(0x1000), Some((0, ScrollStrategy::Nearest)));
        assert_eq!(pending(cx), moved);
    }

    #[gpui::test]
    fn cells_stand_under_their_headings_and_clear_of_the_scrollbar(cx: &mut TestAppContext) {
        let document = testing::open(cx, testing::demo_program());
        let (window, _) = cx
            .update(|cx| {
                gpui_kit::init(cx);
                gpui_kit::open_window(WindowOptions::default(), cx, |_, cx| {
                    cx.new(|cx| FunctionsPane::new(document.clone(), cx))
                })
            })
            .unwrap();
        let mut window = VisualTestContext::from_window(window, cx);
        window.run_until_parked();

        for (heading, cell) in [
            ("Name", "Name 1"),
            ("Location", "Location 1"),
            ("Signature", "Signature 1"),
            ("Size", "Size 1"),
        ] {
            let heading = window.debug_bounds(heading).unwrap();
            let cell = window.debug_bounds(cell).unwrap();
            assert_eq!(heading.left(), cell.left());
            assert_eq!(heading.right(), cell.right());
        }
        let last = window.debug_bounds("Size 1").unwrap();
        let edge = window.update(|window, _| window.viewport_size().width);
        assert!(last.right() <= edge - Scrollbar::width());

        window.simulate_click(last.center(), Modifiers::none());
        assert_eq!(cx.read(|cx| document.read(cx).address()), Address(0x1010));
    }
}
