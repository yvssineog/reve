use std::cell::Cell;
use std::rc::Rc;

use gpui_kit::base::actions::{Cancel, Confirm, SelectDown, SelectUp};
use gpui_kit::component::dialog::DialogEntrance;
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::kbd::Kbd;
use gpui_kit::component::{ActiveTheme as _, Icon, StyledExt as _, WindowExt as _, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::app::assets::AppAssets;
use crate::app::theme::{ThemeColors, key_badge};

const CONTEXT: &str = "CommandMenu";
pub const PICKER_GLYPH: Pixels = px(16.);
const NOTE_SHARE: f32 = 0.6;

pub type PickAction = Rc<dyn Fn(&mut Window, &mut App)>;
type SearchFn = Box<dyn Fn(&str, &App) -> Vec<PickerSection>>;

pub struct PickerSection {
    pub heading: &'static str,
    pub rows: Vec<PickerRow>,
}

#[derive(Clone)]
pub struct PickerRow {
    pub icon: Icon,
    pub label: SharedString,
    pub note: PickerNote,
    pub pick: PickAction,
}

#[derive(Clone)]
pub enum PickerNote {
    None,
    Text(SharedString),
    Key(Box<Kbd>),
}

pub struct QuickPicker {
    query: Entity<InputState>,
    search: SearchFn,
    sections: Vec<PickerSection>,
    selected: usize,
    empty: &'static str,
    font: SharedString,
    _query: Subscription,
}

impl QuickPicker {
    pub fn init(cx: &mut App) {
        cx.bind_keys([
            KeyBinding::new("up", SelectUp, Some(CONTEXT)),
            KeyBinding::new("down", SelectDown, Some(CONTEXT)),
            KeyBinding::new("enter", Confirm { secondary: false }, Some(CONTEXT)),
            KeyBinding::new("escape", Cancel, Some(CONTEXT)),
        ]);
    }

    pub fn open(
        placeholder: &'static str,
        empty: &'static str,
        font: SharedString,
        search: impl Fn(&str, &App) -> Vec<PickerSection> + 'static,
        window: &mut Window,
        cx: &mut App,
    ) {
        let query = cx.new(|cx| InputState::new(window, cx).placeholder(placeholder));
        let picker = cx.new(|cx| {
            let changes = cx.subscribe(&query, |picker: &mut QuickPicker, _, event, cx| {
                if matches!(event, InputEvent::Change) {
                    picker.refresh(cx);
                }
            });
            let mut picker = QuickPicker {
                query: query.clone(),
                search: Box::new(search),
                sections: Vec::new(),
                selected: 0,
                empty,
                font,
                _query: changes,
            };
            picker.refresh(cx);
            picker
        });
        let opening = Cell::new(true);
        window.open_dialog(cx, move |dialog, window, cx| {
            if opening.replace(false) {
                query.update(cx, |query, cx| query.focus(window, cx));
            }
            dialog
                .w(px(600.))
                .margin_top(px(72.))
                .p_0()
                .min_h_0()
                .rounded(px(12.))
                .close_button(false)
                .entrance(DialogEntrance::None)
                .child(picker.clone())
        });
    }

    pub fn open_commands(sections: Vec<PickerSection>, window: &mut Window, cx: &mut App) {
        let font = cx.theme().font_family.clone();
        Self::open(
            "Search commands",
            "No command by that name",
            font,
            move |query, _| Self::filter_sections(&sections, query),
            window,
            cx,
        );
    }

    pub fn command_row(
        icon: Icon,
        label: impl Into<SharedString>,
        action: Box<dyn Action>,
        window: &Window,
        cx: &App,
    ) -> PickerRow {
        let key = window
            .focused(cx)
            .and_then(|focused| Kbd::binding_for_action_in(action.as_ref(), &focused, window));
        PickerRow {
            icon,
            label: label.into(),
            note: key.map_or(PickerNote::None, |key| PickerNote::Key(Box::new(key))),
            pick: Rc::new(move |window, cx| window.dispatch_action(action.boxed_clone(), cx)),
        }
    }

    fn refresh(&mut self, cx: &mut Context<Self>) {
        let query = self.query.read(cx).value();
        let mut sections = (self.search)(query.trim(), cx);
        sections.retain(|section| !section.rows.is_empty());
        self.sections = sections;
        self.selected = 0;
        cx.notify();
    }

    fn rows(&self) -> impl Iterator<Item = &PickerRow> {
        self.sections.iter().flat_map(|section| &section.rows)
    }

    fn select(&mut self, ix: usize, cx: &mut Context<Self>) {
        if ix < self.rows().count() && self.selected != ix {
            self.selected = ix;
            cx.notify();
        }
    }

    fn step(&mut self, delta: isize, cx: &mut Context<Self>) {
        let len = self.rows().count() as isize;
        if len > 0 {
            self.select(
                (self.selected as isize + delta).rem_euclid(len) as usize,
                cx,
            );
        }
    }

    fn pick(&mut self, ix: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(pick) = self.rows().nth(ix).map(|row| row.pick.clone()) else {
            return;
        };
        window.close_dialog(cx);
        pick(window, cx);
    }

    fn cancel(&mut self, _: &Cancel, window: &mut Window, cx: &mut Context<Self>) {
        if self.query.read(cx).value().is_empty() {
            cx.propagate();
            return;
        }
        // Programmatic set_value does not emit InputEvent::Change.
        self.query
            .update(cx, |query, cx| query.set_value("", window, cx));
        self.refresh(cx);
    }

    fn render_row(
        &self,
        row: &PickerRow,
        ix: usize,
        colors: &ThemeColors,
        cx: &Context<Self>,
    ) -> Stateful<Div> {
        let ink = cx.theme().foreground;
        let note = match &row.note {
            PickerNote::None => None,
            PickerNote::Text(text) => Some(
                div()
                    .flex_none()
                    .max_w(relative(NOTE_SHARE))
                    .truncate()
                    .text_size(px(12.))
                    .text_color(colors.fg_3)
                    .child(text.clone()),
            ),
            PickerNote::Key(key) => Some(key_badge(key.as_ref().clone().appearance(false), cx)),
        };
        h_flex()
            .id(ix)
            .h(px(32.))
            .px(px(10.))
            .gap(px(10.))
            .rounded(px(6.))
            .font_family(self.font.clone())
            .text_size(px(13.))
            .text_color(colors.fg)
            .when(ix == self.selected, |el| el.bg(ink.opacity(0.08)))
            .on_mouse_move(cx.listener(move |picker, _, _, cx| picker.select(ix, cx)))
            .on_click(cx.listener(move |picker, _, window, cx| picker.pick(ix, window, cx)))
            .child(div().text_color(ink.opacity(0.64)).child(row.icon.clone()))
            .child(div().flex_1().min_w_0().truncate().child(row.label.clone()))
            .children(note)
    }

    fn render_heading(title: &'static str, colors: &ThemeColors) -> Div {
        h_flex()
            .h(px(28.))
            .px(px(10.))
            .pb(px(6.))
            .items_end()
            .text_size(px(12.))
            .font_medium()
            .text_color(colors.fg_3)
            .child(title)
    }

    fn filter_sections(sections: &[PickerSection], query: &str) -> Vec<PickerSection> {
        let query = query.to_lowercase();
        sections
            .iter()
            .map(|section| PickerSection {
                heading: section.heading,
                rows: section
                    .rows
                    .iter()
                    .filter(|row| {
                        let noted = match &row.note {
                            PickerNote::Text(note) => note.to_lowercase().contains(&query),
                            PickerNote::None | PickerNote::Key(_) => false,
                        };
                        noted || row.label.to_lowercase().contains(&query)
                    })
                    .cloned()
                    .collect(),
            })
            .collect()
    }
}

impl Render for QuickPicker {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let colors = ThemeColors::of(cx);
        let mut list = v_flex().p(px(6.));
        let mut ix = 0;
        for section in &self.sections {
            list = list.child(Self::render_heading(section.heading, &colors));
            for row in &section.rows {
                list = list.child(self.render_row(row, ix, &colors, cx));
                ix += 1;
            }
        }

        let typed = !self.query.read(cx).value().trim().is_empty();
        let body = if ix > 0 {
            Some(list)
        } else if typed {
            Some(
                v_flex()
                    .py(px(20.))
                    .text_center()
                    .text_size(px(13.))
                    .text_color(colors.fg_3)
                    .child(self.empty),
            )
        } else {
            None
        };

        v_flex()
            .key_context(CONTEXT)
            .on_action(cx.listener(|picker, _: &SelectUp, _, cx| picker.step(-1, cx)))
            .on_action(cx.listener(|picker, _: &SelectDown, _, cx| picker.step(1, cx)))
            .on_action(cx.listener(|picker, _: &Confirm, window, cx| {
                picker.pick(picker.selected, window, cx)
            }))
            .on_action(cx.listener(Self::cancel))
            .child(
                h_flex()
                    .h(px(44.))
                    .px(px(16.))
                    .gap(px(10.))
                    .child(
                        AppAssets::icon("magnifying-glass", PICKER_GLYPH).text_color(colors.fg_3),
                    )
                    .child(
                        div().flex_1().min_w_0().child(
                            Input::new(&self.query)
                                .appearance(false)
                                .p_0()
                                .text_size(px(14.)),
                        ),
                    )
                    .child(key_badge("Esc", cx)),
            )
            .children(body.map(|body| body.border_t_1().border_color(colors.hairline)))
    }
}

#[cfg(test)]
mod tests {
    use std::rc::Rc;

    use super::{PICKER_GLYPH, PickerNote, PickerRow, PickerSection, QuickPicker};
    use crate::app::assets::AppAssets;

    #[test]
    fn rows_filter_by_label_or_text_note() {
        let row = |label: &'static str, note| PickerRow {
            icon: AppAssets::icon("cpu-duotone", PICKER_GLYPH),
            label: label.into(),
            note,
            pick: Rc::new(|_, _| {}),
        };
        let sections = [PickerSection {
            heading: "Files",
            rows: vec![
                row("Open a.out", PickerNote::Text("/opt/Samples".into())),
                row("Open b.elf", PickerNote::None),
            ],
        }];
        let found = |query| -> Vec<_> {
            QuickPicker::filter_sections(&sections, query)
                .into_iter()
                .flat_map(|section| section.rows)
                .map(|row| row.label)
                .collect()
        };
        assert_eq!(found("samples"), ["Open a.out"]);
        assert_eq!(found("B.ELF"), ["Open b.elf"]);
        assert_eq!(found("open"), ["Open a.out", "Open b.elf"]);
    }
}
