use gpui_kit::component::ActiveTheme as _;
use gpui_kit::component::input::Copy;
use gpui_kit::*;

use crate::app::actions::{
    OpenRecent, OpenRecentBinary, RemoveRecentBinary, ShowCommands, ShowReferences,
    ToggleAppearance, ToggleBookmark, ToggleBottom, ToggleFrameStats, ToggleSidebar,
};
use crate::app::commands::{self, SECTIONS};
use crate::app::recent::RecentFile;
use crate::dialogs::{PICKER_GLYPH, PickerNote, PickerRow, PickerSection, QuickPicker};
use crate::workspace::binary::BinaryView;

/// Every command that something in the window, or the app itself, handles right now.
pub fn command_sections(
    binary: Option<&Entity<BinaryView>>,
    stats_visible: bool,
    window: &Window,
    cx: &mut App,
) -> Vec<PickerSection> {
    let binary = binary.map(|binary| binary.read(cx));
    let layout = binary.map(BinaryView::layout).unwrap_or_default();
    let doc = binary.map(|binary| binary.document().read(cx));
    let subject = doc.map(|doc| doc.label(doc.subject()));
    let switches: [(&dyn Action, bool); 5] = [
        (&ToggleSidebar, layout.sidebar_open()),
        (&ToggleBottom, layout.bottom_open()),
        (
            &ToggleBookmark,
            doc.is_some_and(|doc| doc.is_bookmarked(doc.address())),
        ),
        (&ToggleAppearance, cx.theme().mode.is_dark()),
        (&ToggleFrameStats, stats_visible),
    ];

    SECTIONS
        .map(|section| {
            let rows = section.commands.iter().filter_map(|command| {
                let action = command.action();
                let handled =
                    window.is_action_available(action, cx) || cx.is_action_available(action);
                // The window itself always offers to copy, even with nothing in it.
                let idle = subject.is_none() && action.partial_eq(&Copy);
                if !handled || idle || action.partial_eq(&ShowCommands) {
                    return None;
                }
                let on = switches
                    .iter()
                    .any(|(switch, on)| *on && switch.partial_eq(action));
                let label = match &subject {
                    Some(subject) if action.partial_eq(&ShowReferences) => {
                        format!("{} to {subject}", command.name())
                    }
                    _ => command.label(on).to_owned(),
                };
                let icon = command.icon(on, PICKER_GLYPH);
                let action = action.boxed_clone();
                Some(QuickPicker::command_row(icon, label, action, window, cx))
            });
            PickerSection {
                heading: section.heading,
                rows: rows.collect(),
            }
        })
        .into()
}

pub fn recent_sections(files: Vec<RecentFile>, window: &Window, cx: &App) -> Vec<PickerSection> {
    let mut current_window = Vec::new();
    let mut new_window = Vec::new();
    let mut unavailable = Vec::new();

    for file in files {
        let name = &file.name;
        let row = |label: String, action: Box<dyn Action>| PickerRow {
            note: PickerNote::Text(file.folder.clone().into()),
            ..QuickPicker::command_row(
                commands::of(&OpenRecent).icon(false, PICKER_GLYPH),
                label,
                action,
                window,
                cx,
            )
        };
        if file.available {
            current_window.push(row(
                format!("Open {name}"),
                Box::new(OpenRecentBinary {
                    path: file.path.clone(),
                    in_new_window: false,
                }),
            ));
            new_window.push(row(
                format!("Open {name} in new window"),
                Box::new(OpenRecentBinary {
                    path: file.path.clone(),
                    in_new_window: true,
                }),
            ));
        } else {
            unavailable.push(row(
                format!("Remove missing {name}"),
                Box::new(RemoveRecentBinary {
                    path: file.path.clone(),
                }),
            ));
        }
    }

    vec![
        PickerSection {
            heading: "Open in this window",
            rows: current_window,
        },
        PickerSection {
            heading: "Open in new window",
            rows: new_window,
        },
        PickerSection {
            heading: "Unavailable",
            rows: unavailable,
        },
    ]
}

#[cfg(test)]
mod tests {
    use gpui_kit::{AppContext as _, Empty, TestAppContext, WindowOptions};

    use super::recent_sections;
    use crate::app::recent::RecentFile;
    use crate::dialogs::PickerNote;

    #[gpui::test]
    fn recent_rows_keep_the_folder_out_of_the_label(cx: &mut TestAppContext) {
        let (window, _) = cx
            .update(|cx| {
                gpui_kit::init(cx);
                gpui_kit::open_window(WindowOptions::default(), cx, |_, cx| cx.new(|_| Empty))
            })
            .unwrap();
        let file = |name: &str, available| RecentFile {
            path: format!("/opt/samples/{name}").into(),
            name: name.into(),
            folder: "/opt/samples".into(),
            available,
        };

        let rows: Vec<_> = cx
            .update_window(window, |_, window, cx| {
                let files = vec![file("a.out", true), file("gone", false)];
                recent_sections(files, window, cx)
            })
            .unwrap()
            .into_iter()
            .flat_map(|section| section.rows)
            .map(|row| match row.note {
                PickerNote::Text(note) => (row.label.to_string(), note.to_string()),
                _ => panic!("a recent row notes its folder"),
            })
            .collect();

        let folder = || "/opt/samples".to_owned();
        assert_eq!(
            rows,
            [
                ("Open a.out".to_owned(), folder()),
                ("Open a.out in new window".to_owned(), folder()),
                ("Remove missing gone".to_owned(), folder()),
            ]
        );
    }
}
