use gpui_kit::component::ActiveTheme as _;
use gpui_kit::*;

use crate::app::actions::{
    CloseBinary, CloseWindow, GoBack, GoForward, GoTo, OpenBinary, OpenBinaryInNewWindow,
    OpenRecent, OpenRecentBinary, Quit, RemoveRecentBinary, RenameFunction, ShowReferences,
    ToggleAppearance, ToggleBookmark, ToggleBottom, ToggleFrameStats, ToggleSidebar,
};
use crate::app::assets::AppAssets;
use crate::app::recent::{RecentFile, RecentStore};
use crate::dialogs::{PICKER_GLYPH, PickerSection, QuickPicker};
use crate::panes::listing::Comment;
use crate::state::Document;
use crate::workspace::header::HeaderBar;

pub struct CommandContext<'a> {
    pub document: Option<&'a Entity<Document>>,
    pub header: &'a Entity<HeaderBar>,
    pub has_open_binary: bool,
    pub stats_visible: bool,
}

pub struct CommandRegistry;

impl CommandRegistry {
    pub fn workspace_sections(
        ctx: &CommandContext<'_>,
        window: &Window,
        cx: &App,
    ) -> Vec<PickerSection> {
        let ink = cx.theme().foreground.opacity(0.64);
        let glyph = |name| AppAssets::icon(name, PICKER_GLYPH).text_color(ink);
        let command =
            |icon, label, action| QuickPicker::command_row(icon, label, action, window, cx);

        let (mut navigate, mut annotate, mut view, mut files, mut reve) =
            (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());

        files.extend([
            command(
                glyph("folder-simple-duotone"),
                "Open binary",
                Box::new(OpenBinary),
            ),
            command(
                glyph("folder-simple-duotone"),
                "Open binary in new window",
                Box::new(OpenBinaryInNewWindow),
            ),
        ]);
        if !cx.global::<RecentStore>().entries().is_empty() {
            files.push(command(
                glyph("folder-simple-duotone"),
                "Open recent",
                Box::new(OpenRecent),
            ));
        }

        if ctx.has_open_binary {
            files.push(command(
                glyph("sign-out-duotone"),
                "Close binary",
                Box::new(CloseBinary),
            ));
            if let Some(document) = ctx.document {
                let doc = document.read(cx);
                navigate = vec![
                    command(
                        glyph("magnifying-glass"),
                        "Go to address or symbol",
                        Box::new(GoTo),
                    ),
                    command(glyph("caret-left"), "Go back", Box::new(GoBack)),
                    command(glyph("caret-right"), "Go forward", Box::new(GoForward)),
                    QuickPicker::command_row(
                        glyph("arrows-left-right-duotone"),
                        format!("Show references to {}", doc.label(doc.subject())),
                        Box::new(ShowReferences),
                        window,
                        cx,
                    ),
                ];
                annotate.extend([
                    command(
                        glyph("function-duotone"),
                        "Rename function",
                        Box::new(RenameFunction),
                    ),
                    command(
                        glyph("cpu-duotone"),
                        "Comment instruction",
                        Box::new(Comment),
                    ),
                    command(
                        glyph("bookmark-simple-duotone"),
                        if doc.is_bookmarked(doc.address()) {
                            "Remove bookmark"
                        } else {
                            "Bookmark instruction"
                        },
                        Box::new(ToggleBookmark),
                    ),
                ]);
            }
            let header = ctx.header.read(cx);
            view.extend([
                command(
                    HeaderBar::sidebar_glyph(header.is_sidebar_open(), PICKER_GLYPH)
                        .text_color(ink),
                    HeaderBar::sidebar_label(header.is_sidebar_open()),
                    Box::new(ToggleSidebar),
                ),
                command(
                    HeaderBar::bottom_glyph(header.is_bottom_open(), PICKER_GLYPH).text_color(ink),
                    HeaderBar::bottom_label(header.is_bottom_open()),
                    Box::new(ToggleBottom),
                ),
            ]);
        }

        let dark = cx.theme().mode.is_dark();
        let stats = if ctx.stats_visible {
            "Hide frame stats"
        } else {
            "Show frame stats"
        };
        view.extend([
            command(
                HeaderBar::appearance_glyph(dark, PICKER_GLYPH),
                HeaderBar::appearance_label(dark),
                Box::new(ToggleAppearance),
            ),
            command(glyph("gauge-duotone"), stats, Box::new(ToggleFrameStats)),
        ]);
        reve.extend([
            command(glyph("sign-out-duotone"), "Quit rêve", Box::new(Quit)),
            command(
                glyph("sign-out-duotone"),
                "Close window",
                Box::new(CloseWindow),
            ),
        ]);

        vec![
            PickerSection {
                heading: "Navigate",
                rows: navigate,
            },
            PickerSection {
                heading: "Annotate",
                rows: annotate,
            },
            PickerSection {
                heading: "Files",
                rows: files,
            },
            PickerSection {
                heading: "View",
                rows: view,
            },
            PickerSection {
                heading: "rêve",
                rows: reve,
            },
        ]
    }

    pub fn recent_sections(
        files: Vec<RecentFile>,
        window: &Window,
        cx: &App,
    ) -> Vec<PickerSection> {
        let ink = cx.theme().foreground.opacity(0.64);
        let glyph = |name| AppAssets::icon(name, PICKER_GLYPH).text_color(ink);
        let mut current_window = Vec::new();
        let mut new_window = Vec::new();
        let mut unavailable = Vec::new();

        for file in files {
            let parent = file
                .path
                .parent()
                .map(|path| path.display().to_string())
                .unwrap_or_default();
            let label = format!("{} — {}", file.name, parent);
            if file.available {
                current_window.push(QuickPicker::command_row(
                    glyph("folder-simple-duotone"),
                    format!("Open {label}"),
                    Box::new(OpenRecentBinary {
                        path: file.path.clone(),
                        in_new_window: false,
                    }),
                    window,
                    cx,
                ));
                new_window.push(QuickPicker::command_row(
                    glyph("folder-simple-duotone"),
                    format!("Open {label} in New Window"),
                    Box::new(OpenRecentBinary {
                        path: file.path,
                        in_new_window: true,
                    }),
                    window,
                    cx,
                ));
            } else {
                unavailable.push(QuickPicker::command_row(
                    glyph("folder-simple-duotone"),
                    format!("Remove missing {label}"),
                    Box::new(RemoveRecentBinary { path: file.path }),
                    window,
                    cx,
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
}
