use gpui_kit::component::ActiveTheme as _;
use gpui_kit::component::button::{Button, ButtonCustomVariant, ButtonVariants as _};
use gpui_kit::component::menu::DropdownMenu as _;
use gpui_kit::*;

use crate::app::actions::{
    ClearRecent, CloseBinary, CloseWindow, OpenBinary, OpenBinaryInNewWindow, OpenRecent,
    OpenRecentBinary, RemoveRecentBinary,
};
use crate::app::recent::RecentStore;

pub const TITLE_BAR_HEIGHT: Pixels = px(42.);

pub struct FileMenu;

impl FileMenu {
    pub fn left_inset() -> Pixels {
        if cfg!(target_os = "macos") {
            px(78.)
        } else {
            px(0.)
        }
    }

    pub fn button(cx: &App) -> impl IntoElement {
        let ink = cx.theme().foreground;
        Button::new("file-menu")
            .custom(
                ButtonCustomVariant::new(cx)
                    .foreground(ink.opacity(0.64))
                    .hover(ink.opacity(0.08))
                    .active(ink.opacity(0.12)),
            )
            .h_7()
            .px_2()
            .rounded(px(6.))
            .text_size(px(12.5))
            .child("File")
            .dropdown_menu(move |mut menu, window, cx| {
                menu = menu
                    .menu("Open…", Box::new(OpenBinary))
                    .menu("Open in New Window…", Box::new(OpenBinaryInNewWindow));

                let files = cx.global::<RecentStore>().entries();
                if files.is_empty() {
                    menu = menu.separator().menu_with_disabled(
                        "Open Recent",
                        Box::new(OpenRecent),
                        true,
                    );
                } else {
                    menu = menu.separator().submenu(
                        "Open Recent",
                        window,
                        cx,
                        |mut recent, window, cx| {
                            for file in cx.global::<RecentStore>().entries() {
                                let path = file.path;
                                let name = format!(
                                    "{} — {}",
                                    file.name,
                                    path.parent()
                                        .map(|parent| parent.display().to_string())
                                        .unwrap_or_default()
                                );
                                let available = file.available;
                                recent =
                                    recent.submenu(name, window, cx, move |mut file_menu, _, _| {
                                        if available {
                                            file_menu = file_menu
                                                .menu(
                                                    "Open in This Window",
                                                    Box::new(OpenRecentBinary {
                                                        path: path.clone(),
                                                        in_new_window: false,
                                                    }),
                                                )
                                                .menu(
                                                    "Open in New Window",
                                                    Box::new(OpenRecentBinary {
                                                        path: path.clone(),
                                                        in_new_window: true,
                                                    }),
                                                )
                                                .separator();
                                        } else {
                                            file_menu =
                                                file_menu.label("File is missing").separator();
                                        }
                                        file_menu.menu(
                                            "Remove from Recent",
                                            Box::new(RemoveRecentBinary { path: path.clone() }),
                                        )
                                    });
                            }
                            recent
                                .separator()
                                .menu("Clear Recent", Box::new(ClearRecent))
                        },
                    );
                }

                menu.separator()
                    .menu("Close Binary", Box::new(CloseBinary))
                    .menu("Close Window", Box::new(CloseWindow))
            })
    }
}
