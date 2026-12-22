use gpui_kit::component::ActiveTheme as _;
use gpui_kit::component::button::{Button, ButtonCustomVariant, ButtonVariants as _};
use gpui_kit::component::menu::{DropdownMenu as _, PopupMenu};
use gpui_kit::*;

use crate::app::actions::{
    ClearRecent, CloseBinary, CloseWindow, OpenBinary, OpenRecent, OpenRecentBinary,
    RemoveRecentBinary,
};
use crate::app::commands;
use crate::app::recent::{RecentFile, RecentStore};

pub const TITLE_BAR_HEIGHT: Pixels = px(42.);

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
            for in_new_window in [false, true] {
                menu = item(menu, &OpenBinary { in_new_window });
            }

            let open_recent = commands::of(&OpenRecent).name();
            if cx.global::<RecentStore>().entries().is_empty() {
                menu = menu
                    .separator()
                    .menu_with_disabled(open_recent, Box::new(OpenRecent), true);
            } else {
                menu =
                    menu.separator()
                        .submenu(open_recent, window, cx, |mut recent, window, cx| {
                            for file in cx.global::<RecentStore>().entries() {
                                let RecentFile {
                                    path,
                                    name,
                                    folder,
                                    available,
                                } = file;
                                recent =
                                    recent.submenu(name, window, cx, move |mut file_menu, _, _| {
                                        file_menu = file_menu.label(folder.clone());
                                        if available {
                                            file_menu = file_menu
                                                .separator()
                                                .menu(
                                                    "Open in this window",
                                                    Box::new(OpenRecentBinary {
                                                        path: path.clone(),
                                                        in_new_window: false,
                                                    }),
                                                )
                                                .menu(
                                                    "Open in new window",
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
                                            "Remove from recent",
                                            Box::new(RemoveRecentBinary { path: path.clone() }),
                                        )
                                    });
                            }
                            item(recent.separator(), &ClearRecent)
                        });
            }

            item(item(menu.separator(), &CloseBinary), &CloseWindow)
        })
}

fn item(menu: PopupMenu, action: &dyn Action) -> PopupMenu {
    menu.menu(commands::of(action).name(), action.boxed_clone())
}
