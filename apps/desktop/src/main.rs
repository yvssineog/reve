mod app;
mod dialogs;
mod home;
mod panes;
#[cfg(all(test, target_os = "macos"))]
mod screenshots;
mod state;
mod workspace;

use gpui_kit::component::{ActiveTheme as _, Theme};
use gpui_kit::*;

use crate::app::actions::{Quit, ToggleAppearance};
use crate::app::assets::AppAssets;
use crate::app::commands;
use crate::app::recent::RecentStore;
use crate::app::theme::ThemeColors;
use crate::app::window;
use crate::dialogs::QuickPicker;
use crate::panes::listing::ListingPane;

fn main() {
    gpui_kit::application().with_assets(AppAssets).run(|cx| {
        gpui_kit::init(cx);
        ListingPane::init(cx);
        QuickPicker::init(cx);
        cx.set_global(RecentStore::load(RecentStore::settings_path()));

        ThemeColors::install(cx);
        commands::bind_keys(cx);

        cx.on_action(|_: &Quit, cx| cx.quit());
        cx.set_menus(commands::menu_bar());

        cx.on_action(|_: &ToggleAppearance, cx| {
            let next = if cx.theme().mode.is_dark() {
                WindowAppearance::Light
            } else {
                WindowAppearance::Dark
            };
            cx.set_window_appearance(Some(next));
            Theme::change(next, None, cx);
        });

        cx.on_window_closed(|cx, _| {
            if cx.windows().is_empty() {
                cx.quit();
            }
        })
        .detach();

        window::open(cx, None).expect("failed to open window");

        #[cfg(target_os = "macos")]
        app::macos::set_dock_icon();

        cx.activate(true);
    });
}
