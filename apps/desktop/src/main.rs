mod commands;
mod empty;
mod ghidra;
mod go_to;
mod header;
mod hud;
mod hybrid;
mod logo;
mod menu;
mod palette;
mod panes;
mod recent;
mod rename;
mod reve;
mod window;

use std::borrow::Cow;
use std::path::PathBuf;

use gpui_kit::assets::Assets;
use gpui_kit::component::{ActiveTheme as _, Icon, Sizable as _, Theme, ThemeRegistry};
use gpui_kit::*;
use reve_model::Address;

use recent::RecentStore;

// Icons bundled into the binary: Phosphor (MIT), the set the Electron build uses,
// plus the panel toggle glyphs.
macro_rules! icons {
    ($($name:literal),+) => {
        &[$((
            concat!("icons/", $name, ".svg"),
            include_bytes!(concat!("../assets/icons/", $name, ".svg")) as &[u8],
        )),+]
    };
}
const ICONS: &[(&str, &[u8])] = icons![
    "caret-left",
    "caret-right",
    "caret-down",
    "magnifying-glass",
    "magnifying-glass-bold",
    "folder-simple-duotone",
    "tree-structure-duotone",
    "cpu-duotone",
    "brackets-curly-duotone",
    "function-duotone",
    "sign-in-duotone",
    "sun-duotone",
    "moon-duotone",
    "gauge-duotone",
    "sign-out-duotone",
    "panel-open",
    "panel-closed",
    "bookmark-simple-duotone",
    "arrows-left-right-duotone"
];

// gpui-kit's default assets plus our icons.
struct AppAssets;

impl AssetSource for AppAssets {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        match ICONS.iter().find(|(name, _)| *name == path) {
            Some((_, svg)) => Ok(Some(Cow::Borrowed(svg))),
            None => Assets.load(path),
        }
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        let mut paths = Assets.list(path)?;
        paths.extend(ICONS.iter().map(|(name, _)| SharedString::from(*name)));
        Ok(paths)
    }
}

// A bundled icon at `size`.
fn icon(name: &str, size: Pixels) -> Icon {
    Icon::empty()
        .path(format!("icons/{name}.svg"))
        .with_size(size)
}

// Commands that keyboard shortcuts, buttons and menus can trigger.
actions!(
    reve,
    [
        Quit,
        OpenBinary,
        OpenBinaryInNewWindow,
        OpenRecent,
        ClearRecent,
        CloseBinary,
        CloseWindow,
        ToggleSidebar,
        ToggleBottom,
        ToggleAppearance,
        ToggleFrameStats,
        GoTo,
        GoBack,
        GoForward,
        RenameFunction,
        ToggleBookmark,
        ShowReferences,
        ShowCommands
    ]
);

#[derive(Clone, Debug, PartialEq, Action)]
#[action(namespace = reve, no_json)]
struct OpenRecentBinary {
    path: PathBuf,
    in_new_window: bool,
}

#[derive(Clone, Debug, PartialEq, Action)]
#[action(namespace = reve, no_json)]
struct RemoveRecentBinary {
    path: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Action)]
#[action(namespace = reve, no_json)]
struct ShowReferencesTo {
    to: Address,
}

// The open workspace's key context. Its one-letter shortcuts stop at dialogs over it, so
// typing in them still types.
const WORKSPACE: &str = "Workspace";
// The same, while no field in it has the keyboard, so typing in one types.
const LETTERS: &str = "Workspace && !Input";

// A shortcut; "secondary" means Cmd on macOS and Ctrl elsewhere.
fn key(keys: &str, action: impl Action, cx: &App) -> KeyBinding {
    KeyBinding::load(keys, Box::new(action), None, false, None, cx).unwrap()
}

fn bind_keys(cx: &mut App) {
    let keys = [
        key("secondary-q", Quit, cx),
        key("secondary-o", OpenBinary, cx),
        key("secondary-w", CloseWindow, cx),
        key("secondary-b", ToggleSidebar, cx),
        key("secondary-j", ToggleBottom, cx),
        key("secondary-alt-p", ToggleFrameStats, cx),
        key("secondary-[", GoBack, cx),
        key("secondary-]", GoForward, cx),
        key("secondary-k", ShowCommands, cx),
        key("secondary-shift-f", ShowReferences, cx),
        KeyBinding::load(
            "secondary-d",
            Box::new(ToggleBookmark),
            Some(KeyBindingContextPredicate::parse(LETTERS).unwrap().into()),
            false,
            None,
            cx,
        )
        .unwrap(),
        KeyBinding::new("i", OpenBinary, Some(empty::CONTEXT)),
        KeyBinding::new("g", GoTo, Some(LETTERS)),
        KeyBinding::new("l", RenameFunction, Some(LETTERS)),
        KeyBinding::new("x", ShowReferences, Some(LETTERS)),
    ];
    cx.bind_keys(keys);
}

fn main() {
    gpui_kit::application().with_assets(AppAssets).run(|cx| {
        // Set up gpui-kit (theme, components). Must run first.
        gpui_kit::init(cx);
        panes::listing::init(cx);
        menu::init(cx);
        cx.set_global(RecentStore::load(recent::settings_path()));

        // Dark is warm greys from oklch(0.203 0.0032 17.4) up, not the kit's near-black.
        ThemeRegistry::global_mut(cx)
            .load_themes_from_str(include_str!("../assets/theme.json"))
            .unwrap();
        Theme::global_mut(cx).dark_theme = ThemeRegistry::global(cx).themes()["rêve Dark"].clone();

        // Start in the system's light or dark mode.
        Theme::sync_system_appearance(None, cx);

        bind_keys(cx);

        // Quit from the shortcut or the app menu.
        cx.on_action(|_: &Quit, cx| cx.quit());
        // The custom title bar has its own visible File menu. Keep Quit in the native app menu.
        cx.set_menus([Menu::new("rêve").items([MenuItem::action("Quit rêve", Quit)])]);

        // Flips light/dark. On macOS this also re-themes the native parts, like the
        // traffic lights and menus, and stops following the system until relaunch.
        cx.on_action(|_: &ToggleAppearance, cx| {
            let next = if cx.theme().mode.is_dark() {
                WindowAppearance::Light
            } else {
                WindowAppearance::Dark
            };
            cx.set_window_appearance(Some(next));
            Theme::change(next, None, cx);
        });

        // Also quit when the last window is closed.
        cx.on_window_closed(|cx, _| {
            if cx.windows().is_empty() {
                cx.quit();
            }
        })
        .detach();

        // Open the first window through the same entry point secondary windows use.
        window::open(cx, None).expect("failed to open window");

        #[cfg(target_os = "macos")]
        logo::set_dock_icon();

        // Bring the app to the front.
        cx.activate(true);
    });
}
