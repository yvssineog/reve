use std::f32::consts::FRAC_PI_2;

use gpui_kit::component::input::Copy;
use gpui_kit::component::kbd::Kbd;
use gpui_kit::component::{Icon, oklch};
use gpui_kit::*;

use crate::app::actions::{
    ClearRecent, CloseBinary, CloseWindow, Comment, CopyAddress, CopyDecompilation, GoBack,
    GoForward, GoTo, GoToListing, HOME_CONTEXT, NextPane, OpenBinary, OpenRecent, PreviousPane,
    Quit, RenameFunction, SetVariableType, ShowCommands, ShowReferences, ToggleAppearance,
    ToggleBookmark, ToggleBottom, ToggleFrameStats, ToggleSidebar, UndoChange,
    WORKSPACE_LETTERS_CONTEXT,
};
use crate::app::assets::AppAssets;

/// Keystrokes with the context they work in; hints name the last one.
type Keys = &'static [(&'static str, Option<&'static str>)];

const LETTERS: Option<&str> = Some(WORKSPACE_LETTERS_CONTEXT);

/// Every command once, in the order the palette lists them.
#[rustfmt::skip]
pub const SECTIONS: [Section; 6] = [
    Section { heading: "Navigate", commands: &[
        Command::new(&GoTo, "Go to address or symbol", "magnifying-glass-bold", &[("g", LETTERS)]),
        Command::new(&GoBack, "Go back", "caret-left", &[("secondary-[", None)]),
        Command::new(&GoForward, "Go forward", "caret-right", &[("secondary-]", None)]),
        Command::new(&ShowReferences, "Show references", "arrows-left-right-duotone",
            &[("secondary-shift-f", None), ("x", LETTERS)]),
        Command::new(&GoToListing, "Go to Listing", "cpu-duotone", &[("escape", LETTERS)]),
        Command::new(&NextPane, "Next pane", "caret-right", &[("tab", LETTERS)]),
        Command::new(&PreviousPane, "Previous pane", "caret-left", &[("shift-tab", LETTERS)]),
    ] },
    Section { heading: "Annotate", commands: &[
        Command::new(&RenameFunction, "Rename function or variable", "function-duotone", &[("l", LETTERS)]),
        Command::new(&SetVariableType, "Set type of variable", "brackets-curly-duotone", &[("y", LETTERS)]),
        Command::new(&Comment, "Comment instruction", "cpu-duotone", &[(";", LETTERS)]),
        Command::new(&ToggleBookmark, "Toggle bookmark", "bookmark-simple-duotone", &[("secondary-d", LETTERS)])
            .states("Bookmark instruction", "Remove bookmark"),
    ] },
    Section { heading: "Edit", commands: &[
        Command::new(&UndoChange, "Undo change", "clock-counter-clockwise-duotone", &[("secondary-z", LETTERS)]),
        // The action text fields use, so that the menu item serves both.
        Command::new(&Copy, "Copy", "copy-duotone", &[("secondary-c", LETTERS)]),
        Command::new(&CopyAddress, "Copy address", "copy-duotone", &[]),
        Command::new(&CopyDecompilation, "Copy decompiled function", "copy-duotone", &[]),
    ] },
    Section { heading: "File", commands: &[
        Command::new(&OpenBinary { in_new_window: false }, "Open binary", "folder-simple-duotone",
            &[("secondary-o", None), ("i", Some(HOME_CONTEXT))]),
        Command::new(&OpenBinary { in_new_window: true }, "Open binary in new window", "folder-simple-duotone", &[]),
        Command::new(&OpenRecent, "Open recent", "folder-simple-duotone", &[]),
        Command::new(&ClearRecent, "Clear recent", "folder-simple-duotone", &[]),
        Command::new(&CloseBinary, "Close binary", "sign-out-duotone", &[]),
        Command::new(&CloseWindow, "Close window", "sign-out-duotone", &[("secondary-w", None)]),
    ] },
    Section { heading: "View", commands: &[
        Command::new(&ToggleSidebar, "Toggle Symbol Tree", "panel-closed", &[("secondary-b", None)])
            .states("Show Symbol Tree", "Hide Symbol Tree")
            .drawn("panel-open", |icon, _| icon),
        Command::new(&ToggleBottom, "Toggle bottom panel", "panel-closed", &[("secondary-j", None)])
            .states("Show bottom panel", "Hide bottom panel")
            .drawn("panel-open", |icon, _| icon.rotate(radians(-FRAC_PI_2))),
        Command::new(&ToggleAppearance, "Toggle dark mode", "sun-duotone", &[])
            .states("Switch to dark mode", "Switch to light mode")
            .drawn("moon-duotone", |icon, dark| {
                icon.text_color(if dark { oklch(0.86, 0.15, 88.) } else { oklch(0.56, 0.17, 298.4) })
            }),
        Command::new(&ToggleFrameStats, "Toggle frame stats", "gauge-duotone", &[("secondary-alt-p", None)])
            .states("Show frame stats", "Hide frame stats"),
        Command::new(&ShowCommands, "Show commands", "magnifying-glass", &[("secondary-k", None)]),
    ] },
    Section { heading: "rêve", commands: &[
        Command::new(&Quit, "Quit rêve", "sign-out-duotone", &[("secondary-q", None)]),
    ] },
];

pub struct Section {
    pub heading: &'static str,
    pub commands: &'static [Command],
}

/// An action as the palette, the menus, the tooltips and the hints present it.
#[derive(Clone, Copy)]
pub struct Command {
    action: &'static dyn Action,
    name: &'static str,
    keys: Keys,
    labels: [&'static str; 2],
    glyphs: [&'static str; 2],
    draw: fn(Icon, bool) -> Icon,
}

impl Command {
    const fn new(
        action: &'static dyn Action,
        name: &'static str,
        glyph: &'static str,
        keys: Keys,
    ) -> Self {
        Self {
            action,
            name,
            keys,
            labels: [name; 2],
            glyphs: [glyph; 2],
            draw: |icon, _| icon,
        }
    }

    /// Labels for a command that switches something, while that is off and while it is on.
    const fn states(self, off: &'static str, on: &'static str) -> Self {
        Self {
            labels: [off, on],
            ..self
        }
    }

    /// Another glyph while what the command switches is on, and a finish for both.
    const fn drawn(self, on: &'static str, draw: fn(Icon, bool) -> Icon) -> Self {
        Self {
            glyphs: [self.glyphs[0], on],
            draw,
            ..self
        }
    }

    pub fn action(&self) -> &'static dyn Action {
        self.action
    }

    /// What to call the command where the state it switches is not known.
    pub fn name(&self) -> &'static str {
        self.name
    }

    pub fn label(&self, on: bool) -> &'static str {
        self.labels[usize::from(on)]
    }

    pub fn icon(&self, on: bool, size: Pixels) -> Icon {
        (self.draw)(AppAssets::icon(self.glyphs[usize::from(on)], size), on)
    }

    pub fn key(&self, cx: &App) -> String {
        let (keys, _) = self.keys.last().expect("a hint names a bound command");
        Kbd::format(&Keystroke::parse_with_os(keys, cx.platform_info().os).unwrap())
    }
}

pub fn of(action: &dyn Action) -> &'static Command {
    all()
        .find(|command| command.action.partial_eq(action))
        .unwrap_or_else(|| panic!("{} is not in the command table", action.name()))
}

pub fn bind_keys(cx: &mut App) {
    let mut bindings = Vec::new();
    for command in all() {
        for &(keys, context) in command.keys {
            let action = command.action.boxed_clone();
            let context =
                context.map(|context| KeyBindingContextPredicate::parse(context).unwrap());
            let context = context.map(Into::into);
            bindings.push(KeyBinding::load(keys, action, context, false, None, cx).unwrap());
        }
    }
    cx.bind_keys(bindings);
}

pub fn menu_bar() -> [Menu; 6] {
    // AppKit would run a menu item's bare key even while a text field has focus.
    let safe = |command: &&Command| {
        let first = command.keys.first();
        first.is_none_or(|(keys, _)| keys.starts_with("secondary"))
    };
    let [navigate, annotate, edit, file, view, app] = SECTIONS.map(|section| {
        let items = section.commands.iter().filter(safe);
        Menu::new(section.heading).items(items.map(|command| MenuItem::Action {
            name: command.name.into(),
            action: command.action.boxed_clone(),
            os_action: None,
            checked: false,
            disabled: false,
        }))
    });
    [app, file, edit, navigate, annotate, view]
}

fn all() -> impl Iterator<Item = &'static Command> {
    SECTIONS.into_iter().flat_map(|section| section.commands)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use gpui_kit::{MenuItem, TestAppContext};

    use super::{all, bind_keys, menu_bar, of};
    use crate::app::actions::{GoTo, ToggleBookmark};

    #[gpui::test]
    fn every_keystroke_parses_and_belongs_to_one_command(cx: &mut TestAppContext) {
        cx.update(bind_keys);
        let mut taken = HashSet::new();
        for keystroke in all().flat_map(|command| command.keys) {
            assert!(taken.insert(keystroke), "{keystroke:?} is bound twice");
        }
    }

    #[gpui::test]
    fn hints_name_the_bound_key(cx: &mut TestAppContext) {
        let bookmark = if cfg!(target_os = "macos") {
            "⌘D"
        } else {
            "Ctrl+D"
        };
        cx.read(|cx| {
            assert_eq!(of(&ToggleBookmark).key(cx), bookmark);
            assert_eq!(of(&GoTo).key(cx), "G");
        });
    }

    #[test]
    fn the_menu_bar_leaves_out_commands_on_bare_keys() {
        let names = |menu: gpui_kit::Menu| -> Vec<String> {
            let named = menu.items.into_iter().filter_map(|item| match item {
                MenuItem::Action { name, .. } => Some(name.to_string()),
                _ => None,
            });
            named.collect()
        };
        let [app, _, edit, navigate, ..] = menu_bar().map(names);
        assert_eq!(app, ["Quit rêve"]);
        let copies = ["Copy", "Copy address", "Copy decompiled function"];
        assert_eq!(edit[0], "Undo change");
        assert_eq!(edit[1..], copies);
        assert_eq!(navigate, ["Go back", "Go forward", "Show references"]);
    }
}
