use std::path::PathBuf;

use gpui_kit::*;
use reve_model::Address;

pub const WORKSPACE_CONTEXT: &str = "Workspace";
pub const WORKSPACE_LETTERS_CONTEXT: &str = "Workspace && !Input";
pub const HOME_CONTEXT: &str = "Home";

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
pub struct OpenRecentBinary {
    pub path: PathBuf,
    pub in_new_window: bool,
}

#[derive(Clone, Debug, PartialEq, Action)]
#[action(namespace = reve, no_json)]
pub struct RemoveRecentBinary {
    pub path: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Action)]
#[action(namespace = reve, no_json)]
pub struct ShowReferencesTo {
    pub to: Address,
}

pub fn bind_keys(cx: &mut App) {
    cx.bind_keys([
        shortcut("secondary-q", Quit, cx),
        shortcut("secondary-o", OpenBinary, cx),
        shortcut("secondary-w", CloseWindow, cx),
        shortcut("secondary-b", ToggleSidebar, cx),
        shortcut("secondary-j", ToggleBottom, cx),
        shortcut("secondary-alt-p", ToggleFrameStats, cx),
        shortcut("secondary-[", GoBack, cx),
        shortcut("secondary-]", GoForward, cx),
        shortcut("secondary-k", ShowCommands, cx),
        shortcut("secondary-shift-f", ShowReferences, cx),
        KeyBinding::load(
            "secondary-d",
            Box::new(ToggleBookmark),
            Some(
                KeyBindingContextPredicate::parse(WORKSPACE_LETTERS_CONTEXT)
                    .unwrap()
                    .into(),
            ),
            false,
            None,
            cx,
        )
        .unwrap(),
        KeyBinding::new("i", OpenBinary, Some(HOME_CONTEXT)),
        KeyBinding::new("g", GoTo, Some(WORKSPACE_LETTERS_CONTEXT)),
        KeyBinding::new("l", RenameFunction, Some(WORKSPACE_LETTERS_CONTEXT)),
        KeyBinding::new("x", ShowReferences, Some(WORKSPACE_LETTERS_CONTEXT)),
    ]);
}

fn shortcut(keys: &str, action: impl Action, cx: &App) -> KeyBinding {
    KeyBinding::load(keys, Box::new(action), None, false, None, cx).unwrap()
}
