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
        GoToListing,
        NextPane,
        PreviousPane,
        RenameFunction,
        SetVariableType,
        UndoChange,
        Comment,
        ToggleBookmark,
        CopyAddress,
        CopyDecompilation,
        ShowReferences,
        ShowCommands
    ]
);

#[derive(Clone, Debug, PartialEq, Action)]
#[action(namespace = reve, no_json)]
pub struct OpenBinary {
    pub in_new_window: bool,
}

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
