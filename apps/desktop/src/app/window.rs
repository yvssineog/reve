use std::path::PathBuf;

use gpui_kit::component::{Theme, TitleBar};
use gpui_kit::*;

use crate::workspace::WorkspaceView;

pub fn open(
    cx: &mut App,
    initial_binary: Option<PathBuf>,
) -> gpui_kit::Result<(AnyWindowHandle, Entity<WorkspaceView>)> {
    gpui_kit::open_window(options(cx), cx, |window, cx| {
        window.set_window_title("rêve");
        window
            .observe_window_appearance(|window, cx| Theme::sync_system_appearance(Some(window), cx))
            .detach();
        cx.new(|cx| WorkspaceView::new(window, cx, initial_binary))
    })
}

fn options(cx: &App) -> WindowOptions {
    WindowOptions {
        window_bounds: Some(WindowBounds::centered(None, size(px(1440.), px(900.)), cx)),
        window_min_size: Some(size(px(1024.), px(600.))),
        titlebar: Some(TitlebarOptions {
            traffic_light_position: Some(point(px(16.), px(15.))),
            ..TitleBar::title_bar_options()
        }),
        ..TitleBar::window_options()
    }
}
