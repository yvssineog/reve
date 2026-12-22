use std::path::PathBuf;

use gpui_kit::component::{Root, Theme, TitleBar};
use gpui_kit::http_client::Url;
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

/// Opens files handed to the app from outside. They never replace a binary that is already open.
pub fn open_files(cx: &mut App, paths: Vec<PathBuf>) {
    if paths.is_empty() {
        return;
    }
    let idle = cx
        .active_window()
        .into_iter()
        .chain(cx.windows())
        .find_map(|window| {
            let root = window.downcast::<Root>()?.read(cx).ok()?;
            let view = root.view().clone().downcast::<WorkspaceView>().ok()?;
            view.read(cx).is_idle().then_some((window, view))
        });
    let opened = idle
        .map_or_else(|| open(cx, None), Ok)
        .and_then(|(window, view)| {
            window.update(cx, |_, window, cx| {
                view.update(cx, |view, cx| view.open_files(&paths, window, cx));
            })
        });
    if let Err(error) = opened {
        eprintln!("Could not open a window: {error}");
    }
}

pub fn file_paths(urls: &[String]) -> Vec<PathBuf> {
    urls.iter()
        .filter_map(|url| Url::parse(url).ok()?.to_file_path().ok())
        .collect()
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

#[cfg(test)]
mod tests {
    use gpui_kit::http_client::Url;

    use super::file_paths;

    #[test]
    fn open_events_name_files_by_url() {
        let path = std::env::temp_dir().join("my tools").join("rêve");
        let url = Url::from_file_path(&path).unwrap().to_string();
        assert!(url.ends_with("my%20tools/r%C3%AAve"), "{url}");
        assert_eq!(file_paths(&[url, "https://example.com/a".into()]), [path]);
    }
}
