use gpui_kit::component::WindowExt as _;
use gpui_kit::component::notification::Notification;
use gpui_kit::*;

/// Tells the user that something failed. Repeats of a message that is still showing replace it.
pub fn failure(message: impl Into<SharedString>, window: &mut Window, cx: &mut App) {
    let message = message.into();
    // Deferred so a failure met while the window is still being built has a root to show in.
    window.defer(cx, move |window, cx| {
        let notice = Notification::error(message.clone()).id1::<Notification>(message);
        window.push_notification(notice, cx);
    });
}

#[cfg(test)]
pub fn shown(cx: &mut TestAppContext, window: AnyWindowHandle) -> usize {
    cx.run_until_parked();
    cx.update_window(window, |_, window, cx| window.notifications(cx).len())
        .unwrap()
}

#[cfg(test)]
mod tests {
    use gpui_kit::{AppContext as _, Empty, TestAppContext, WindowOptions};

    use super::{failure, shown};

    #[gpui::test]
    fn a_repeated_failure_replaces_its_notice(cx: &mut TestAppContext) {
        let (window, _) = cx
            .update(|cx| {
                gpui_kit::init(cx);
                gpui_kit::open_window(WindowOptions::default(), cx, |_, cx| cx.new(|_| Empty))
            })
            .unwrap();
        assert_eq!(shown(cx, window), 0);

        cx.update_window(window, |_, window, cx| {
            failure("An edit is already in progress.", window, cx);
            failure("An edit is already in progress.", window, cx);
            failure("Decompiler not found.", window, cx);
        })
        .unwrap();
        assert_eq!(shown(cx, window), 2);
    }
}
