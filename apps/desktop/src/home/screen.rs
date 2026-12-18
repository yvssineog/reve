use std::path::Path;
use std::time::Duration;

use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::component::spinner::Spinner;
use gpui_kit::component::{ActiveTheme as _, Sizable as _, TitleBar, h_flex, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::*;

use crate::app::actions::{OpenBinary, OpenRecentBinary};
use crate::app::assets::AppAssets;
use crate::app::recent::{self, RecentFile};
use crate::app::theme::{ThemeColors, key_badge};
use crate::home::AnimatedLogo;
use crate::workspace::file_menu::{FileMenu, TITLE_BAR_HEIGHT};

pub struct HomeScreen;

impl HomeScreen {
    pub fn render(
        logo: Entity<AnimatedLogo>,
        recent_files: Vec<RecentFile>,
        window: &Window,
        cx: &App,
    ) -> Div {
        let recent_height = px(320.).min(Self::body_height(window) * 0.34);
        let width = px(520.).min(window.viewport_size().width - px(64.));
        let mut content = v_flex()
            .w(width)
            .max_w_full()
            .items_center()
            .gap(px(8.))
            .child(logo)
            .child(Self::open_hint(cx));
        if !recent_files.is_empty() {
            content = content.child(Self::recent_list(recent_files, width, recent_height, cx));
        }
        Self::frame(content, window, cx)
    }

    pub fn analyzing(binary: &Path, window: &Window, cx: &App) -> Div {
        let colors = ThemeColors::of(cx);
        let status = h_flex()
            .gap_2()
            .text_size(px(12.5))
            .text_color(colors.fg_3)
            .child(Spinner::new().with_size(px(14.)).color(colors.fg_3))
            .child(format!("Analyzing {}…", recent::file_name(binary)));
        Self::frame(status, window, cx)
    }

    pub fn failed(binary: &Path, why: SharedString, window: &Window, cx: &App) -> Div {
        let colors = ThemeColors::of(cx);
        let retry = OpenRecentBinary {
            path: binary.to_owned(),
            in_new_window: false,
        };
        let content = v_flex()
            .w(px(520.).min(window.viewport_size().width - px(64.)))
            .items_center()
            .gap_2()
            .text_center()
            .child(
                div()
                    .text_size(px(15.))
                    .text_color(colors.fg)
                    .child(format!("Could not analyze {}", recent::file_name(binary))),
            )
            .child(
                div()
                    .text_size(px(12.5))
                    .text_color(cx.theme().danger)
                    .child(why),
            )
            .child(
                h_flex()
                    .pt_3()
                    .gap_2()
                    .child(
                        Button::new("retry")
                            .primary()
                            .small()
                            .label("Retry")
                            .on_click(move |_, window, cx| {
                                window.dispatch_action(retry.boxed_clone(), cx)
                            }),
                    )
                    .child(
                        Button::new("open-another")
                            .ghost()
                            .small()
                            .label("Open another binary")
                            .on_click(|_, window, cx| {
                                window.dispatch_action(OpenBinary.boxed_clone(), cx)
                            }),
                    ),
            );
        Self::frame(content, window, cx)
    }

    fn frame(content: impl IntoElement, window: &Window, cx: &App) -> Div {
        let theme = cx.theme();
        v_flex()
            .size_full()
            .relative()
            .bg(theme.background)
            .child(
                TitleBar::new()
                    .h(TITLE_BAR_HEIGHT)
                    .bg(theme.background)
                    .border_color(transparent_black())
                    .child(
                        h_flex()
                            .ml(FileMenu::left_inset())
                            .px_1p5()
                            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                            .child(FileMenu::button(cx)),
                    ),
            )
            .child(
                div().flex_1().min_h_0().overflow_y_scrollbar().child(
                    v_flex()
                        .w_full()
                        .min_h(Self::body_height(window))
                        .items_center()
                        .justify_center()
                        .py(px(20.))
                        .child(content),
                ),
            )
    }

    fn body_height(window: &Window) -> Pixels {
        (window.viewport_size().height - TITLE_BAR_HEIGHT).max(px(0.))
    }

    fn recent_list(
        files: Vec<RecentFile>,
        width: Pixels,
        max_height: Pixels,
        cx: &App,
    ) -> impl IntoElement {
        let colors = ThemeColors::of(cx);
        let mut rows = v_flex().gap(px(2.));
        for file in files {
            rows = rows.child(Self::recent_row(file, &colors));
        }

        div()
            .w(width)
            .max_h(max_height)
            .overflow_y_scrollbar()
            .border_t_1()
            .border_color(colors.hairline)
            .pt_1()
            .child(rows)
    }

    fn recent_row(file: RecentFile, colors: &ThemeColors) -> AnyElement {
        let identity = file.path.to_string_lossy().into_owned();
        let name = div()
            .min_w_0()
            .truncate()
            .text_size(px(13.))
            .text_color(colors.fg)
            .child(file.name.clone());
        let subtitle = div()
            .min_w_0()
            .truncate()
            .text_size(px(11.))
            .text_color(colors.fg_3)
            .child(if file.available {
                file.folder.clone()
            } else {
                "File missing".to_owned()
            });
        let details = v_flex()
            .flex_1()
            .min_w_0()
            .gap(px(1.))
            .child(name)
            .child(subtitle);
        let details = if file.available {
            let action = OpenRecentBinary {
                path: file.path.clone(),
                in_new_window: false,
            };
            details
                .id(format!("recent-open-{identity}"))
                .cursor_pointer()
                .on_click(move |_, window, cx| window.dispatch_action(action.boxed_clone(), cx))
                .into_any_element()
        } else {
            details.into_any_element()
        };

        h_flex()
            .id(identity)
            .w_full()
            .h(px(42.))
            .px_2()
            .gap_2()
            .items_center()
            .rounded(px(6.))
            .hover({
                let hover = colors.hover;
                move |row| row.bg(hover)
            })
            .child(AppAssets::icon("folder-simple-duotone", px(16.)).text_color(colors.fg_3))
            .child(details)
            .into_any_element()
    }

    fn open_hint(cx: &App) -> impl IntoElement {
        let colors = ThemeColors::of(cx);
        h_flex()
            .id("import")
            .gap(px(7.))
            .px_2()
            .py_1()
            .text_size(px(12.5))
            .text_color(colors.fg_3)
            .cursor_pointer()
            .hover(|hint| hint.text_color(colors.fg))
            .child("Open binary")
            .child(key_badge("I", cx).font_family(cx.theme().mono_font_family.clone()))
            .on_click(|_, window, cx| window.dispatch_action(OpenBinary.boxed_clone(), cx))
            .with_animation(
                "import-hint",
                Animation::new(Duration::from_millis(1200)).with_easing(ease_out_quint()),
                |hint, reveal| hint.opacity(reveal),
            )
    }
}
