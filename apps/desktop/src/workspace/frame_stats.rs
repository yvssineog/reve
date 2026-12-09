use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::time::{Duration, Instant};

use gpui_kit::component::{ActiveTheme as _, h_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::app::theme::ThemeColors;
use crate::workspace::file_menu::TITLE_BAR_HEIGHT;

const FRAME_BUDGET: Duration = Duration::from_micros(8_333);
const SAMPLE_WINDOW: Duration = Duration::from_secs(1);

#[derive(Default)]
struct FrameWindow {
    started: Option<Instant>,
    recent: VecDeque<(Instant, Duration)>,
}

#[derive(Default)]
pub struct FrameStats {
    frames: Rc<RefCell<FrameWindow>>,
}

impl FrameStats {
    pub fn render<V: 'static>(
        &mut self,
        window: &mut Window,
        cx: &mut Context<V>,
    ) -> impl IntoElement + use<V> {
        let now = Instant::now();
        let mut frames = self.frames.borrow_mut();
        frames.started = Some(now);
        while frames
            .recent
            .front()
            .is_some_and(|&(at, _)| now - at >= SAMPLE_WINDOW)
        {
            frames.recent.pop_front();
        }
        let count = frames.recent.len();
        let total: Duration = frames.recent.iter().map(|&(_, took)| took).sum();
        let max = frames.recent.iter().map(|&(_, took)| took).max();
        drop(frames);
        window.request_animation_frame();

        let ms = |took: Duration| format!("{:.1}", took.as_secs_f64() * 1e3);
        let frames = self.frames.clone();
        let theme = cx.theme();
        h_flex()
            .absolute()
            .top_0()
            .right(px(78.))
            .h(TITLE_BAR_HEIGHT)
            .gap_2()
            .whitespace_nowrap()
            .font_family(theme.mono_font_family.clone())
            .text_size(px(11.))
            .text_color(ThemeColors::of(cx).fg_4)
            .map(|hud| match max {
                None => hud.child("idle"),
                Some(max) => hud
                    .child(format!("{count} fps"))
                    .child(format!("{} ms", ms(total / count as u32)))
                    .child(
                        div()
                            .when(max > FRAME_BUDGET, |slowest| {
                                slowest.text_color(theme.warning)
                            })
                            .child(format!("{} max", ms(max))),
                    ),
            })
            .child(canvas(
                |_, _, _| {},
                move |_, _, _, _| {
                    let mut frames = frames.borrow_mut();
                    if let Some(started) = frames.started.take() {
                        frames.recent.push_back((started, started.elapsed()));
                    }
                },
            ))
    }
}
