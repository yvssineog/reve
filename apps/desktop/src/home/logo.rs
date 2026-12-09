use std::sync::Arc;
use std::time::{Duration, Instant};

use gpui_kit::component::ActiveTheme as _;
use gpui_kit::*;

use crate::home::smoke_renderer::{SmokeRenderer, StillSpec};

const SPEED: f32 = 0.22;
const FRAME_INTERVAL: Duration = Duration::from_millis(33);
const REVEAL_SECS: f32 = 1.2;
const RESIZE_SETTLE: Duration = Duration::from_millis(150);

pub struct AnimatedLogo {
    renderer: Option<Arc<SmokeRenderer>>,
    started: Instant,
    smoke: Option<Arc<RenderImage>>,
    next_smoke: Option<RenderImage>,
    tick: Option<Task<()>>,
    still: Option<(StillSpec, Arc<RenderImage>)>,
    drawing: Option<(StillSpec, Task<()>)>,
    revealed: Option<Instant>,
}

impl AnimatedLogo {
    pub fn new(cx: &mut Context<Self>) -> Self {
        let parse = cx.background_spawn(async { SmokeRenderer::new() });
        cx.spawn(async move |this, cx| {
            let renderer = Arc::new(parse.await);
            this.update(cx, |logo, cx| {
                logo.renderer = Some(renderer);
                cx.notify();
            })
            .ok();
        })
        .detach();
        cx.on_release(|logo, cx| {
            let still = logo.still.take().map(|(_, image)| image);
            for image in [logo.smoke.take(), still].into_iter().flatten() {
                cx.drop_image(image, None);
            }
        })
        .detach();
        Self {
            renderer: None,
            started: Instant::now(),
            smoke: None,
            next_smoke: None,
            tick: None,
            still: None,
            drawing: None,
            revealed: None,
        }
    }

    fn schedule_frame(&mut self, cx: &mut Context<Self>) {
        let Some(renderer) = self.renderer.clone() else {
            return;
        };
        let reduced = cx.reduce_motion();
        if self.tick.is_some() || (reduced && self.smoke.is_some()) {
            return;
        }
        let due = Instant::now() + FRAME_INTERVAL;
        let time = if reduced {
            0.
        } else {
            (due - self.started).as_secs_f32() * SPEED
        };
        self.tick = Some(cx.spawn(async move |this, cx| {
            let executor = cx.background_executor().clone();
            let smoke = executor.spawn(async move { renderer.smoke(time) }).await;
            executor
                .timer(due.saturating_duration_since(Instant::now()))
                .await;
            this.update(cx, |logo, cx| {
                logo.next_smoke = Some(smoke);
                logo.tick = None;
                cx.notify();
            })
            .ok();
        }));
    }

    fn schedule_still(&mut self, spec: StillSpec, cx: &mut Context<Self>) {
        let Some(renderer) = self.renderer.clone() else {
            return;
        };
        if self.still.as_ref().is_some_and(|(drawn, _)| *drawn == spec) {
            self.drawing = None;
            return;
        }
        if self
            .drawing
            .as_ref()
            .is_some_and(|(drawing, _)| *drawing == spec)
        {
            return;
        }
        let settle = if self.still.is_some() {
            RESIZE_SETTLE
        } else {
            Duration::ZERO
        };
        let task = cx.spawn(async move |this, cx| {
            let executor = cx.background_executor().clone();
            executor.timer(settle).await;
            let image = executor.spawn(async move { renderer.still(spec) }).await;
            this.update(cx, |logo, cx| {
                logo.drawing = None;
                if let Some((_, old)) = logo.still.replace((spec, Arc::new(image))) {
                    cx.drop_image(old, None);
                }
                cx.notify();
            })
            .ok();
        });
        self.drawing = Some((spec, task));
    }
}

impl Render for AnimatedLogo {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let retired = self
            .next_smoke
            .take()
            .and_then(|next| self.smoke.replace(Arc::new(next)));
        self.schedule_frame(cx);

        let scale = window.scale_factor();
        let viewport = window.viewport_size();
        let short = f32::from(viewport.width).min(f32::from(viewport.height));
        let pixels = ((short * 0.56).clamp(240., 560.) * scale).round();
        let background = cx.theme().background;
        self.schedule_still(
            StillSpec {
                side: pixels as u32,
                background,
            },
            cx,
        );

        let layers = self
            .smoke
            .clone()
            .zip(self.still.as_ref().map(|(_, image)| image.clone()));
        if layers.is_some() && self.revealed.is_none() {
            self.revealed = Some(Instant::now());
        }
        let reveal = match self.revealed {
            Some(at) if !cx.reduce_motion() => {
                ease_out_quint()((at.elapsed().as_secs_f32() / REVEAL_SECS).min(1.))
            }
            _ => 1.,
        };

        canvas(
            |_, _, _| {},
            move |bounds, _, window, _| {
                if let Some((smoke, still)) = layers {
                    for image in [smoke, still] {
                        window
                            .paint_image(bounds, bounds, Corners::default(), image, 0, false)
                            .ok();
                    }
                    // Fade via a background veil so the cutout still sprite stays opaque.
                    if reveal < 1. {
                        window.paint_quad(fill(bounds, background.opacity(1. - reveal)));
                    }
                }
                // Drop the previous frame after painting the replacement to avoid atlas churn.
                if let Some(old) = retired {
                    window.drop_image(old).ok();
                }
            },
        )
        .size(px(pixels / scale))
    }
}
