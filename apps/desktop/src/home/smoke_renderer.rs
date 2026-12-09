use std::f32::consts::{FRAC_1_PI, TAU};

use gpui_kit::component::oklch;
use gpui_kit::{Hsla, RenderImage, Rgba};
use image::{Frame, RgbaImage};
use resvg::tiny_skia::{
    self, BlendMode, FillRule, FilterQuality, Pixmap, Shader, SpreadMode, Transform,
};
use resvg::usvg::{self, Node, Paint, Tree};

pub const BRAND_SVG: &str = include_str!("../../../../brand/reve.svg");
pub const VIEW_X: f32 = 12.;
pub const VIEW_Y: f32 = -2.;
pub const VIEW_SIZE: f32 = 1039.;

const DISTORTION: f32 = 0.5;
const GLOW: f32 = 0.8;
const SIZE: f32 = 0.8;
const TEXEL_SIDE: usize = 128;
const DEPTH_SIDE: usize = 512;
const DEPTH_PASSES: usize = 32;

#[derive(Clone, Copy, PartialEq)]
pub struct StillSpec {
    pub side: u32,
    pub background: Hsla,
}

pub struct SmokeRenderer {
    body: tiny_skia::Path,
    line: tiny_skia::Path,
    details: Vec<(tiny_skia::Path, Shader<'static>)>,
    body_tones: SmokeTones,
    field: SmokeField,
    outline: Pixmap,
}

impl SmokeRenderer {
    pub fn new() -> Self {
        let tree =
            Tree::from_str(BRAND_SVG, &usvg::Options::default()).expect("brand/reve.svg parses");
        let details = ["horn-sheen", "belly", "highlight"]
            .map(|id| {
                let mut shader = Self::parse_fill(&tree, id);
                shader.apply_opacity(0.5);
                (Self::parse_path(&tree, id).data().clone(), shader)
            })
            .into();

        let body = Self::parse_path(&tree, "body").data().clone();
        let line = Self::parse_path(&tree, "line").data().clone();
        let field = SmokeField::new(&[&body, &line]);

        let line_tones = SmokeTones {
            clear: Self::parse_flat_rgb(&tree, "line"),
            thin: Self::oklch_rgb(0.55, 0.165, 279.),
            thick: Self::oklch_rgb(0.72, 0.12, 302.),
        };
        let outline = Self::bake_outline(&field, &line_tones);

        Self {
            body_tones: SmokeTones {
                clear: Self::parse_flat_rgb(&tree, "belly"),
                thin: Self::oklch_rgb(0.81, 0.085, 282.),
                thick: Self::oklch_rgb(0.86, 0.06, 318.),
            },
            body,
            line,
            details,
            field,
            outline,
        }
    }

    pub fn smoke(&self, time: f32) -> RenderImage {
        let bgra = self
            .field
            .mixer(time)
            .into_iter()
            .flat_map(|mixer| {
                let [r, g, b] = self.body_tones.at(mixer).map(|c| (c * 255. + 0.5) as u8);
                [b, g, r, 255]
            })
            .collect();
        Self::render_image(TEXEL_SIDE as u32, bgra)
    }

    pub fn still(&self, StillSpec { side, background }: StillSpec) -> RenderImage {
        let mut pixmap = Pixmap::new(side, side).unwrap();
        let Rgba { r, g, b, a } = background.into();
        pixmap.fill(tiny_skia::Color::from_rgba(r, g, b, a).unwrap());
        let scale = side as f32 / VIEW_SIZE;
        let transform = Transform::from_row(scale, 0., 0., scale, -VIEW_X * scale, -VIEW_Y * scale);
        let cut = tiny_skia::Paint {
            blend_mode: BlendMode::Clear,
            ..Self::paint(Shader::SolidColor(tiny_skia::Color::BLACK))
        };
        pixmap.fill_path(&self.body, &cut, FillRule::Winding, transform, None);
        for (detail, shader) in &self.details {
            pixmap.fill_path(
                detail,
                &Self::paint(shader.clone()),
                FillRule::Winding,
                transform,
                None,
            );
        }
        let texel = VIEW_SIZE / TEXEL_SIDE as f32;
        let outline = tiny_skia::Pattern::new(
            self.outline.as_ref(),
            SpreadMode::Pad,
            FilterQuality::Bilinear,
            1.,
            Transform::from_row(texel, 0., 0., texel, VIEW_X, VIEW_Y),
        );
        pixmap.fill_path(
            &self.line,
            &Self::paint(outline),
            FillRule::Winding,
            transform,
            None,
        );
        let bgra = pixmap
            .pixels()
            .iter()
            .flat_map(|pixel| {
                let color = pixel.demultiply();
                [color.blue(), color.green(), color.red(), color.alpha()]
            })
            .collect();
        Self::render_image(side, bgra)
    }

    fn parse_path<'a>(tree: &'a Tree, id: &str) -> &'a usvg::Path {
        match tree.node_by_id(id) {
            Some(Node::Path(path)) => path,
            _ => panic!("brand/reve.svg has no #{id} path"),
        }
    }

    fn parse_fill(tree: &Tree, id: &str) -> Shader<'static> {
        match Self::parse_path(tree, id).fill().map(|fill| fill.paint()) {
            Some(Paint::Color(color)) => Shader::SolidColor(Self::usvg_color(*color, 1.)),
            Some(Paint::LinearGradient(gradient)) => {
                let stops = gradient
                    .stops()
                    .iter()
                    .map(|stop| {
                        let color = Self::usvg_color(stop.color(), stop.opacity().get());
                        tiny_skia::GradientStop::new(stop.offset().get(), color)
                    })
                    .collect();
                tiny_skia::LinearGradient::new(
                    tiny_skia::Point::from_xy(gradient.x1(), gradient.y1()),
                    tiny_skia::Point::from_xy(gradient.x2(), gradient.y2()),
                    stops,
                    SpreadMode::Pad,
                    gradient.transform(),
                )
                .expect("brand/reve.svg gradients have stops")
            }
            _ => panic!("brand/reve.svg #{id} has no flat or linear fill"),
        }
    }

    fn parse_flat_rgb(tree: &Tree, id: &str) -> [f32; 3] {
        match Self::parse_path(tree, id).fill().map(|fill| fill.paint()) {
            Some(Paint::Color(color)) => {
                [color.red, color.green, color.blue].map(|c| c as f32 / 255.)
            }
            _ => panic!("brand/reve.svg #{id} is not a flat color"),
        }
    }

    fn oklch_rgb(l: f32, c: f32, h: f32) -> [f32; 3] {
        let rgb: Rgba = oklch(l, c, h).into();
        [rgb.r, rgb.g, rgb.b]
    }

    fn bake_outline(field: &SmokeField, tones: &SmokeTones) -> Pixmap {
        const TURN: usize = 16;
        let mut average = vec![[0.; 3]; TEXEL_SIDE * TEXEL_SIDE];
        for step in 0..TURN {
            let mixer = field.mixer(TAU * step as f32 / TURN as f32);
            for (sum, mixer) in average.iter_mut().zip(mixer) {
                let color = tones.at(mixer);
                for channel in 0..3 {
                    sum[channel] += color[channel] / TURN as f32;
                }
            }
        }
        let mut outline = Pixmap::new(TEXEL_SIDE as u32, TEXEL_SIDE as u32).unwrap();
        for (pixel, color) in outline.pixels_mut().iter_mut().zip(average) {
            let [r, g, b] = color.map(|c| (c * 255. + 0.5) as u8);
            *pixel = tiny_skia::ColorU8::from_rgba(r, g, b, 255).premultiply();
        }
        outline
    }

    fn render_image(side: u32, bgra: Vec<u8>) -> RenderImage {
        RenderImage::new(vec![Frame::new(
            RgbaImage::from_raw(side, side, bgra).unwrap(),
        )])
    }

    fn paint(shader: Shader) -> tiny_skia::Paint {
        tiny_skia::Paint {
            shader,
            anti_alias: true,
            ..Default::default()
        }
    }

    fn usvg_color(color: usvg::Color, opacity: f32) -> tiny_skia::Color {
        tiny_skia::Color::from_rgba8(
            color.red,
            color.green,
            color.blue,
            (opacity * 255. + 0.5) as u8,
        )
    }
}

struct SmokeField {
    texels: Vec<usize>,
    start: (Vec<f32>, Vec<f32>),
    swirl: Vec<f32>,
}

impl SmokeField {
    fn new(silhouette: &[&tiny_skia::Path]) -> Self {
        let depth = Self::solve_depth(silhouette);
        let inside = Self::rasterize(silhouette, TEXEL_SIDE);
        let texels: Vec<usize> = (0..TEXEL_SIDE * TEXEL_SIDE)
            .filter(|&i| {
                let (x, y) = (i % TEXEL_SIDE, i / TEXEL_SIDE);
                (y.saturating_sub(2)..(y + 3).min(TEXEL_SIDE)).any(|y| {
                    (x.saturating_sub(2)..(x + 3).min(TEXEL_SIDE))
                        .any(|x| inside[y * TEXEL_SIDE + x] > 0)
                })
            })
            .collect();
        let scale = 4. - 3. * SIZE;
        let start = texels
            .iter()
            .map(|&i| {
                let (x, y) = Self::uv(i);
                let (u, v) = (x * scale, y * scale);
                (
                    u,
                    v + DISTORTION * (1. - smoothstep(0.4 * u.hypot(v))) - 0.4 * DISTORTION,
                )
            })
            .unzip();
        let swirl = texels.iter().map(|&i| DISTORTION * depth[i]).collect();
        Self {
            texels,
            start,
            swirl,
        }
    }

    fn mixer(&self, time: f32) -> Vec<f32> {
        let (mut u, mut v) = self.start.clone();
        for i in 1..5 {
            let i = i as f32;
            for ((u, v), swirl) in u.iter_mut().zip(&v).zip(&self.swirl) {
                *u += swirl / i * Self::fast_cos(time + i * 2.9 * v);
            }
            for ((v, u), swirl) in v.iter_mut().zip(&u).zip(&self.swirl) {
                *v += swirl / i * Self::fast_cos(time + i * 1.5 * u);
            }
        }
        let mut mixer = vec![0.; TEXEL_SIDE * TEXEL_SIDE];
        for ((&i, u), v) in self.texels.iter().zip(&u).zip(&v) {
            mixer[i] = 2. * (0.01 + 0.99 * GLOW) * (-1.5 * (u * u + v * v)).exp();
        }
        mixer
    }

    fn solve_depth(silhouette: &[&tiny_skia::Path]) -> Vec<f32> {
        const W: usize = DEPTH_SIDE;
        let inside: Vec<bool> = Self::rasterize(silhouette, W)
            .into_iter()
            .map(|alpha| alpha > 0)
            .collect();
        let interior: Vec<usize> = (0..W * W)
            .filter(|&i| {
                let (x, y) = (i % W, i / W);
                inside[i]
                    && (1..W - 1).contains(&x)
                    && (1..W - 1).contains(&y)
                    && [
                        i - W - 1,
                        i - W,
                        i - W + 1,
                        i - 1,
                        i + 1,
                        i + W - 1,
                        i + W,
                        i + W + 1,
                    ]
                    .iter()
                    .all(|&n| inside[n])
            })
            .collect();
        let mut u = vec![0f32; W * W];
        for _ in 0..DEPTH_PASSES {
            for parity in [0, 1] {
                for &i in &interior {
                    if (i % W + i / W) % 2 != parity {
                        continue;
                    }
                    let around = u[i - 1] + u[i + 1] + u[i - W] + u[i + W];
                    u[i] = 1.9 * (0.01 + around) / 4. - 0.9 * u[i];
                }
            }
        }
        let deepest = interior.iter().map(|&i| u[i]).fold(f32::EPSILON, f32::max);
        let step = W / TEXEL_SIDE;
        let u = &u;
        (0..TEXEL_SIDE * TEXEL_SIDE)
            .map(|i| {
                let (x, y) = (i % TEXEL_SIDE * step, i / TEXEL_SIDE * step);
                let sum: f32 = (y..y + step)
                    .flat_map(|y| (x..x + step).map(move |x| u[y * W + x]))
                    .sum();
                sum / (step * step) as f32 / deepest
            })
            .collect()
    }

    fn rasterize(paths: &[&tiny_skia::Path], side: usize) -> Vec<u8> {
        let mut pixmap = Pixmap::new(side as u32, side as u32).unwrap();
        let scale = side as f32 / VIEW_SIZE;
        let transform = Transform::from_row(scale, 0., 0., scale, -VIEW_X * scale, -VIEW_Y * scale);
        for path in paths {
            pixmap.fill_path(
                path,
                &tiny_skia::Paint::default(),
                FillRule::Winding,
                transform,
                None,
            );
        }
        pixmap.pixels().iter().map(|pixel| pixel.alpha()).collect()
    }

    fn uv(i: usize) -> (f32, f32) {
        let x = (i % TEXEL_SIDE) as f32 + 0.5;
        let y = (i / TEXEL_SIDE) as f32 + 0.5;
        (x / TEXEL_SIDE as f32 - 0.5, 0.5 - y / TEXEL_SIDE as f32)
    }

    /// Parabolic cosine approximation accurate within 0.001 (imperceptible in 8-bit color).
    fn fast_cos(x: f32) -> f32 {
        let mut t = x * FRAC_1_PI / 2.;
        t -= 0.25 + (t + 0.25).floor();
        t *= 16. * (t.abs() - 0.5);
        t + 0.225 * t * (t.abs() - 1.)
    }
}

struct SmokeTones {
    clear: [f32; 3],
    thin: [f32; 3],
    thick: [f32; 3],
}

impl SmokeTones {
    fn at(&self, mixer: f32) -> [f32; 3] {
        let smoke = Self::mix(self.thin, self.thick, smoothstep(mixer - 1.));
        Self::mix(self.clear, smoke, smoothstep(mixer))
    }

    fn mix(a: [f32; 3], b: [f32; 3], t: f32) -> [f32; 3] {
        [0, 1, 2].map(|i| a[i] + (b[i] - a[i]) * t)
    }
}

fn smoothstep(x: f32) -> f32 {
    let x = x.clamp(0., 1.);
    x * x * (3. - 2. * x)
}

#[cfg(test)]
mod tests {
    use gpui_kit::white;

    use super::{DISTORTION, SmokeRenderer, StillSpec, TEXEL_SIDE};

    #[test]
    fn mark_parses_and_depth_peaks_inside() {
        let renderer = SmokeRenderer::new();
        let deepest = renderer.field.swirl.iter().copied().fold(0., f32::max) / DISTORTION;
        assert!((0.9..=1.).contains(&deepest), "depth peaks at {deepest}");
        assert!(renderer.field.texels.len() < TEXEL_SIDE * TEXEL_SIDE / 2);
    }

    #[test]
    fn still_image_covers_box_except_body() {
        let side = 256;
        let image = SmokeRenderer::new().still(StillSpec {
            side,
            background: white(),
        });
        let bgra = image.as_bytes(0).unwrap();
        assert_eq!(bgra[..4], [255; 4]);
        let open = bgra.chunks(4).filter(|pixel| pixel[3] == 0).count();
        let share = open as f32 / (side * side) as f32;
        assert!((0.1..0.5).contains(&share));
    }
}
