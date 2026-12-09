use gpui_kit::component::{ActiveTheme as _, Theme, ThemeRegistry, h_flex, oklch};
use gpui_kit::*;

pub struct ThemeColors {
    pub fg: Hsla,
    pub fg_3: Hsla,
    pub fg_4: Hsla,
    pub hairline: Hsla,
    pub cursor: Hsla,
    pub hover: Hsla,
    pub mnemonic: Hsla,
    pub symbol: Hsla,
    pub string: Hsla,
    pub number: Hsla,
    pub comment: Hsla,
    pub external: Hsla,
}

impl ThemeColors {
    pub fn install(cx: &mut App) {
        ThemeRegistry::global_mut(cx)
            .load_themes_from_str(include_str!("../../assets/theme.json"))
            .unwrap();
        Theme::global_mut(cx).dark_theme = ThemeRegistry::global(cx).themes()["rêve Dark"].clone();
        Theme::sync_system_appearance(None, cx);
    }

    pub fn of(cx: &App) -> Self {
        let dark = cx.theme().mode.is_dark();
        let (ink, steps) = if dark {
            (white(), [0.9, 0.46, 0.3, 0.07])
        } else {
            (black(), [0.85, 0.55, 0.38, 0.08])
        };
        let hue = |on_dark, on_light, chroma, hue| {
            oklch(if dark { on_dark } else { on_light }, chroma, hue)
        };
        let fg = ink.opacity(steps[0]);
        Self {
            fg,
            fg_3: ink.opacity(steps[1]),
            fg_4: ink.opacity(steps[2]),
            hairline: ink.opacity(steps[3]),
            cursor: oklch(0.682, 0.178, 246.6).opacity(0.2),
            hover: fg.opacity(0.04),
            mnemonic: hue(0.768, 0.55, 0.121, 254.1),
            symbol: hue(0.784, 0.56, 0.127, 298.4),
            string: hue(0.794, 0.535, 0.15, 149.),
            number: hue(0.802, 0.545, 0.108, 224.6),
            comment: hue(0.826, 0.55, 0.098, 86.3),
            external: hue(0.805, 0.555, 0.13, 60.),
        }
    }

    pub fn function_name(&self, name: &str) -> Hsla {
        if name.starts_with("FUN_") {
            self.fg_3
        } else {
            self.symbol
        }
    }
}

pub fn key_badge(key: impl IntoElement, cx: &App) -> Div {
    let ink = cx.theme().foreground;
    h_flex()
        .h(px(18.))
        .min_w(px(18.))
        .px_1()
        .justify_center()
        .rounded(px(5.))
        .bg(ink.opacity(0.08))
        .text_size(px(11.))
        .text_color(ink.opacity(0.64))
        .child(key)
}
