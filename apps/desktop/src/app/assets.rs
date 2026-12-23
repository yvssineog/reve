use std::borrow::Cow;

use gpui_kit::assets::Assets;
use gpui_kit::component::{Icon, Sizable as _};
use gpui_kit::*;

macro_rules! icons {
    ($($name:literal),+) => {
        &[$((
            concat!("icons/", $name, ".svg"),
            include_bytes!(concat!("../../assets/icons/", $name, ".svg")) as &[u8],
        )),+]
    };
}

const ICONS: &[(&str, &[u8])] = icons![
    "caret-left",
    "caret-right",
    "caret-down",
    "magnifying-glass",
    "magnifying-glass-bold",
    "folder-simple-duotone",
    "tree-structure-duotone",
    "cpu-duotone",
    "brackets-curly-duotone",
    "function-duotone",
    "sign-in-duotone",
    "sun-duotone",
    "moon-duotone",
    "gauge-duotone",
    "sign-out-duotone",
    "panel-open",
    "panel-closed",
    "bookmark-simple-duotone",
    "copy-duotone",
    "arrows-left-right-duotone",
    "quotes-duotone",
    "clock-counter-clockwise-duotone"
];

pub struct AppAssets;

impl AppAssets {
    pub fn icon(name: &str, size: Pixels) -> Icon {
        Icon::empty()
            .path(format!("icons/{name}.svg"))
            .with_size(size)
    }
}

impl AssetSource for AppAssets {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        match ICONS.iter().find(|(name, _)| *name == path) {
            Some((_, svg)) => Ok(Some(Cow::Borrowed(svg))),
            None => Assets.load(path),
        }
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        let mut paths = Assets.list(path)?;
        paths.extend(ICONS.iter().map(|(name, _)| SharedString::from(*name)));
        Ok(paths)
    }
}
