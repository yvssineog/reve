//! Renders the real app to PNG files without opening a window:
//! `REVE_SHOTS=<dir> REVE_BINARY=<elf> cargo test -p reve-desktop screenshots -- --ignored`

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ::gpui::HeadlessAppContext;
use gpui_kit::component::Theme;
use gpui_kit::*;

use crate::app::assets::AppAssets;
use crate::app::commands::bind_keys;
use crate::app::recent::RecentStore;
use crate::app::theme::ThemeColors;
use crate::dialogs::QuickPicker;
use crate::panes;
use crate::workspace::WorkspaceView;

struct Studio {
    cx: HeadlessAppContext,
    window: AnyWindowHandle,
    out: PathBuf,
}

impl Studio {
    fn open(binary: Option<PathBuf>, size: Size<Pixels>, dark: bool, out: &Path) -> Self {
        let text = Arc::new(gpui_apple::AppleTextSystem::new());
        let mut cx = HeadlessAppContext::with_platform(text, Arc::new(AppAssets), || {
            gpui_platform::current_headless_renderer()
        });
        cx.allow_parking();
        let settings = std::env::temp_dir().join("reve-screenshots-recent.json");
        cx.update(|cx| {
            gpui_kit::init(cx);
            panes::init(cx);
            QuickPicker::init(cx);
            cx.set_global(RecentStore::load(Some(settings)));
            ThemeColors::install(cx);
            bind_keys(cx);
            let look = if dark {
                WindowAppearance::Dark
            } else {
                WindowAppearance::Light
            };
            Theme::change(look, None, cx);
        });
        let window = cx
            .update(|cx| {
                let options = WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(Bounds {
                        origin: point(px(0.), px(0.)),
                        size,
                    })),
                    focus: true,
                    show: false,
                    ..Default::default()
                };
                gpui_kit::open_window(options, cx, |window, cx| {
                    cx.new(|cx| WorkspaceView::new(window, cx, binary))
                })
            })
            .unwrap()
            .0;
        Self {
            cx,
            window,
            out: out.to_owned(),
        }
    }

    fn settle(&mut self, rounds: usize) {
        for _ in 0..rounds {
            self.cx.run_until_parked();
            self.cx.advance_clock(Duration::from_millis(100));
            std::thread::sleep(Duration::from_millis(10));
        }
        self.cx.run_until_parked();
    }

    /// Runs until the binary is analysed and the function at the cursor is decompiled.
    fn wait_ready(&mut self) {
        for _ in 0..600 {
            self.settle(1);
            let ready = self
                .cx
                .update_window(self.window, |root, _, cx| {
                    let view = root.downcast::<gpui_kit::component::Root>().unwrap();
                    let view = view.read(cx).view().clone();
                    let view = view.downcast::<WorkspaceView>().unwrap();
                    view.read(cx).is_ready(cx)
                })
                .unwrap();
            if ready {
                return self.settle(3);
            }
        }
        panic!("the binary was not ready in time");
    }

    fn press(&mut self, keys: &'static str) {
        for key in keys.split(' ') {
            let key = Keystroke::parse(key).unwrap();
            self.cx
                .update_window(self.window, |_, window, cx| {
                    window.dispatch_keystroke(key, cx);
                })
                .unwrap();
            self.settle(2);
        }
        self.settle(3);
    }

    fn drag_file(&mut self, event: FileDropEvent) {
        self.cx
            .update_window(self.window, |_, window, cx| {
                window.dispatch_event(PlatformInput::FileDrop(event), cx);
            })
            .unwrap();
    }

    fn shoot(&mut self, name: &str) {
        for _ in 0..2 {
            self.cx
                .update_window(self.window, |_, window, cx| {
                    window.refresh();
                    window.draw(cx).clear(cx);
                })
                .unwrap();
            self.settle(1);
        }
        let image = self.cx.capture_screenshot(self.window).unwrap();
        image.save(self.out.join(format!("{name}.png"))).unwrap();
    }
}

fn shoot_all(dark: bool) {
    let out = PathBuf::from(std::env::var("REVE_SHOTS").expect("REVE_SHOTS"));
    let binary = PathBuf::from(std::env::var("REVE_BINARY").expect("REVE_BINARY"));
    let wide = size(px(1440.), px(900.));
    let look = if dark { "dark" } else { "light" };
    let mut home = Studio::open(None, wide, dark, &out);
    home.settle(5);
    home.shoot(&format!("home-{look}"));

    let mut app = Studio::open(Some(binary), wide, dark, &out);
    app.wait_ready();
    app.shoot(&format!("main-{look}"));
    app.drag_file(FileDropEvent::Entered {
        position: point(px(700.), px(400.)),
        paths: ExternalPaths([PathBuf::from("a.out")].into_iter().collect()),
    });
    app.shoot(&format!("drop-{look}"));
    app.drag_file(FileDropEvent::Exited);
    app.press("tab tab j j");
    app.shoot(&format!("keys-{look}"));
    app.press("escape tab right");
    app.shoot(&format!("variable-{look}"));
    app.press("l");
    app.shoot(&format!("rename-{look}"));
    app.press("escape tab right right j j");
    app.shoot(&format!("strings-{look}"));
    app.press("escape x");
    app.shoot(&format!("references-{look}"));
    app.press("cmd-d right right right j");
    app.shoot(&format!("changes-{look}"));
    app.press("cmd-z escape");
    app.press("cmd-k");
    app.shoot(&format!("palette-{look}"));
    app.press("escape");
    app.press("g");
    app.shoot(&format!("goto-{look}"));
}

#[core::prelude::v1::test]
#[ignore = "writes screenshots; run it by name"]
fn dark() {
    shoot_all(true);
}

#[core::prelude::v1::test]
#[ignore = "writes screenshots; run it by name"]
fn light() {
    shoot_all(false);
}
