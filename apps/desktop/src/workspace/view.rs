use std::path::PathBuf;

use gpui_kit::*;
use reve_decompiler::{Engine, EngineError, OpenedProgram};
use reve_model::{EngineSession, Program};

use crate::app::actions::{
    ClearRecent, CloseBinary, CloseWindow, HOME_CONTEXT, OpenBinary, OpenBinaryInNewWindow,
    OpenRecent, OpenRecentBinary, RemoveRecentBinary, ShowCommands, ToggleFrameStats,
};
use crate::app::recent::{self, RecentStore};
use crate::app::{notice, window};
use crate::dialogs::QuickPicker;
use crate::home::{AnimatedLogo, HomeScreen};
use crate::workspace::binary::BinaryView;
use crate::workspace::commands::{CommandContext, CommandRegistry};
use crate::workspace::frame_stats::FrameStats;

type Analyzed = Result<(Program, Box<dyn EngineSession>), EngineError>;

enum Screen {
    Home(Entity<AnimatedLogo>),
    /// Dropping the task abandons the analysis, so a replaced one never lands.
    Analyzing {
        binary: PathBuf,
        _analysis: Task<()>,
    },
    Failed {
        binary: PathBuf,
        why: SharedString,
    },
    Ready(Entity<BinaryView>),
}

pub struct WorkspaceView {
    /// Tracked by whatever takes the window's keys: the screen, or the listing of an open binary.
    focus: FocusHandle,
    screen: Screen,
    frame_stats: Option<FrameStats>,
    _recent_files: Subscription,
}

impl WorkspaceView {
    pub fn new(
        window: &mut Window,
        cx: &mut Context<Self>,
        initial_binary: Option<PathBuf>,
    ) -> Self {
        let focus = cx.focus_handle();
        window.focus(&focus, cx);
        cx.on_focus_lost(window, |this, window, cx| window.focus(&this.focus, cx))
            .detach();
        let recent_files = cx.observe_global::<RecentStore>(|_, cx| cx.notify());
        cx.observe_window_activation(window, |_, window, cx| {
            if window.is_window_active() {
                RecentStore::refresh(cx);
            }
        })
        .detach();
        RecentStore::refresh(cx);
        if let Some(why) = cx.global_mut::<RecentStore>().take_load_failure() {
            notice::failure(format!("Could not load recent binaries: {why}"), window, cx);
        }
        let mut this = Self {
            focus,
            screen: Screen::Home(cx.new(AnimatedLogo::new)),
            frame_stats: cfg!(debug_assertions).then(FrameStats::default),
            _recent_files: recent_files,
        };
        if let Some(binary) = initial_binary {
            this.open(binary, window, cx);
        }
        this
    }

    fn show(&mut self, screen: Screen, window: &mut Window, cx: &mut Context<Self>) {
        if let Screen::Ready(view) = &self.screen {
            view.update(cx, BinaryView::close);
        }
        self.screen = screen;
        window.focus(&self.focus, cx);
        cx.notify();
    }

    fn open(&mut self, binary: PathBuf, window: &mut Window, cx: &mut Context<Self>) {
        if let Err(error) = cx.global_mut::<RecentStore>().record(&binary) {
            let path = binary.display();
            notice::failure(
                format!("Could not add {path} to recent binaries: {error}"),
                window,
                cx,
            );
        }
        RecentStore::refresh(cx);
        window.set_window_title(&recent::file_name(&binary));
        let opening = binary.clone();
        let analyzed = cx.background_spawn(async move {
            let engine = Engine::discover().ok_or_else(|| {
                EngineError::Unavailable(
                    "Decompiler not found. Run `python3 scripts/bootstrap.py` first.".into(),
                )
            })?;
            let OpenedProgram { program, session } = engine.open(&opening)?;
            Ok((program, Box::new(session) as Box<dyn EngineSession>))
        });
        let analysis = cx.spawn_in(window, {
            let binary = binary.clone();
            async move |this, cx| {
                let analyzed = analyzed.await;
                this.update_in(cx, |this, window, cx| {
                    this.finish_analysis(binary, analyzed, window, cx)
                })
                .ok();
            }
        });
        let screen = Screen::Analyzing {
            binary,
            _analysis: analysis,
        };
        self.show(screen, window, cx);
    }

    fn finish_analysis(
        &mut self,
        binary: PathBuf,
        analyzed: Analyzed,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.screen = match analyzed {
            Err(error) => Screen::Failed {
                binary,
                why: error.to_string().into(),
            },
            Ok((program, _)) if program.functions.iter().all(|f| f.instructions.is_empty()) => {
                Screen::Failed {
                    binary,
                    why: "No code found.".into(),
                }
            }
            Ok((program, session)) => {
                let name = recent::file_name(&binary).into();
                let view = cx.new(|cx| {
                    BinaryView::new(name, program, session, self.focus.clone(), window, cx)
                });
                Screen::Ready(view)
            }
        };
        cx.notify();
    }

    fn on_open_binary(&mut self, _: &OpenBinary, window: &mut Window, cx: &mut Context<Self>) {
        let picked = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Open".into()),
        });
        cx.spawn_in(window, async move |this, cx| {
            let Ok(Ok(Some(paths))) = picked.await else {
                return;
            };
            let Some(binary) = paths.into_iter().next() else {
                return;
            };
            this.update_in(cx, |this, window, cx| this.open(binary, window, cx))
                .ok();
        })
        .detach();
    }

    fn on_open_binary_in_new_window(
        &mut self,
        _: &OpenBinaryInNewWindow,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let picked = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Open in New Window".into()),
        });
        cx.spawn_in(window, async move |this, cx| {
            let Ok(Ok(Some(paths))) = picked.await else {
                return;
            };
            let Some(binary) = paths.into_iter().next() else {
                return;
            };
            this.update_in(cx, |_, window, cx| {
                Self::open_in_new_window(binary, window, cx)
            })
            .ok();
        })
        .detach();
    }

    fn on_open_recent(&mut self, _: &OpenRecent, window: &mut Window, cx: &mut Context<Self>) {
        let files = cx.global::<RecentStore>().entries();
        if files.is_empty() {
            return;
        }
        let sections = CommandRegistry::recent_sections(files, window, cx);
        QuickPicker::open_commands(sections, window, cx);
    }

    fn on_open_recent_binary(
        &mut self,
        action: &OpenRecentBinary,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !action.path.is_file() {
            let path = action.path.display();
            notice::failure(format!("{path} is no longer available."), window, cx);
            RecentStore::refresh(cx);
            return;
        }
        if action.in_new_window {
            Self::open_in_new_window(action.path.clone(), window, cx);
        } else {
            self.open(action.path.clone(), window, cx);
        }
    }

    fn open_in_new_window(binary: PathBuf, window: &mut Window, cx: &mut App) {
        if let Err(error) = window::open(cx, Some(binary.clone())) {
            let path = binary.display();
            notice::failure(
                format!("Could not open {path} in a new window: {error}"),
                window,
                cx,
            );
        }
    }

    fn on_remove_recent_binary(
        &mut self,
        action: &RemoveRecentBinary,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Err(error) = cx.global_mut::<RecentStore>().remove(&action.path) {
            let path = action.path.display();
            notice::failure(
                format!("Could not remove {path} from recent binaries: {error}"),
                window,
                cx,
            );
        }
        cx.notify();
    }

    fn on_clear_recent(&mut self, _: &ClearRecent, window: &mut Window, cx: &mut Context<Self>) {
        if let Err(error) = cx.global_mut::<RecentStore>().clear() {
            notice::failure(
                format!("Could not clear recent binaries: {error}"),
                window,
                cx,
            );
        }
        cx.notify();
    }

    fn on_close_binary(&mut self, _: &CloseBinary, window: &mut Window, cx: &mut Context<Self>) {
        if !matches!(&self.screen, Screen::Home(_)) {
            window.set_window_title("rêve");
            self.show(Screen::Home(cx.new(AnimatedLogo::new)), window, cx);
        }
    }

    fn on_close_window(&mut self, _: &CloseWindow, window: &mut Window, cx: &mut Context<Self>) {
        if cx.windows().len() <= 1 {
            cx.quit();
            return;
        }
        window.remove_window();
    }
}

impl Render for WorkspaceView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let stats = self
            .frame_stats
            .as_mut()
            .map(|stats| stats.render(window, cx));
        let screen = match &self.screen {
            Screen::Home(logo) => {
                let recent = cx.global::<RecentStore>().entries();
                HomeScreen::render(logo.clone(), recent, window, cx)
                    .key_context(HOME_CONTEXT)
                    .track_focus(&self.focus)
            }
            Screen::Analyzing { binary, .. } => {
                HomeScreen::analyzing(binary, window, cx).track_focus(&self.focus)
            }
            Screen::Failed { binary, why } => {
                HomeScreen::failed(binary, why.clone(), window, cx).track_focus(&self.focus)
            }
            Screen::Ready(view) => div().size_full().child(view.clone()),
        };
        div()
            .size_full()
            .relative()
            .on_action(cx.listener(|this, _: &ShowCommands, window, cx| {
                let ctx = CommandContext {
                    binary: match &this.screen {
                        Screen::Ready(view) => Some(view.read(cx)),
                        _ => None,
                    },
                    has_open_binary: !matches!(this.screen, Screen::Home(_)),
                    stats_visible: this.frame_stats.is_some(),
                };
                let sections = CommandRegistry::workspace_sections(&ctx, window, cx);
                QuickPicker::open_commands(sections, window, cx);
            }))
            .on_action(cx.listener(|this, _: &ToggleFrameStats, _, cx| {
                this.frame_stats = match this.frame_stats {
                    Some(_) => None,
                    None => Some(FrameStats::default()),
                };
                cx.notify();
            }))
            .on_action(cx.listener(Self::on_open_binary))
            .on_action(cx.listener(Self::on_open_binary_in_new_window))
            .on_action(cx.listener(Self::on_open_recent))
            .on_action(cx.listener(Self::on_open_recent_binary))
            .on_action(cx.listener(Self::on_remove_recent_binary))
            .on_action(cx.listener(Self::on_clear_recent))
            .on_action(cx.listener(Self::on_close_binary))
            .on_action(cx.listener(Self::on_close_window))
            .child(screen)
            .children(stats)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use gpui_kit::{
        AnyWindowHandle, AppContext as _, Context, Entity, Modifiers, Task, TestAppContext,
        VisualTestContext, Window, point, px,
    };
    use reve_decompiler::EngineError;
    use reve_model::{Address, EngineSession, Program};

    use super::{Screen, WorkspaceView};
    use crate::app::actions::{ClearRecent, CloseBinary, OpenRecentBinary, bind_keys};
    use crate::app::notice;
    use crate::app::recent::RecentStore;
    use crate::app::window;
    use crate::dialogs::QuickPicker;
    use crate::panes::listing::ListingPane;
    use crate::state::Document;
    use crate::state::testing::{self, FakeSession};

    type AppWindow = (AnyWindowHandle, Entity<WorkspaceView>);

    fn launch(cx: &mut TestAppContext) -> AppWindow {
        launch_with(cx, RecentStore::load(None))
    }

    fn launch_with(cx: &mut TestAppContext, recent: RecentStore) -> AppWindow {
        cx.update(|cx| {
            gpui_kit::init(cx);
            ListingPane::init(cx);
            QuickPicker::init(cx);
            bind_keys(cx);
            cx.set_global(recent);
            window::open(cx, None).unwrap()
        })
    }

    fn update<R>(
        cx: &mut TestAppContext,
        (window, view): &AppWindow,
        f: impl FnOnce(&mut WorkspaceView, &mut Window, &mut Context<WorkspaceView>) -> R,
    ) -> R {
        cx.update_window(*window, |_, window, cx| {
            view.update(cx, |view, cx| f(view, window, cx))
        })
        .unwrap()
    }

    /// Opens `binary` with its analysis held back, so the test decides how it ends.
    fn open(cx: &mut TestAppContext, app: &AppWindow, binary: impl Into<PathBuf>) {
        update(cx, app, |view, window, cx| {
            view.open(binary.into(), window, cx);
            if let Screen::Analyzing { _analysis, .. } = &mut view.screen {
                *_analysis = Task::ready(());
            }
        });
    }

    fn finish_analysis(
        cx: &mut TestAppContext,
        app: &AppWindow,
        binary: &str,
        program: Program,
    ) -> Option<Entity<Document>> {
        update(cx, app, |view, window, cx| {
            let session: Box<dyn EngineSession> = FakeSession::new(Vec::new());
            view.finish_analysis(binary.into(), Ok((program, session)), window, cx);
            match &view.screen {
                Screen::Ready(binary) => Some(binary.read(cx).document().clone()),
                _ => None,
            }
        })
    }

    fn analyze(cx: &mut TestAppContext, app: &AppWindow, binary: &str) -> Entity<Document> {
        open(cx, app, binary);
        finish_analysis(cx, app, binary, testing::demo_program()).expect("the demo has code")
    }

    fn history(cx: &TestAppContext, doc: &Entity<Document>) -> (bool, bool) {
        cx.read(|cx| {
            let doc = doc.read(cx);
            (doc.can_go_back(), doc.can_go_forward())
        })
    }

    fn sidebar_open(cx: &TestAppContext, (_, view): &AppWindow) -> bool {
        cx.read(|cx| match &view.read(cx).screen {
            Screen::Ready(binary) => binary.read(cx).layout().sidebar_open(),
            _ => panic!("no binary is open"),
        })
    }

    fn analyzing(cx: &TestAppContext, (_, view): &AppWindow) -> Option<PathBuf> {
        cx.read(|cx| match &view.read(cx).screen {
            Screen::Analyzing { binary, .. } => Some(binary.clone()),
            _ => None,
        })
    }

    #[gpui::test]
    fn replacing_or_closing_a_binary_abandons_its_analysis(cx: &mut TestAppContext) {
        let app = launch(cx);
        let analyze_for_real = |cx: &mut TestAppContext, binary: &str| {
            update(cx, &app, |view, window, cx| {
                view.open(binary.into(), window, cx)
            });
        };

        analyze_for_real(cx, "first");
        open(cx, &app, "second");
        cx.run_until_parked();
        assert_eq!(analyzing(cx, &app), Some("second".into()));

        analyze_for_real(cx, "third");
        cx.dispatch_action(app.0, CloseBinary);
        cx.read(|cx| assert!(matches!(app.1.read(cx).screen, Screen::Home(_))));
    }

    #[gpui::test]
    fn replacing_a_binary_focuses_the_window_and_clears_back_and_forward(cx: &mut TestAppContext) {
        let app = launch(cx);
        let doc = analyze(cx, &app, "first");
        update(cx, &app, |view, window, cx| {
            assert!(view.focus.is_focused(window));
            doc.update(cx, |doc, cx| doc.go_to(Address(0x1004), cx));
        });
        assert_eq!(history(cx, &doc), (true, false));

        open(cx, &app, "second");
        update(cx, &app, |view, window, _| {
            assert!(view.focus.is_focused(window));
        });
        cx.simulate_keystrokes(app.0, "secondary-o");
        assert!(
            cx.did_prompt_for_paths(),
            "keys reach the window while analysing"
        );

        let doc = finish_analysis(cx, &app, "second", testing::demo_program()).unwrap();
        update(cx, &app, |view, window, _| {
            assert!(view.focus.is_focused(window));
        });
        assert_eq!(history(cx, &doc), (false, false));
    }

    #[gpui::test]
    fn every_binary_starts_with_the_default_layout(cx: &mut TestAppContext) {
        let app = launch(cx);
        analyze(cx, &app, "first");
        cx.simulate_keystrokes(app.0, "secondary-b");
        assert!(!sidebar_open(cx, &app));

        analyze(cx, &app, "second");
        assert!(sidebar_open(cx, &app), "opening over an open binary");

        cx.simulate_keystrokes(app.0, "secondary-b");
        cx.dispatch_action(app.0, CloseBinary);
        analyze(cx, &app, "third");
        assert!(sidebar_open(cx, &app), "opening after closing one");
    }

    #[gpui::test]
    fn a_recent_list_that_cannot_be_read_is_reported_in_the_first_window(cx: &mut TestAppContext) {
        let settings = tempfile::NamedTempFile::new().unwrap();
        fs::write(settings.path(), r#"{"version": 99, "paths": []}"#).unwrap();

        let app = launch_with(cx, RecentStore::load(Some(settings.path().into())));
        assert_eq!(notice::shown(cx, app.0), 1);
    }

    #[gpui::test]
    fn failures_outside_a_session_are_shown_too(cx: &mut TestAppContext) {
        let app = launch(cx);
        assert_eq!(notice::shown(cx, app.0), 0);

        cx.dispatch_action(
            app.0,
            OpenRecentBinary {
                path: "/no/such/binary".into(),
                in_new_window: false,
            },
        );
        assert_eq!(notice::shown(cx, app.0), 1, "a recent binary that is gone");

        let blocked = tempfile::NamedTempFile::new().unwrap();
        let settings = blocked.path().join("settings.json");
        cx.update(|cx| cx.set_global(RecentStore::load(Some(settings))));
        cx.dispatch_action(app.0, ClearRecent);
        assert_eq!(
            notice::shown(cx, app.0),
            2,
            "a recent list that cannot be saved"
        );

        open(cx, &app, "first");
        assert_eq!(
            notice::shown(cx, app.0),
            3,
            "a binary that cannot be remembered"
        );
    }

    #[gpui::test]
    fn a_failed_analysis_says_why_and_can_be_retried(cx: &mut TestAppContext) {
        let app = launch(cx);
        let binary = tempfile::NamedTempFile::new().unwrap();
        let path = binary.path().to_path_buf();
        let failed = |cx: &TestAppContext| {
            cx.read(|cx| match &app.1.read(cx).screen {
                Screen::Failed { binary, why } => Some((binary.clone(), why.to_string())),
                _ => None,
            })
        };

        open(cx, &app, path.clone());
        update(cx, &app, |view, window, cx| {
            let why = EngineError::Unavailable("Decompiler not found.".into());
            view.finish_analysis(path.clone(), Err(why), window, cx);
        });
        let (shown, why) = failed(cx).expect("the analysis failed");
        assert_eq!(shown, path);
        assert!(why.contains("Decompiler not found."), "{why}");
        assert_eq!(
            notice::shown(cx, app.0),
            0,
            "the screen says it, not a notice"
        );

        update(cx, &app, |view, window, cx| {
            let retry = OpenRecentBinary {
                path: path.clone(),
                in_new_window: false,
            };
            view.on_open_recent_binary(&retry, window, cx);
            if let Screen::Analyzing { _analysis, .. } = &mut view.screen {
                *_analysis = Task::ready(());
            }
        });
        assert_eq!(analyzing(cx, &app), Some(path.clone()));

        let empty = testing::program(vec![testing::function("main", 0x1000, 0)]);
        assert!(finish_analysis(cx, &app, path.to_str().unwrap(), empty).is_none());
        assert_eq!(failed(cx), Some((path, "No code found.".into())));
    }

    fn press(cx: &mut TestAppContext, app: &AppWindow, x: f32, y: f32) {
        let mut window = VisualTestContext::from_window(app.0, cx);
        window.simulate_click(point(px(x), px(y)), Modifiers::none());
    }

    #[gpui::test]
    fn presses_outside_the_symbol_tree_leave_the_keys_with_the_listing(cx: &mut TestAppContext) {
        let app = launch(cx);
        let doc = analyze(cx, &app, "first");
        cx.run_until_parked();
        let cursor = |cx: &TestAppContext| cx.read(|cx| doc.read(cx).address());

        press(cx, &app, 500., 751.);
        assert_eq!(cursor(cx), Address(0x1010), "the second row of Functions");
        cx.simulate_keystrokes(app.0, "down");
        assert_eq!(cursor(cx), Address(0x1014));

        press(cx, &app, 500., 890.);
        cx.simulate_keystrokes(app.0, "up");
        assert_eq!(cursor(cx), Address(0x1010), "after pressing the status bar");
    }

    #[gpui::test]
    fn hiding_the_symbol_tree_while_it_has_the_keys_returns_them(cx: &mut TestAppContext) {
        let app = launch(cx);
        analyze(cx, &app, "first");
        cx.run_until_parked();

        press(cx, &app, 100., 134.);
        update(cx, &app, |view, window, _| {
            assert!(!view.focus.is_focused(window), "the tree has the keys");
        });
        cx.simulate_keystrokes(app.0, "secondary-b");
        assert!(!sidebar_open(cx, &app));
        cx.simulate_keystrokes(app.0, "secondary-b");
        assert!(sidebar_open(cx, &app));
    }

    #[gpui::test]
    fn closing_a_binary_focuses_the_window(cx: &mut TestAppContext) {
        let app = launch(cx);
        analyze(cx, &app, "first");
        update(cx, &app, |view, window, _| {
            assert!(view.focus.is_focused(window));
        });

        cx.dispatch_action(app.0, CloseBinary);
        update(cx, &app, |view, window, _| {
            assert!(matches!(view.screen, Screen::Home(_)));
            assert!(view.focus.is_focused(window));
        });
        cx.simulate_keystrokes(app.0, "secondary-o");
        assert!(cx.did_prompt_for_paths());
    }
}
