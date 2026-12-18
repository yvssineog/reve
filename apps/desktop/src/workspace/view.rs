use std::path::PathBuf;

use gpui_kit::component::resizable::{h_resizable, resizable_panel, v_resizable};
use gpui_kit::component::{ActiveTheme as _, v_flex};
use gpui_kit::*;
use reve_decompiler::{Engine, EngineError, OpenedProgram};
use reve_model::{Address, CancellationToken, EngineSession, Program};

use crate::app::actions::{
    ClearRecent, CloseBinary, CloseWindow, GoBack, GoForward, GoTo, HOME_CONTEXT, OpenBinary,
    OpenBinaryInNewWindow, OpenRecent, OpenRecentBinary, RemoveRecentBinary, RenameFunction,
    ShowCommands, ShowReferences, ShowReferencesTo, ToggleBookmark, ToggleBottom, ToggleFrameStats,
    ToggleSidebar, WORKSPACE_CONTEXT,
};
use crate::app::recent::RecentStore;
use crate::app::theme::ThemeColors;
use crate::app::{notice, window};
use crate::dialogs::{GoToDialog, QuickPicker, RenameDialog};
use crate::home::{AnimatedLogo, HomeScreen};
use crate::panes::PaneChrome;
use crate::panes::bookmarks::BookmarksPane;
use crate::panes::decompile::DecompilePane;
use crate::panes::functions::FunctionsPane;
use crate::panes::listing::ListingPane;
use crate::panes::references::ReferencesPane;
use crate::panes::symbols::SymbolsPane;
use crate::state::{Document, DocumentEvent, SessionController, SessionLost};
use crate::workspace::commands::{CommandContext, CommandRegistry};
use crate::workspace::footer::{StatusBar, StatusView};
use crate::workspace::frame_stats::FrameStats;
use crate::workspace::header::HeaderBar;

#[derive(Clone, Copy, PartialEq)]
enum BottomTab {
    Functions,
    References,
    Bookmarks,
}

enum Screen {
    Home(Entity<AnimatedLogo>),
    Open(OpenWorkspace),
}

struct OpenWorkspace {
    path: PathBuf,
    name: SharedString,
    analysis: AnalysisState,
}

enum AnalysisState {
    Analyzing,
    Ready(Box<WorkspacePanes>),
    Failed(SharedString),
}

struct WorkspacePanes {
    document: Entity<Document>,
    session: Entity<SessionController>,
    symbols: Entity<SymbolsPane>,
    listing: Entity<ListingPane>,
    decompile: Entity<DecompilePane>,
    functions: Entity<FunctionsPane>,
    references: Entity<ReferencesPane>,
    bookmarks: Entity<BookmarksPane>,
    _history: Subscription,
    _session: [Subscription; 2],
}

pub struct WorkspaceView {
    focus: FocusHandle,
    header: Entity<HeaderBar>,
    screen: Screen,
    analysis_generation: u64,
    analysis_cancellation: Option<CancellationToken>,
    _recent_files: Subscription,
    frame_stats: Option<FrameStats>,
    bottom_tab: BottomTab,
}

impl WorkspaceView {
    pub fn new(
        window: &mut Window,
        cx: &mut Context<Self>,
        initial_binary: Option<PathBuf>,
    ) -> Self {
        let focus = cx.focus_handle();
        window.focus(&focus, cx);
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
            header: cx.new(|_| HeaderBar::new()),
            screen: Screen::Home(cx.new(AnimatedLogo::new)),
            analysis_generation: 0,
            analysis_cancellation: None,
            _recent_files: recent_files,
            frame_stats: cfg!(debug_assertions).then(FrameStats::default),
            bottom_tab: BottomTab::Functions,
        };
        if let Some(binary) = initial_binary {
            this.open(binary, window, cx);
        }
        this
    }

    fn panes(&self) -> Option<&WorkspacePanes> {
        match &self.screen {
            Screen::Open(OpenWorkspace {
                analysis: AnalysisState::Ready(panes),
                ..
            }) => Some(panes),
            _ => None,
        }
    }

    fn document(&self) -> Option<Entity<Document>> {
        self.panes().map(|panes| panes.document.clone())
    }

    fn cancel_analysis(&mut self) {
        if let Some(cancellation) = self.analysis_cancellation.take() {
            cancellation.cancel();
        }
    }

    fn show(&mut self, screen: Screen, window: &mut Window, cx: &mut Context<Self>) {
        self.cancel_analysis();
        if let Some(panes) = self.panes() {
            // Release engine session synchronously before GPUI drops the old view tree.
            panes.session.update(cx, |session, _| session.close());
        }
        self.analysis_generation = self.analysis_generation.wrapping_add(1);
        self.screen = screen;
        window.focus(&self.focus, cx);
        self.header
            .update(cx, |header, cx| header.set_history(false, false, cx));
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
        let name = SharedString::from(
            binary
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_else(|| binary.display().to_string()),
        );
        window.set_window_title(name.as_ref());
        let workspace = OpenWorkspace {
            path: binary.clone(),
            name: name.clone(),
            analysis: AnalysisState::Analyzing,
        };
        self.show(Screen::Open(workspace), window, cx);
        let cancellation = CancellationToken::new();
        self.analysis_cancellation = Some(cancellation.clone());
        let generation = self.analysis_generation;
        Self::start_analysis(binary, name, generation, cancellation, window, cx);
    }

    fn start_analysis(
        binary: PathBuf,
        name: SharedString,
        generation: u64,
        cancellation: CancellationToken,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let analysis = cx.background_spawn(async move {
            if cancellation.is_cancelled() {
                return (Err(EngineError::Cancelled), None);
            }
            let Some(engine) = Engine::discover() else {
                return (
                    Err(EngineError::Unavailable(
                        "Decompiler not found. Run `python3 scripts/bootstrap.py` first.".into(),
                    )),
                    None,
                );
            };
            match engine.open(&binary) {
                Ok(OpenedProgram { program, session }) => {
                    if cancellation.is_cancelled() {
                        let _ = Box::new(session).close();
                        return (Err(EngineError::Cancelled), None);
                    }
                    (
                        Ok(program),
                        Some(Box::new(session) as Box<dyn EngineSession>),
                    )
                }
                Err(error) => (Err(error), None),
            }
        });
        cx.spawn_in(window, async move |this, cx| {
            let (result, session) = analysis.await;
            this.update_in(cx, |this, window, cx| {
                this.finish_analysis(generation, name, result, session, window, cx)
            })
            .ok();
        })
        .detach();
    }

    fn finish_analysis(
        &mut self,
        generation: u64,
        name: SharedString,
        result: Result<Program, EngineError>,
        mut session: Option<Box<dyn EngineSession>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if generation != self.analysis_generation {
            return;
        }
        self.analysis_cancellation = None;
        if matches!(&result, Err(EngineError::Cancelled)) {
            return;
        }
        let Screen::Open(workspace) = &mut self.screen else {
            return;
        };
        let path = workspace.path.clone();
        workspace.analysis = match result {
            Err(error) => {
                let path = path.display();
                notice::failure(format!("Could not analyze {path}: {error}"), window, cx);
                AnalysisState::Failed(error.to_string().into())
            }
            Ok(program) if program.functions.iter().all(|f| f.instructions.is_empty()) => {
                AnalysisState::Failed(format!("No code found in {name}").into())
            }
            Ok(program) => {
                let updates = session.as_mut().and_then(|s| s.updates());
                let session = cx.new(|_| SessionController::new(session));
                let document = cx.new(|cx| Document::new(program, session.clone(), updates, cx));
                let listing = cx.new(|cx| ListingPane::new(document.clone(), cx));
                let symbols = cx.new(|cx| SymbolsPane::new(document.clone(), cx));
                let decompile = cx.new(|cx| DecompilePane::new(document.clone(), cx));
                let functions = cx.new(|cx| FunctionsPane::new(document.clone(), cx));
                let references = cx.new(|cx| ReferencesPane::new(document.clone(), cx));
                let bookmarks = cx.new(|cx| BookmarksPane::new(document.clone(), cx));
                let history = cx.subscribe(&document, |this, document, event, cx| {
                    if let DocumentEvent::CursorMoved(_) = event {
                        let doc = document.read(cx);
                        let (back, forward) = (doc.can_go_back(), doc.can_go_forward());
                        this.header
                            .update(cx, |header, cx| header.set_history(back, forward, cx));
                    }
                });
                if self.focus.is_focused(window) {
                    let focus = document.read(cx).focus_handle();
                    window.focus(&focus, cx);
                }
                let lost = cx.subscribe_in(&session, window, |_, _, lost, window, cx| {
                    let SessionLost(why) = lost;
                    notice::failure(why.clone(), window, cx);
                });
                AnalysisState::Ready(Box::new(WorkspacePanes {
                    document,
                    _session: [cx.observe(&session, |_, _, cx| cx.notify()), lost],
                    session,
                    symbols,
                    listing,
                    decompile,
                    functions,
                    references,
                    bookmarks,
                    _history: history,
                }))
            }
        };
        cx.notify();
    }

    fn show_references_to(&mut self, target: Address, cx: &mut Context<Self>) {
        if let Some(panes) = self.panes() {
            let references = panes.references.clone();
            references.update(cx, |references, cx| references.show(target, cx));
            self.bottom_tab = BottomTab::References;
            self.header
                .update(cx, |header, cx| header.set_bottom_open(true, cx));
            cx.notify();
        }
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
        if matches!(&self.screen, Screen::Open(_)) {
            window.set_window_title("rêve");
            self.show(Screen::Home(cx.new(AnimatedLogo::new)), window, cx);
            self.header.update(cx, |header, cx| header.reset_panels(cx));
        }
    }

    fn on_close_window(&mut self, _: &CloseWindow, window: &mut Window, cx: &mut Context<Self>) {
        if cx.windows().len() <= 1 {
            self.cancel_analysis();
            cx.quit();
            return;
        }
        window.remove_window();
    }

    fn render_screen(&mut self, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let workspace = match &self.screen {
            Screen::Home(logo) => {
                return HomeScreen::render(
                    logo.clone(),
                    cx.global::<RecentStore>().entries(),
                    window,
                    cx,
                )
                .track_focus(&self.focus)
                .key_context(HOME_CONTEXT)
                .into_any_element();
            }
            Screen::Open(workspace) => workspace,
        };

        let (sidebar_open, bottom_open) = {
            let header = self.header.read(cx);
            (header.is_sidebar_open(), header.is_bottom_open())
        };
        let colors = ThemeColors::of(cx);
        let theme = cx.theme();
        let panes = match &workspace.analysis {
            AnalysisState::Ready(panes) => Some(&**panes),
            _ => None,
        };
        let body = |view: fn(&WorkspacePanes) -> AnyView| match panes {
            Some(panes) => view(panes)
                .cached(StyleRefinement::default().flex_1().min_h_0().w_full())
                .into_any_element(),
            None => PaneChrome::note("Not ready.", cx).into_any_element(),
        };
        let decompiled = panes.map(|panes| panes.decompile.read(cx).name());
        let referenced = panes
            .filter(|_| self.bottom_tab == BottomTab::References)
            .and_then(|panes| panes.references.read(cx).detail(cx));

        let sidebar = resizable_panel()
            .visible(sidebar_open)
            .size(px(264.))
            .size_range(px(200.)..px(480.))
            .fixed()
            .child(
                v_resizable("sidebar").child(
                    PaneChrome::pane(
                        theme,
                        "tree-structure-duotone",
                        colors.symbol,
                        "Symbol Tree",
                        Some(workspace.name.clone()),
                    )
                    .child(body(|panes| panes.symbols.clone().into())),
                ),
            );

        let main = resizable_panel().bg(theme.background).child(
            v_resizable("main")
                .child(
                    resizable_panel().child(
                        h_resizable("code")
                            .child(
                                PaneChrome::pane(
                                    theme,
                                    "cpu-duotone",
                                    colors.mnemonic,
                                    "Listing",
                                    None,
                                )
                                .child(body(|panes| panes.listing.clone().into())),
                            )
                            .child(
                                PaneChrome::pane(
                                    theme,
                                    "brackets-curly-duotone",
                                    colors.string,
                                    "Decompile",
                                    decompiled,
                                )
                                .child(body(|panes| panes.decompile.clone().into())),
                            ),
                    ),
                )
                .child(
                    PaneChrome::tabbed(
                        theme,
                        [
                            (BottomTab::Functions, "function-duotone", "Functions"),
                            (
                                BottomTab::References,
                                "arrows-left-right-duotone",
                                "References",
                            ),
                            (BottomTab::Bookmarks, "bookmark-simple-duotone", "Bookmarks"),
                        ]
                        .map(|(tab_id, glyph, title)| {
                            PaneChrome::tab(glyph, colors.symbol, title, self.bottom_tab == tab_id)
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.bottom_tab = tab_id;
                                    cx.notify();
                                }))
                        }),
                        referenced,
                    )
                    .visible(bottom_open)
                    .size(px(210.))
                    .size_range(px(120.)..px(480.))
                    .fixed()
                    .child(match self.bottom_tab {
                        BottomTab::Functions => body(|panes| panes.functions.clone().into()),
                        BottomTab::References => body(|panes| panes.references.clone().into()),
                        BottomTab::Bookmarks => body(|panes| panes.bookmarks.clone().into()),
                    }),
                ),
        );

        let footer_status = match &workspace.analysis {
            AnalysisState::Analyzing => StatusView::Analyzing,
            AnalysisState::Ready(panes) => StatusView::Ready {
                document: &panes.document,
                session: &panes.session,
            },
            AnalysisState::Failed(why) => StatusView::Failed(why),
        };

        v_flex()
            .size_full()
            .bg(theme.title_bar)
            .track_focus(&self.focus)
            .key_context(WORKSPACE_CONTEXT)
            .on_action(cx.listener(|this, _: &GoTo, window, cx| {
                if let Some(document) = this.document() {
                    GoToDialog::open(document, window, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &GoBack, _, cx| {
                if let Some(document) = this.document() {
                    document.update(cx, Document::back);
                }
            }))
            .on_action(cx.listener(|this, _: &GoForward, _, cx| {
                if let Some(document) = this.document() {
                    document.update(cx, Document::forward);
                }
            }))
            .on_action(cx.listener(|this, _: &ToggleBookmark, window, cx| {
                if let Some(document) = this.document() {
                    let saved = document.update(cx, Document::toggle_bookmark);
                    cx.spawn_in(window, async move |_, cx| {
                        if let Err(why) = saved.await {
                            cx.update(|window, cx| notice::failure(why, window, cx))
                                .ok();
                        }
                    })
                    .detach();
                }
            }))
            .on_action(cx.listener(|this, _: &ShowReferences, _, cx| {
                if let Some(document) = this.document() {
                    let target = document.read(cx).subject();
                    this.show_references_to(target, cx);
                }
            }))
            .on_action(cx.listener(|this, action: &ShowReferencesTo, _, cx| {
                this.show_references_to(action.to, cx);
            }))
            .on_action(cx.listener(|this, _: &RenameFunction, window, cx| {
                if let Some(panes) = this.panes() {
                    let (document, session) = (panes.document.clone(), panes.session.clone());
                    RenameDialog::open(document, session, window, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &ToggleSidebar, _, cx| {
                this.header.update(cx, HeaderBar::toggle_sidebar);
            }))
            .on_action(cx.listener(|this, _: &ToggleBottom, _, cx| {
                this.header.update(cx, HeaderBar::toggle_bottom);
            }))
            // Keep header uncached so Windows registers caption-button hit regions during paint.
            .child(self.header.clone())
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .child(h_resizable("body").child(sidebar).child(main)),
            )
            .child(StatusBar::render(&workspace.name, footer_status, cx))
            .into_any_element()
    }
}

impl Drop for WorkspaceView {
    fn drop(&mut self) {
        self.cancel_analysis();
    }
}

impl Render for WorkspaceView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let stats = self
            .frame_stats
            .as_mut()
            .map(|stats| stats.render(window, cx));
        div()
            .size_full()
            .relative()
            .on_action(cx.listener(|this, _: &ShowCommands, window, cx| {
                let doc = this.document();
                let ctx = CommandContext {
                    document: doc.as_ref(),
                    header: &this.header,
                    has_open_binary: matches!(this.screen, Screen::Open(_)),
                    stats_visible: this.frame_stats.is_some(),
                };
                QuickPicker::open_commands(
                    CommandRegistry::workspace_sections(&ctx, window, cx),
                    window,
                    cx,
                );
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
            .child(self.render_screen(window, cx))
            .children(stats)
    }
}

#[cfg(test)]
mod tests {
    use std::{fs, io};

    use gpui_kit::{AnyWindowHandle, AppContext as _, Context, Entity, TestAppContext, Window};
    use reve_decompiler::EngineError;
    use reve_model::{
        Address, Decompilation, Edit, EditError, EngineSession, Function, Instruction, Program,
    };

    use super::{BottomTab, Screen, WorkspaceView};
    use crate::app::actions::{
        ClearRecent, CloseBinary, OpenRecentBinary, ShowReferencesTo, ToggleBookmark, bind_keys,
    };
    use crate::app::notice;
    use crate::app::recent::RecentStore;
    use crate::app::window;
    use crate::dialogs::QuickPicker;
    use crate::panes::listing::ListingPane;
    use crate::state::testing::FakeSession;
    use crate::state::{Document, DocumentEvent};

    type AppWindow = (AnyWindowHandle, Entity<WorkspaceView>);

    fn demo_program() -> Program {
        let nop = |address| Instruction {
            address: Address(address),
            size: 4,
            mnemonic: "nop".into(),
            operands: String::new(),
            bytes: vec![0; 4],
            comment: None,
            strings: Vec::new(),
        };
        Program {
            name: "demo".into(),
            architecture: "AARCH64:LE:64:v8A".into(),
            functions: vec![Function {
                name: "main".into(),
                entry: Address(0x1000),
                size: 8,
                instructions: vec![nop(0x1000), nop(0x1004)],
                namespace: Vec::new(),
                plate: None,
                signature: None,
                decompilation: None,
            }],
            bookmarks: Vec::new(),
            references: reve_model::References::default(),
            imports: reve_model::Imports::default(),
            sha256: [0; 32],
            start: None,
        }
    }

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

    fn open(cx: &mut TestAppContext, app: &AppWindow, binary: &str) {
        update(cx, app, |view, window, cx| {
            view.open(binary.into(), window, cx);
            view.cancel_analysis();
        });
    }

    fn finish_analysis(cx: &mut TestAppContext, app: &AppWindow) -> Entity<Document> {
        finish_analysis_with(cx, app, None)
    }

    fn finish_analysis_with(
        cx: &mut TestAppContext,
        app: &AppWindow,
        session: Option<Box<dyn EngineSession>>,
    ) -> Entity<Document> {
        update(cx, app, |view, window, cx| {
            let generation = view.analysis_generation;
            view.finish_analysis(
                generation,
                "demo".into(),
                Ok(demo_program()),
                session,
                window,
                cx,
            );
            view.document().expect("analysis produces a document")
        })
    }

    fn history(cx: &TestAppContext, (_, view): &AppWindow) -> (bool, bool) {
        cx.read(|cx| view.read(cx).header.read(cx).history_state())
    }

    #[gpui::test]
    fn replacing_or_closing_a_binary_cancels_its_analysis(cx: &mut TestAppContext) {
        let app = launch(cx);
        let analyze = |cx: &mut TestAppContext, binary: &str| {
            update(cx, &app, |view, window, cx| {
                view.open(binary.into(), window, cx);
                view.analysis_cancellation.clone().unwrap()
            })
        };

        let first = analyze(cx, "first");
        let second = analyze(cx, "second");
        assert!(first.is_cancelled());
        assert!(!second.is_cancelled());

        cx.dispatch_action(app.0, CloseBinary);
        assert!(second.is_cancelled());
    }

    #[gpui::test]
    fn replacing_a_binary_focuses_the_window_and_clears_back_and_forward(cx: &mut TestAppContext) {
        let app = launch(cx);
        open(cx, &app, "first");
        let doc = finish_analysis(cx, &app);
        update(cx, &app, |_, window, cx| {
            assert!(doc.read(cx).focus_handle().is_focused(window));
            doc.update(cx, |doc, cx| doc.go_to(Address(0x1004), cx));
        });
        assert_eq!(history(cx, &app), (true, false));

        open(cx, &app, "second");
        update(cx, &app, |view, window, _| {
            assert!(view.focus.is_focused(window));
        });
        assert_eq!(history(cx, &app), (false, false));
        cx.simulate_keystrokes(app.0, "secondary-b");
        assert!(cx.read(|cx| !app.1.read(cx).header.read(cx).is_sidebar_open()));

        let doc = finish_analysis(cx, &app);
        update(cx, &app, |_, window, cx| {
            assert!(doc.read(cx).focus_handle().is_focused(window));
        });
        assert_eq!(history(cx, &app), (false, false));
    }

    #[gpui::test]
    fn streamed_decompilation_fills_the_document_and_announces_only_that(cx: &mut TestAppContext) {
        let app = launch(cx);
        open(cx, &app, "first");
        let doc = finish_analysis(cx, &app);
        let mut events = cx.events(&doc);
        let streamed = Decompilation::Succeeded {
            signature: "int main(void)".into(),
            lines: Vec::new(),
        };
        update(cx, &app, |_, _, cx| {
            doc.update(cx, |doc, cx| {
                doc.fill(vec![(Address(0x1000), streamed.clone())], cx);
            });
        });
        cx.read(|cx| assert_eq!(doc.read(cx).function().decompilation, Some(streamed)));
        assert_eq!(
            events.try_recv().ok(),
            Some(DocumentEvent::DecompilationsFilled)
        );
        assert!(events.try_recv().is_err(), "nothing else was announced");
    }

    #[gpui::test]
    fn a_bookmark_requested_during_another_edit_says_so(cx: &mut TestAppContext) {
        let app = launch(cx);
        open(cx, &app, "first");
        let doc = finish_analysis_with(cx, &app, Some(FakeSession::new(Vec::new())));
        let rename = Edit::Rename {
            entry: Address(0x1000),
            name: "start".into(),
        };
        let renamed = update(cx, &app, |_, _, cx| {
            let session = doc.read(cx).session().clone();
            session.update(cx, |session, cx| session.edit(rename, doc.clone(), cx))
        });

        cx.dispatch_action(app.0, ToggleBookmark);
        assert_eq!(notice::shown(cx, app.0), 1);
        cx.read(|cx| {
            let doc = doc.read(cx);
            assert_eq!(
                doc.label(Address(0x1000)),
                "start",
                "the rename went through"
            );
            assert!(!doc.is_bookmarked(Address(0x1000)));
        });
        drop(renamed);
    }

    #[gpui::test]
    fn a_session_lost_by_an_edit_nobody_waits_for_is_still_reported(cx: &mut TestAppContext) {
        let app = launch(cx);
        open(cx, &app, "first");
        let broken = EditError::Lost(io::Error::other("worker exited"));
        let doc = finish_analysis_with(cx, &app, Some(FakeSession::new(vec![Err(broken)])));
        assert_eq!(notice::shown(cx, app.0), 0);

        update(cx, &app, |_, _, cx| {
            let session = doc.read(cx).session().clone();
            let bookmark = Edit::Bookmark {
                address: Address(0x1000),
                on: true,
            };
            drop(session.update(cx, |session, cx| session.edit(bookmark, doc.clone(), cx)));
        });
        assert_eq!(notice::shown(cx, app.0), 1);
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
        update(cx, &app, |view, window, cx| {
            let generation = view.analysis_generation;
            let failed = Err(EngineError::Unavailable("Decompiler not found.".into()));
            view.finish_analysis(generation, "demo".into(), failed, None, window, cx);
        });
        assert_eq!(notice::shown(cx, app.0), 4, "an analysis that failed");
    }

    #[gpui::test]
    fn x_opens_references_to_cursors_function(cx: &mut TestAppContext) {
        let app = launch(cx);
        open(cx, &app, "first");
        finish_analysis(cx, &app);
        cx.simulate_keystrokes(app.0, "secondary-j");
        cx.simulate_keystrokes(app.0, "x");
        cx.read(|cx| {
            let view = app.1.read(cx);
            assert!(view.bottom_tab == BottomTab::References);
            assert!(view.header.read(cx).is_bottom_open());
            let references = &view.panes().unwrap().references;
            assert_eq!(references.read(cx).detail(cx).as_deref(), Some("to main"));
        });
    }

    #[gpui::test]
    fn showing_references_to_an_address_opens_its_list(cx: &mut TestAppContext) {
        let app = launch(cx);
        open(cx, &app, "first");
        update(cx, &app, |view, window, cx| {
            let mut program = demo_program();
            program.functions.push(Function {
                name: "strlen".into(),
                entry: Address(0x2000),
                size: 6,
                instructions: vec![Instruction {
                    address: Address(0x2000),
                    size: 6,
                    mnemonic: "JMP".into(),
                    operands: "qword ptr [0x6b9018]".into(),
                    bytes: vec![0; 6],
                    comment: None,
                    strings: Vec::new(),
                }],
                namespace: vec!["<EXTERNAL>".into()],
                plate: None,
                signature: None,
                decompilation: None,
            });
            let generation = view.analysis_generation;
            view.finish_analysis(generation, "demo".into(), Ok(program), None, window, cx);
        });
        cx.simulate_keystrokes(app.0, "secondary-j");

        cx.dispatch_action(
            app.0,
            ShowReferencesTo {
                to: Address(0x2000),
            },
        );
        cx.read(|cx| {
            let view = app.1.read(cx);
            assert!(view.bottom_tab == BottomTab::References);
            assert!(view.header.read(cx).is_bottom_open());
            let references = &view.panes().unwrap().references;
            assert_eq!(references.read(cx).detail(cx).as_deref(), Some("to strlen"));
        });
    }

    #[gpui::test]
    fn closing_a_binary_focuses_the_window(cx: &mut TestAppContext) {
        let app = launch(cx);
        open(cx, &app, "first");
        let doc = finish_analysis(cx, &app);
        update(cx, &app, |_, window, cx| {
            assert!(doc.read(cx).focus_handle().is_focused(window));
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
