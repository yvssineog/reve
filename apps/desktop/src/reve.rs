use std::path::PathBuf;

use gpui_kit::component::resizable::{h_resizable, resizable_panel, v_resizable};
use gpui_kit::component::spinner::Spinner;
use gpui_kit::component::{ActiveTheme as _, Sizable as _, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use reve_model::{Address, CancellationToken, EngineSession, Program};
use reve_sleigh_decompiler::{OpenedNative, SleighEngine, SleighError};

use crate::ShowReferences;
use crate::ShowReferencesTo;
use crate::ghidra::Ghidra;
use crate::header::Header;
use crate::hud::Hud;
use crate::logo::Logo;
use crate::menu::Section;
use crate::palette::Palette;
use crate::panes::bookmarks::Bookmarks;
use crate::panes::decompile::Decompile;
use crate::panes::functions::Functions;
use crate::panes::listing::Listing;
use crate::panes::references::References;
use crate::panes::symbols::Symbols;
use crate::panes::{note, pane, tab, tabbed};
use crate::recent::RecentStore;
use crate::{
    ClearRecent, CloseBinary, CloseWindow, GoBack, GoForward, GoTo, OpenBinary,
    OpenBinaryInNewWindow, OpenRecent, OpenRecentBinary, Quit, RemoveRecentBinary, RenameFunction,
    ShowCommands, ToggleAppearance, ToggleBookmark, ToggleBottom, ToggleFrameStats, ToggleSidebar,
    WORKSPACE, icon,
};
use crate::{commands, empty, ghidra, go_to, header, menu, panes, recent, rename};

// The main view: the empty screen until a binary is open, then header, body, footer
// stacked top to bottom.
pub(crate) struct Reve {
    // Takes the app's shortcuts when no pane holds focus.
    focus: FocusHandle,
    // Also holds which panels are open.
    header: Entity<Header>,
    screen: Screen,
    // Identifies the only analysis allowed to update this window.
    analysis_generation: u64,
    // Cancels Ghidra when this window's binary changes or the window is dropped.
    analysis_cancellation: Option<CancellationToken>,
    // Redraws this window's home screen when another window changes recents.
    _recent_files: Subscription,
    // Frame stats on the top bar, when shown.
    hud: Option<Hud>,
    // The view the bottom pane shows.
    bottom: Bottom,
}

#[derive(Clone, Copy, PartialEq)]
enum Bottom {
    Functions,
    References,
    Bookmarks,
}

// The animated logo until a binary is open, then the workspace showing it. Opening one
// drops the logo, which stops its animation.
enum Screen {
    Empty(Entity<Logo>),
    Open(Workspace),
}

// An open binary and the panes showing it.
struct Workspace {
    // The selected file, retained for recent-file and reload actions.
    path: PathBuf,
    // The binary's file name.
    name: SharedString,
    analysis: Analysis,
}

// Where Ghidra is with the binary.
enum Analysis {
    Analyzing,
    Done(Box<Panes>),
    // Why, in one line.
    Failed(SharedString),
}

// The analyzed binary, pane by pane.
struct Panes {
    symbols: Entity<Symbols>,
    listing: Entity<Listing>,
    decompile: Entity<Decompile>,
    functions: Entity<Functions>,
    references: Entity<References>,
    bookmarks: Entity<Bookmarks>,
    // Makes the user's edits.
    ghidra: Entity<Ghidra>,
    // Lights the header's Back and Forward while the listing has jumps to walk.
    _history: Subscription,
    // Redraws the footer, which says what Ghidra is doing.
    _ghidra: Subscription,
}

impl Reve {
    // Opens on the empty screen, focused so its I key works without a click first.
    pub(crate) fn new(
        window: &mut Window,
        cx: &mut Context<Self>,
        initial_binary: Option<PathBuf>,
    ) -> Self {
        let focus = cx.focus_handle();
        window.focus(&focus, cx);
        let recent_files = cx.observe_global::<RecentStore>(|_, cx| cx.notify());
        cx.observe_window_activation(window, |_, window, cx| {
            if window.is_window_active() {
                recent::refresh(cx);
            }
        })
        .detach();
        recent::refresh(cx);
        let mut this = Self {
            focus,
            header: cx.new(|_| Header {
                sidebar_open: true,
                bottom_open: true,
                back: false,
                forward: false,
            }),
            screen: Screen::Empty(cx.new(Logo::new)),
            analysis_generation: 0,
            analysis_cancellation: None,
            _recent_files: recent_files,
            // Shown in debug builds; secondary-alt-p toggles them in any build.
            hud: cfg!(debug_assertions).then(Hud::default),
            bottom: Bottom::Functions,
        };
        if let Some(binary) = initial_binary {
            this.open(binary, window, cx);
        }
        this
    }

    // Asks the system's file picker for the binary to analyze; cancelling leaves the empty
    // screen.
    fn open_binary(&mut self, _: &OpenBinary, window: &mut Window, cx: &mut Context<Self>) {
        let picked = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Open".into()),
        });
        cx.spawn_in(window, async move |this, cx| {
            // ponytail: a picker that fails to open (Linux without a portal) is ignored like a cancel.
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

    // Picks a binary and opens it in a separate, independently initialized window.
    fn open_binary_in_new_window(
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
            this.update_in(cx, |_, _, cx| {
                if let Err(error) = crate::window::open(cx, Some(binary.clone())) {
                    eprintln!("opening {} in a new window: {error}", binary.display());
                }
            })
            .ok();
        })
        .detach();
    }

    // Opens the searchable recent-file list from the File menu or command palette.
    fn open_recent(&mut self, _: &OpenRecent, window: &mut Window, cx: &mut Context<Self>) {
        let files = cx.global::<RecentStore>().entries();
        if files.is_empty() {
            return;
        }

        let ink = cx.theme().foreground.opacity(0.64);
        let glyph = |name| icon(name, menu::GLYPH).text_color(ink);
        let mut current_window = Vec::new();
        let mut new_window = Vec::new();
        let mut unavailable = Vec::new();
        for file in files {
            let parent = file
                .path
                .parent()
                .map(|path| path.display().to_string())
                .unwrap_or_default();
            let label = format!("{} — {}", file.name, parent);
            if file.available {
                current_window.push(commands::row(
                    glyph("folder-simple-duotone"),
                    format!("Open {label}"),
                    Box::new(OpenRecentBinary {
                        path: file.path.clone(),
                        in_new_window: false,
                    }),
                    window,
                    cx,
                ));
                new_window.push(commands::row(
                    glyph("folder-simple-duotone"),
                    format!("Open {label} in New Window"),
                    Box::new(OpenRecentBinary {
                        path: file.path,
                        in_new_window: true,
                    }),
                    window,
                    cx,
                ));
            } else {
                unavailable.push(commands::row(
                    glyph("folder-simple-duotone"),
                    format!("Remove missing {label}"),
                    Box::new(RemoveRecentBinary { path: file.path }),
                    window,
                    cx,
                ));
            }
        }

        commands::open(
            vec![
                Section {
                    heading: "Open in this window",
                    rows: current_window,
                },
                Section {
                    heading: "Open in new window",
                    rows: new_window,
                },
                Section {
                    heading: "Unavailable",
                    rows: unavailable,
                },
            ],
            window,
            cx,
        );
    }

    // Opens a selected recent path in this window or a new one.
    fn open_recent_binary(
        &mut self,
        action: &OpenRecentBinary,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !action.path.is_file() {
            eprintln!(
                "recent binary is no longer available: {}",
                action.path.display()
            );
            recent::refresh(cx);
            return;
        }
        if action.in_new_window {
            if let Err(error) = crate::window::open(cx, Some(action.path.clone())) {
                eprintln!("opening {} in a new window: {error}", action.path.display());
            }
        } else {
            self.open(action.path.clone(), window, cx);
        }
    }

    // Removes a recent path without affecting any currently open window.
    fn remove_recent_binary(
        &mut self,
        action: &RemoveRecentBinary,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Err(error) = cx.global_mut::<RecentStore>().remove(&action.path) {
            eprintln!(
                "could not remove recent binary {}: {error}",
                action.path.display()
            );
        }
        cx.notify();
    }

    // Clears the recent paths while leaving open windows alone.
    fn clear_recent(&mut self, _: &ClearRecent, _: &mut Window, cx: &mut Context<Self>) {
        if let Err(error) = cx.global_mut::<RecentStore>().clear() {
            eprintln!("could not clear recent binaries: {error}");
        }
        cx.notify();
    }

    // Shows `binary` and starts analyzing it.
    fn open(&mut self, binary: PathBuf, window: &mut Window, cx: &mut Context<Self>) {
        if let Err(error) = cx.global_mut::<RecentStore>().record(&binary) {
            eprintln!("could not save recent binary {}: {error}", binary.display());
        }
        recent::refresh(cx);
        let name = SharedString::from(
            binary
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_else(|| binary.display().to_string()),
        );
        window.set_window_title(name.as_ref());
        let workspace = Workspace {
            path: binary.clone(),
            name: name.clone(),
            analysis: Analysis::Analyzing,
        };
        self.show(Screen::Open(workspace), window, cx);
        let cancellation = CancellationToken::new();
        self.analysis_cancellation = Some(cancellation.clone());
        let generation = self.analysis_generation;
        Self::analyze(binary, name, generation, cancellation, window, cx);
    }

    // Replaces the screen, stopping the analysis for the old one. Any listing goes with it,
    // focus included, so the main view takes focus to keep the window's shortcuts working,
    // and Back and Forward go dark until a new listing has history.
    fn show(&mut self, screen: Screen, window: &mut Window, cx: &mut Context<Self>) {
        self.cancel_analysis();
        if let Some(panes) = self.panes() {
            // GPUI releases the old panes only after this update, and opening the same binary
            // again must find its Ghidra gone.
            panes.ghidra.update(cx, |ghidra, _| ghidra.close());
        }
        self.analysis_generation = self.analysis_generation.wrapping_add(1);
        self.screen = screen;
        window.focus(&self.focus, cx);
        self.header.update(cx, |header, cx| {
            header.back = false;
            header.forward = false;
            cx.notify();
        });
        cx.notify();
    }

    fn cancel_analysis(&mut self) {
        if let Some(cancellation) = self.analysis_cancellation.take() {
            cancellation.cancel();
        }
    }

    fn analyze(
        binary: PathBuf,
        name: SharedString,
        generation: u64,
        cancellation: CancellationToken,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let analysis = cx.background_spawn(async move {
            if cancellation.is_cancelled() {
                return (Err(SleighError::Cancelled), None);
            }
            let Some(engine) = SleighEngine::discover() else {
                return (
                    Err(SleighError::Unavailable(
                        "Decompiler not found. Run `python3 scripts/bootstrap.py` first.".into(),
                    )),
                    None,
                );
            };
            match engine.open(&binary) {
                Ok(OpenedNative { program, session }) => {
                    if cancellation.is_cancelled() {
                        let _ = Box::new(session).close();
                        return (Err(SleighError::Cancelled), None);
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
                this.analyzed(generation, name, result, session, window, cx)
            })
            .ok();
        })
        .detach();
    }

    // Drops this window's binary panes and returns it to the home screen.
    fn close_binary(&mut self, _: &CloseBinary, window: &mut Window, cx: &mut Context<Self>) {
        if matches!(&self.screen, Screen::Open(_)) {
            window.set_window_title("rêve");
            self.show(Screen::Empty(cx.new(Logo::new)), window, cx);
            self.header.update(cx, |header, cx| {
                header.sidebar_open = true;
                header.bottom_open = true;
                cx.notify();
            });
        }
    }

    fn close_window(&mut self, _: &CloseWindow, window: &mut Window, cx: &mut Context<Self>) {
        let is_last_window = cx.windows().len() <= 1;
        // The final window is removed as part of GPUI application shutdown.
        if is_last_window {
            self.cancel_analysis();
            cx.quit();
            return;
        }
        window.remove_window();
    }

    // What the command palette offers on this screen, worded for how things stand. Glyphs
    // take the header tools' ink; the appearance glyph keeps its hue.
    fn commands(&self, window: &Window, cx: &App) -> Vec<Section> {
        let ink = cx.theme().foreground.opacity(0.64);
        let glyph = |name| icon(name, menu::GLYPH).text_color(ink);
        let command = |icon, label, action| commands::row(icon, label, action, window, cx);
        let (mut navigate, mut annotate, mut view, mut files, mut reve) =
            (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
        files.extend([
            command(
                glyph("folder-simple-duotone"),
                "Open binary",
                Box::new(OpenBinary),
            ),
            command(
                glyph("folder-simple-duotone"),
                "Open binary in new window",
                Box::new(OpenBinaryInNewWindow),
            ),
        ]);
        if !cx.global::<RecentStore>().entries().is_empty() {
            files.push(command(
                glyph("folder-simple-duotone"),
                "Open recent",
                Box::new(OpenRecent),
            ));
        }
        match &self.screen {
            Screen::Empty(_) => {}
            Screen::Open(_) => {
                files.push(command(
                    glyph("sign-out-duotone"),
                    "Close binary",
                    Box::new(CloseBinary),
                ));
                if let Some(listing) = self.listing() {
                    let listing = listing.read(cx);
                    navigate = vec![
                        command(
                            glyph("magnifying-glass"),
                            "Go to address or symbol",
                            Box::new(GoTo),
                        ),
                        command(glyph("caret-left"), "Go back", Box::new(GoBack)),
                        command(glyph("caret-right"), "Go forward", Box::new(GoForward)),
                    ];
                    navigate.push(commands::row(
                        glyph("arrows-left-right-duotone"),
                        format!("Show references to {}", listing.label(listing.subject())),
                        Box::new(ShowReferences),
                        window,
                        cx,
                    ));
                    annotate.extend([
                        command(
                            glyph("function-duotone"),
                            "Rename function",
                            Box::new(RenameFunction),
                        ),
                        command(
                            glyph("cpu-duotone"),
                            "Comment instruction",
                            Box::new(panes::listing::Comment),
                        ),
                    ]);
                    let bookmarked = listing.bookmarked(listing.address());
                    annotate.push(command(
                        glyph("bookmark-simple-duotone"),
                        if bookmarked {
                            "Remove bookmark"
                        } else {
                            "Bookmark instruction"
                        },
                        Box::new(ToggleBookmark),
                    ));
                }
                let header = self.header.read(cx);
                view.extend([
                    command(
                        header::sidebar_glyph(header.sidebar_open, menu::GLYPH).text_color(ink),
                        header::sidebar_label(header.sidebar_open),
                        Box::new(ToggleSidebar),
                    ),
                    command(
                        header::bottom_glyph(header.bottom_open, menu::GLYPH).text_color(ink),
                        header::bottom_label(header.bottom_open),
                        Box::new(ToggleBottom),
                    ),
                ]);
            }
        }
        let dark = cx.theme().mode.is_dark();
        let stats = if self.hud.is_some() {
            "Hide frame stats"
        } else {
            "Show frame stats"
        };
        view.extend([
            command(
                header::appearance_glyph(dark, menu::GLYPH),
                header::appearance_label(dark),
                Box::new(ToggleAppearance),
            ),
            command(glyph("gauge-duotone"), stats, Box::new(ToggleFrameStats)),
        ]);
        reve.push(command(
            glyph("sign-out-duotone"),
            "Quit rêve",
            Box::new(Quit),
        ));
        reve.push(command(
            glyph("sign-out-duotone"),
            "Close window",
            Box::new(CloseWindow),
        ));
        vec![
            Section {
                heading: "Navigate",
                rows: navigate,
            },
            Section {
                heading: "Annotate",
                rows: annotate,
            },
            Section {
                heading: "Files",
                rows: files,
            },
            Section {
                heading: "View",
                rows: view,
            },
            Section {
                heading: "rêve",
                rows: reve,
            },
        ]
    }

    // The panes, once Ghidra is done with the binary.
    fn panes(&self) -> Option<&Panes> {
        match &self.screen {
            Screen::Open(Workspace {
                analysis: Analysis::Done(panes),
                ..
            }) => Some(&**panes),
            _ => None,
        }
    }

    fn listing(&self) -> Option<Entity<Listing>> {
        self.panes().map(|panes| panes.listing.clone())
    }

    fn show_references_to(&mut self, to: Address, cx: &mut Context<Self>) {
        if let Some(panes) = self.panes() {
            let references = panes.references.clone();
            references.update(cx, |references, cx| references.show(to, cx));
            self.bottom = Bottom::References;
            self.header.update(cx, |header, cx| {
                header.bottom_open = true;
                cx.notify();
            });
            cx.notify();
        }
    }

    fn analyzed(
        &mut self,
        generation: u64,
        name: SharedString,
        result: Result<Program, SleighError>,
        mut session: Option<Box<dyn EngineSession>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if generation != self.analysis_generation {
            return;
        }
        self.analysis_cancellation = None;
        if matches!(&result, Err(SleighError::Cancelled)) {
            return;
        }
        let Screen::Open(workspace) = &mut self.screen else {
            return;
        };
        let path = workspace.path.clone();
        workspace.analysis = match result {
            Err(error) => {
                eprintln!("analyzing {}: {error}", path.display());
                Analysis::Failed(error.to_string().into())
            }
            Ok(program) if program.functions.iter().all(|f| f.instructions.is_empty()) => {
                Analysis::Failed(format!("No code found in {name}").into())
            }
            Ok(program) => {
                let updates = session.as_mut().and_then(|s| s.updates());
                let ghidra = cx.new(|_| Ghidra::new(session));
                let listing = cx.new(|cx| Listing::new(program, ghidra.clone(), updates, cx));
                let symbols = cx.new(|cx| Symbols::new(listing.clone(), cx));
                let decompile = cx.new(|cx| Decompile::new(listing.clone(), cx));
                let functions = cx.new(|cx| Functions::new(listing.clone(), cx));
                let references = cx.new(|cx| References::new(listing.clone(), cx));
                let bookmarks = cx.new(|cx| Bookmarks::new(listing.clone(), cx));
                let history = cx.observe(&listing, |this, listing, cx| {
                    let listing = listing.read(cx);
                    let walkable = (listing.can_go_back(), listing.can_go_forward());
                    this.header.update(cx, |header, cx| {
                        if (header.back, header.forward) != walkable {
                            (header.back, header.forward) = walkable;
                            cx.notify();
                        }
                    });
                });
                if self.focus.is_focused(window) {
                    window.focus(&listing.focus_handle(cx), cx);
                }
                Analysis::Done(Box::new(Panes {
                    symbols,
                    listing,
                    decompile,
                    functions,
                    references,
                    bookmarks,
                    _ghidra: cx.observe(&ghidra, |_, _, cx| cx.notify()),
                    ghidra,
                    _history: history,
                }))
            }
        };
        cx.notify();
    }
}

impl Drop for Reve {
    fn drop(&mut self) {
        self.cancel_analysis();
    }
}

impl Render for Reve {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        // Before the screen renders, so the frame's time covers it.
        let hud = self.hud.as_mut().map(|hud| hud.frame(window, cx));
        div()
            .size_full()
            .relative()
            .on_action(cx.listener(|this, _: &ShowCommands, window, cx| {
                commands::open(this.commands(window, cx), window, cx)
            }))
            .on_action(cx.listener(|this, _: &ToggleFrameStats, _, cx| {
                this.hud = match this.hud {
                    Some(_) => None,
                    None => Some(Hud::default()),
                };
                cx.notify();
            }))
            .on_action(cx.listener(Self::open_binary))
            .on_action(cx.listener(Self::open_binary_in_new_window))
            .on_action(cx.listener(Self::open_recent))
            .on_action(cx.listener(Self::open_recent_binary))
            .on_action(cx.listener(Self::remove_recent_binary))
            .on_action(cx.listener(Self::clear_recent))
            .on_action(cx.listener(Self::close_binary))
            .on_action(cx.listener(Self::close_window))
            .child(self.screen(window, cx))
            .children(hud)
    }
}

impl Reve {
    // The empty screen until a binary is open, then the workspace.
    fn screen(&mut self, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let workspace = match &self.screen {
            Screen::Empty(logo) => {
                return empty::screen(
                    logo.clone(),
                    cx.global::<RecentStore>().entries(),
                    window,
                    cx,
                )
                .track_focus(&self.focus)
                .key_context(empty::CONTEXT)
                .into_any_element();
            }
            Screen::Open(workspace) => workspace,
        };
        let &Header {
            sidebar_open,
            bottom_open,
            ..
        } = self.header.read(cx);
        let palette = Palette::of(cx);
        let theme = cx.theme();
        let panes = match &workspace.analysis {
            Analysis::Done(panes) => Some(&**panes),
            _ => None,
        };
        // A pane's view under its header, or a note until the analysis is done. Each view is
        // cached, so a frame redraws only the panes that changed.
        let body = |view: fn(&Panes) -> AnyView| match panes {
            Some(panes) => view(panes)
                .cached(StyleRefinement::default().flex_1().min_h_0().w_full())
                .into_any_element(),
            None => note("Not ready.", cx).into_any_element(),
        };
        let decompiled = panes.map(|panes| panes.decompile.read(cx).name());
        let referenced = panes
            .filter(|_| self.bottom == Bottom::References)
            .and_then(|panes| panes.references.read(cx).detail(cx));
        // Footer text that gives way first when the window is narrow.
        let line = |text: SharedString| div().min_w_0().truncate().child(text);

        // The Symbol Tree, on the chrome tint. Keeps its width when the window resizes.
        let sidebar = resizable_panel()
            .visible(sidebar_open)
            .size(px(264.))
            .size_range(px(200.)..px(480.))
            .fixed()
            .child(
                v_resizable("sidebar").child(
                    pane(
                        theme,
                        "tree-structure-duotone",
                        palette.symbol,
                        "Symbol Tree",
                        Some(workspace.name.clone()),
                    )
                    .child(body(|panes| panes.symbols.clone().into())),
                ),
            );

        // Listing beside Decompile over the Functions window, on the darker content tint.
        // Functions keeps its height when the window resizes.
        let main = resizable_panel().bg(theme.background).child(
            v_resizable("main")
                .child(
                    resizable_panel().child(
                        h_resizable("code")
                            .child(
                                pane(theme, "cpu-duotone", palette.mnemonic, "Listing", None)
                                    .child(body(|panes| panes.listing.clone().into())),
                            )
                            .child(
                                pane(
                                    theme,
                                    "brackets-curly-duotone",
                                    palette.string,
                                    "Decompile",
                                    decompiled,
                                )
                                .child(body(|panes| panes.decompile.clone().into())),
                            ),
                    ),
                )
                .child(
                    tabbed(
                        theme,
                        [
                            (Bottom::Functions, "function-duotone", "Functions"),
                            (
                                Bottom::References,
                                "arrows-left-right-duotone",
                                "References",
                            ),
                            (Bottom::Bookmarks, "bookmark-simple-duotone", "Bookmarks"),
                        ]
                        .map(|(view, glyph, title)| {
                            tab(glyph, palette.symbol, title, self.bottom == view).on_click(
                                cx.listener(move |this, _, _, cx| {
                                    this.bottom = view;
                                    cx.notify();
                                }),
                            )
                        }),
                        referenced,
                    )
                    .visible(bottom_open)
                    .size(px(210.))
                    .size_range(px(120.)..px(480.))
                    .fixed()
                    .child(match self.bottom {
                        Bottom::Functions => body(|panes| panes.functions.clone().into()),
                        Bottom::References => body(|panes| panes.references.clone().into()),
                        Bottom::Bookmarks => body(|panes| panes.bookmarks.clone().into()),
                    }),
                ),
        );

        v_flex()
            .size_full()
            .bg(theme.title_bar)
            .track_focus(&self.focus)
            .key_context(WORKSPACE)
            .on_action(cx.listener(|this, _: &GoTo, window, cx| {
                if let Some(listing) = this.listing() {
                    go_to::open(listing, window, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &GoBack, _, cx| {
                if let Some(listing) = this.listing() {
                    listing.update(cx, Listing::back);
                }
            }))
            .on_action(cx.listener(|this, _: &GoForward, _, cx| {
                if let Some(listing) = this.listing() {
                    listing.update(cx, Listing::forward);
                }
            }))
            .on_action(cx.listener(|this, _: &ToggleBookmark, _, cx| {
                if let Some(listing) = this.listing() {
                    listing.update(cx, Listing::toggle_bookmark);
                }
            }))
            .on_action(cx.listener(|this, _: &ShowReferences, _, cx| {
                if let Some(listing) = this.listing() {
                    let to = listing.read(cx).subject();
                    this.show_references_to(to, cx);
                }
            }))
            .on_action(cx.listener(|this, action: &ShowReferencesTo, _, cx| {
                this.show_references_to(action.to, cx);
            }))
            .on_action(cx.listener(|this, _: &RenameFunction, window, cx| {
                if let Some(panes) = this.panes() {
                    let (listing, ghidra) = (panes.listing.clone(), panes.ghidra.clone());
                    rename::open(listing, ghidra, window, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &ToggleSidebar, _, cx| {
                this.header.update(cx, |header, cx| {
                    header.sidebar_open = !header.sidebar_open;
                    cx.notify();
                })
            }))
            .on_action(cx.listener(|this, _: &ToggleBottom, _, cx| {
                this.header.update(cx, |header, cx| {
                    header.bottom_open = !header.bottom_open;
                    cx.notify();
                })
            }))
            // Keep this view uncached: GPUI registers the Windows caption-button hit areas
            // during paint, and a cached header would draw the icons without registering them.
            .child(self.header.clone())
            // Dividers between panes are hairlines that can be dragged.
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .child(h_resizable("body").child(sidebar).child(main)),
            )
            // Footer: the analysis status, the one place it shows.
            .child(
                h_flex()
                    .h(px(28.))
                    .px_3()
                    .gap_2()
                    .border_t_1()
                    .border_color(theme.border)
                    .text_xs()
                    .text_color(palette.fg_3)
                    .map(|footer| match &workspace.analysis {
                        Analysis::Analyzing => footer
                            .child(Spinner::new().with_size(px(12.)).color(palette.fg_3))
                            .child(line(format!("Analyzing {}…", workspace.name).into())),
                        // The binary, its architecture and its function count, each its own field.
                        Analysis::Done(panes) => {
                            let program = panes.listing.read(cx).program();
                            footer
                                .gap_4()
                                .child(line(workspace.name.clone()))
                                .child(
                                    div()
                                        .flex_none()
                                        .font_family(theme.mono_font_family.clone())
                                        .child(program.architecture.clone()),
                                )
                                .child(
                                    div()
                                        .flex_none()
                                        .child(format!("{} functions", program.functions.len())),
                                )
                                .map(|footer| match panes.ghidra.read(cx).status() {
                                    ghidra::Status::Ready => footer,
                                    ghidra::Status::Editing(doing) => footer
                                        .child(
                                            Spinner::new().with_size(px(12.)).color(palette.fg_3),
                                        )
                                        .child(line(format!("{doing}…").into())),
                                    ghidra::Status::Edited(said) => {
                                        footer.children(said.iter().cloned().map(line))
                                    }
                                    ghidra::Status::Failed(why) => {
                                        footer.child(line(why.clone()).text_color(theme.danger))
                                    }
                                })
                        }
                        Analysis::Failed(why) => footer.child(line(why.clone())),
                    }),
            )
            .into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use gpui_kit::{
        AnyWindowHandle, AppContext as _, Context, Entity, Focusable as _, TestAppContext, Window,
    };
    use reve_model::{Address, Decompilation, Function, Instruction, Program};

    use super::{Reve, Screen};
    use crate::ShowReferencesTo;
    use crate::panes::listing::Listing;
    use crate::recent::RecentStore;
    use crate::{CloseBinary, bind_keys, menu, panes, window};

    type ReveWindow = (AnyWindowHandle, Entity<Reve>);

    // One function of two instructions, so going from one to the other is a jump Back returns from.
    fn program() -> Program {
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
            format: "ELF".into(),
            architecture: "AARCH64:LE:64:v8A".into(),
            address_size_bits: 64,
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

    // A rêve window as `main` opens it, with the app's shortcuts and an in-memory recent list.
    fn launch(cx: &mut TestAppContext) -> ReveWindow {
        cx.update(|cx| {
            gpui_kit::init(cx);
            panes::listing::init(cx);
            menu::init(cx);
            bind_keys(cx);
            cx.set_global(RecentStore::load(None));
            window::open(cx, None).unwrap()
        })
    }

    fn update<R>(
        cx: &mut TestAppContext,
        (window, reve): &ReveWindow,
        f: impl FnOnce(&mut Reve, &mut Window, &mut Context<Reve>) -> R,
    ) -> R {
        cx.update_window(*window, |_, window, cx| {
            reve.update(cx, |reve, cx| f(reve, window, cx))
        })
        .unwrap()
    }

    // Opens `binary` and cancels its analysis at once, so Ghidra never runs; `finish_analysis`
    // stands in for its result.
    fn open(cx: &mut TestAppContext, app: &ReveWindow, binary: &str) {
        update(cx, app, |reve, window, cx| {
            reve.open(binary.into(), window, cx);
            reve.cancel_analysis();
        });
    }

    fn finish_analysis(cx: &mut TestAppContext, app: &ReveWindow) -> Entity<Listing> {
        update(cx, app, |reve, window, cx| {
            let generation = reve.analysis_generation;
            reve.analyzed(generation, "demo".into(), Ok(program()), None, window, cx);
            reve.listing().expect("the analysis shows a listing")
        })
    }

    // Whether Back and Forward are lit.
    fn history(cx: &TestAppContext, (_, reve): &ReveWindow) -> (bool, bool) {
        cx.read(|cx| {
            let header = reve.read(cx).header.read(cx);
            (header.back, header.forward)
        })
    }

    #[gpui::test]
    fn replacing_or_closing_a_binary_cancels_its_analysis(cx: &mut TestAppContext) {
        let app = launch(cx);
        let analyze = |cx: &mut TestAppContext, binary: &str| {
            update(cx, &app, |reve, window, cx| {
                reve.open(binary.into(), window, cx);
                reve.analysis_cancellation.clone().unwrap()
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
        let listing = finish_analysis(cx, &app);
        update(cx, &app, |_, window, cx| {
            assert!(listing.focus_handle(cx).is_focused(window));
            listing.update(cx, |listing, cx| listing.go_to(Address(0x1004), cx));
        });
        assert_eq!(history(cx, &app), (true, false), "the jump lights Back");

        open(cx, &app, "second");
        update(cx, &app, |reve, window, _| {
            assert!(
                reve.focus.is_focused(window),
                "the dropped listing's focus moves to the window"
            );
        });
        assert_eq!(history(cx, &app), (false, false), "while analyzing");
        cx.simulate_keystrokes(app.0, "secondary-b");
        assert!(
            cx.read(|cx| !app.1.read(cx).header.read(cx).sidebar_open),
            "shortcuts reach the window without a click"
        );

        let listing = finish_analysis(cx, &app);
        update(cx, &app, |_, window, cx| {
            assert!(
                listing.focus_handle(cx).is_focused(window),
                "the new listing takes focus"
            );
        });
        assert_eq!(history(cx, &app), (false, false), "after analyzing");
    }

    #[gpui::test]
    fn a_streamed_decompilation_fills_the_listing_and_is_no_edit(cx: &mut TestAppContext) {
        let app = launch(cx);
        open(cx, &app, "first");
        let listing = finish_analysis(cx, &app);
        let streamed = Decompilation {
            signature: "int main(void)".into(),
            ..Decompilation::default()
        };
        update(cx, &app, |_, _, cx| {
            listing.update(cx, |listing, cx| {
                listing.fill(vec![(Address(0x1000), streamed.clone())], cx);
            });
        });
        cx.read(|cx| {
            let listing = listing.read(cx);
            assert_eq!(listing.function().decompilation, Some(streamed));
            assert_eq!(
                (listing.filled(), listing.edits()),
                (1, 0),
                "panes that follow edits don't draw again"
            );
        });
    }

    #[gpui::test]
    fn x_opens_the_references_to_the_cursors_function(cx: &mut TestAppContext) {
        let app = launch(cx);
        open(cx, &app, "first");
        finish_analysis(cx, &app);
        cx.simulate_keystrokes(app.0, "secondary-j");
        cx.simulate_keystrokes(app.0, "x");
        cx.read(|cx| {
            let reve = app.1.read(cx);
            assert!(reve.bottom == super::Bottom::References);
            assert!(reve.header.read(cx).bottom_open, "the bottom pane opens");
            let references = &reve.panes().unwrap().references;
            assert_eq!(references.read(cx).detail(cx).as_deref(), Some("to main"));
        });
    }

    #[gpui::test]
    fn showing_references_to_an_address_opens_its_list(cx: &mut TestAppContext) {
        let app = launch(cx);
        open(cx, &app, "first");
        update(cx, &app, |reve, window, cx| {
            let mut program = program();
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
            let generation = reve.analysis_generation;
            reve.analyzed(generation, "demo".into(), Ok(program), None, window, cx);
        });
        cx.simulate_keystrokes(app.0, "secondary-j");

        cx.dispatch_action(
            app.0,
            ShowReferencesTo {
                to: Address(0x2000),
            },
        );
        cx.read(|cx| {
            let reve = app.1.read(cx);
            assert!(reve.bottom == super::Bottom::References);
            assert!(reve.header.read(cx).bottom_open, "the bottom pane opens");
            let references = &reve.panes().unwrap().references;
            assert_eq!(references.read(cx).detail(cx).as_deref(), Some("to strlen"));
        });
    }

    #[gpui::test]
    fn replacing_the_program_preserves_cursor_and_history_and_refreshes_panes(
        cx: &mut TestAppContext,
    ) {
        let app = launch(cx);
        open(cx, &app, "first");
        let listing = finish_analysis(cx, &app);
        update(cx, &app, |_, _, cx| {
            listing.update(cx, |listing, cx| listing.go_to(Address(0x1004), cx));
        });
        assert_eq!(history(cx, &app), (true, false));

        let mut upgraded = program();
        upgraded.functions[0].name = "real_main".into();
        upgraded.functions[0].plate = Some("upgraded plate".into());
        update(cx, &app, |_, _, cx| {
            listing.update(cx, |listing, cx| listing.replace(upgraded, cx));
        });
        cx.read(|cx| {
            let listing = listing.read(cx);
            assert_eq!(listing.address(), Address(0x1004));
            assert_eq!(listing.function().name, "real_main");
            assert_eq!(listing.edits(), 1, "all observing panes sync");
            assert!(listing.can_go_back());
        });
        update(cx, &app, |_, _, cx| {
            listing.update(cx, |listing, cx| listing.back(cx));
        });
        cx.read(|cx| {
            assert_eq!(listing.read(cx).address(), Address(0x1000));
        });
    }

    #[gpui::test]
    fn closing_a_binary_focuses_the_window(cx: &mut TestAppContext) {
        let app = launch(cx);
        open(cx, &app, "first");
        let listing = finish_analysis(cx, &app);
        update(cx, &app, |_, window, cx| {
            assert!(listing.focus_handle(cx).is_focused(window));
        });

        cx.dispatch_action(app.0, CloseBinary);
        update(cx, &app, |reve, window, _| {
            assert!(matches!(reve.screen, Screen::Empty(_)));
            assert!(
                reve.focus.is_focused(window),
                "the dropped listing's focus moves to the window"
            );
        });
        cx.simulate_keystrokes(app.0, "secondary-o");
        assert!(
            cx.did_prompt_for_paths(),
            "shortcuts reach the window without a click"
        );
    }
}
