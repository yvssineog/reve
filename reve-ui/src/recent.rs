//! Persistent, app-wide list of recently selected binaries.

use std::{
    collections::HashSet,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

use gpui_kit::{App, Global};
use serde::{Deserialize, Serialize};

const SETTINGS_VERSION: u32 = 1;
const MAX_RECENT_FILES: usize = 10;

/// One path in the recent-file list, with presentation details computed on read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecentFile {
    /// Canonical path when the selected file still exists.
    pub path: PathBuf,
    /// File name shown in the UI, falling back to the full path if needed.
    pub name: String,
    /// Whether the binary was on disk at the last [`refresh`].
    pub available: bool,
}

/// Shared recent-file state for every window in the application.
pub struct RecentStore {
    settings_path: Option<PathBuf>,
    paths: Vec<PathBuf>,
    // The paths that weren't files at the last `refresh`, so rendering never waits on the disk.
    missing: HashSet<PathBuf>,
}

impl Global for RecentStore {}

impl RecentStore {
    /// Load recent files from `settings_path`, usually [`settings_path()`]. `None` keeps the
    /// list in memory only.
    ///
    /// Missing, unreadable, malformed, or unsupported settings start with an
    /// empty list so they never prevent the UI from launching.
    pub fn load(settings_path: Option<PathBuf>) -> Self {
        let paths = match settings_path.as_deref().map(read_paths) {
            Some(Ok(paths)) => paths,
            Some(Err(error)) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
            Some(Err(error)) => {
                eprintln!("could not load recent binaries: {error}");
                Vec::new()
            }
            None => Vec::new(),
        };

        Self {
            settings_path,
            paths: normalize_paths(paths),
            missing: HashSet::new(),
        }
    }

    /// Return a snapshot suitable for displaying in the UI.
    pub fn entries(&self) -> Vec<RecentFile> {
        self.paths
            .iter()
            .map(|path| RecentFile {
                path: path.clone(),
                name: path
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_else(|| path.display().to_string()),
                available: !self.missing.contains(path),
            })
            .collect()
    }

    /// Put a selected binary first, remove any duplicate, and persist the list.
    ///
    /// Existing files are canonicalized so selecting the same binary through a
    /// different relative path or symlink does not add a duplicate. If the
    /// file has disappeared already, its selected path is still retained.
    pub fn record(&mut self, selected_path: impl AsRef<Path>) -> io::Result<()> {
        let selected_path = selected_path.as_ref();
        let path = fs::canonicalize(selected_path).unwrap_or_else(|_| selected_path.to_path_buf());
        self.paths.retain(|existing| !same_path(existing, &path));
        self.paths.insert(0, path);
        self.paths.truncate(MAX_RECENT_FILES);
        self.persist()
    }

    /// Remove `stored_path`, a path from [`Self::entries`], whatever is at it on disk now.
    pub fn remove(&mut self, stored_path: &Path) -> io::Result<()> {
        self.paths
            .retain(|existing| !same_path(existing, stored_path));
        self.persist()
    }

    /// Remove all recent binaries.
    pub fn clear(&mut self) -> io::Result<()> {
        self.paths.clear();
        self.persist()
    }

    fn persist(&self) -> io::Result<()> {
        let Some(settings_path) = &self.settings_path else {
            // Keep the list usable in this session even on systems without a
            // conventional per-user configuration directory.
            return Ok(());
        };
        let parent = settings_path.parent().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "settings path has no parent")
        })?;
        fs::create_dir_all(parent)?;

        let settings = SettingsFile {
            version: SETTINGS_VERSION,
            paths: &self.paths,
        };
        let bytes = serde_json::to_vec_pretty(&settings).map_err(io::Error::other)?;
        let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
        temporary.write_all(&bytes)?;
        temporary.as_file().sync_all()?;
        temporary
            .persist(settings_path)
            .map(|_| ())
            .map_err(|error| error.error)
    }
}

/// Rechecks which recent files exist on the background executor, then updates the list.
pub fn refresh(cx: &mut App) {
    let paths = cx.global::<RecentStore>().paths.clone();
    let missing = cx.background_executor().spawn(async move {
        paths
            .into_iter()
            .filter(|path| !path.is_file())
            .collect::<HashSet<_>>()
    });
    cx.spawn(async move |cx| {
        let missing = missing.await;
        cx.update_global(|store: &mut RecentStore, _| store.missing = missing);
    })
    .detach();
}

#[derive(Serialize)]
struct SettingsFile<'a> {
    version: u32,
    paths: &'a [PathBuf],
}

#[derive(Deserialize)]
struct LoadedSettings {
    version: u32,
    paths: Vec<PathBuf>,
}

/// Where the recent list lives in the user's app configuration directory.
pub fn settings_path() -> Option<PathBuf> {
    dirs::config_dir().map(|directory| directory.join("rêve").join("settings.json"))
}

fn read_paths(path: &Path) -> io::Result<Vec<PathBuf>> {
    let bytes = fs::read(path)?;
    let settings: LoadedSettings = serde_json::from_slice(&bytes)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    if settings.version != SETTINGS_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported settings version {}", settings.version),
        ));
    }
    Ok(settings.paths)
}

fn normalize_paths(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut normalized: Vec<PathBuf> = Vec::with_capacity(paths.len().min(MAX_RECENT_FILES));
    for path in paths {
        if normalized
            .iter()
            .all(|existing| !same_path(existing, &path))
        {
            normalized.push(path);
            if normalized.len() == MAX_RECENT_FILES {
                break;
            }
        }
    }
    normalized
}

#[cfg(windows)]
fn same_path(left: &Path, right: &Path) -> bool {
    left.to_string_lossy()
        .eq_ignore_ascii_case(&right.to_string_lossy())
}

#[cfg(not(windows))]
fn same_path(left: &Path, right: &Path) -> bool {
    left == right
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use gpui_kit::TestAppContext;

    use super::{MAX_RECENT_FILES, RecentStore, refresh};

    // A file in `dir`, by the canonical path the store records.
    fn binary(dir: &Path, name: &str) -> PathBuf {
        let path = dir.join(name);
        fs::write(&path, name).unwrap();
        fs::canonicalize(path).unwrap()
    }

    fn paths(store: &RecentStore) -> Vec<PathBuf> {
        store.entries().into_iter().map(|file| file.path).collect()
    }

    #[test]
    fn record_puts_the_latest_first_and_drops_its_older_duplicate() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (binary(dir.path(), "a"), binary(dir.path(), "b"));
        let mut store = RecentStore::load(None);

        store.record(&a).unwrap();
        store.record(&b).unwrap();
        assert_eq!(paths(&store), [b.clone(), a.clone()]);

        store.record(dir.path().join(".").join("a")).unwrap();
        assert_eq!(paths(&store), [a, b], "another spelling of a moves it up");
    }

    #[test]
    fn record_keeps_the_ten_latest() {
        let dir = tempfile::tempdir().unwrap();
        let recorded: Vec<_> = (0..=MAX_RECENT_FILES)
            .map(|ix| binary(dir.path(), &ix.to_string()))
            .collect();
        let mut store = RecentStore::load(None);
        for path in &recorded {
            store.record(path).unwrap();
        }

        let kept: Vec<_> = recorded[1..].iter().rev().cloned().collect();
        assert_eq!(MAX_RECENT_FILES, 10);
        assert_eq!(paths(&store), kept, "the oldest falls off");
    }

    #[test]
    fn the_list_persists_across_loads() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (binary(dir.path(), "a"), binary(dir.path(), "b"));
        let settings = dir.path().join("config").join("settings.json");
        let mut store = RecentStore::load(Some(settings.clone()));

        store.record(&a).unwrap();
        store.record(&b).unwrap();
        assert_eq!(paths(&RecentStore::load(Some(settings.clone()))), [b, a]);

        store.clear().unwrap();
        assert!(paths(&RecentStore::load(Some(settings))).is_empty());
    }

    #[test]
    fn remove_drops_an_entry_whose_file_was_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (binary(dir.path(), "a"), binary(dir.path(), "b"));
        let settings = dir.path().join("settings.json");
        let mut store = RecentStore::load(Some(settings.clone()));
        store.record(&b).unwrap();
        store.record(&a).unwrap();
        fs::remove_file(&a).unwrap();

        store.remove(&a).unwrap();

        assert_eq!(paths(&store), std::slice::from_ref(&b));
        assert_eq!(paths(&RecentStore::load(Some(settings))), [b]);
    }

    #[cfg(unix)]
    #[test]
    fn remove_drops_an_entry_whose_file_became_a_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (binary(dir.path(), "a"), binary(dir.path(), "b"));
        let settings = dir.path().join("settings.json");
        let mut store = RecentStore::load(Some(settings.clone()));
        store.record(&b).unwrap();
        store.record(&a).unwrap();
        fs::remove_file(&a).unwrap();
        std::os::unix::fs::symlink(&b, &a).unwrap();

        store.remove(&a).unwrap();

        assert_eq!(
            paths(&store),
            std::slice::from_ref(&b),
            "a goes, and b, its target, stays"
        );
        assert_eq!(paths(&RecentStore::load(Some(settings))), [b]);
    }

    #[test]
    fn entries_show_availability_from_the_last_background_check() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (binary(dir.path(), "a"), binary(dir.path(), "b"));
        let mut store = RecentStore::load(None);
        store.record(&a).unwrap();
        store.record(&b).unwrap();
        let mut cx = TestAppContext::single();
        cx.set_global(store);
        let available = |cx: &TestAppContext| {
            cx.read_global(|store: &RecentStore, _| {
                store
                    .entries()
                    .into_iter()
                    .map(|file| file.available)
                    .collect::<Vec<_>>()
            })
        };
        fs::remove_file(&a).unwrap();

        assert_eq!(available(&cx), [true, true], "entries never read the disk");
        cx.update(refresh);
        cx.run_until_parked();
        assert_eq!(available(&cx), [true, false], "b is there, a is gone");
    }
}
