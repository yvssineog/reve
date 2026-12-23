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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecentFile {
    pub path: PathBuf,
    pub name: String,
    pub folder: String,
    pub available: bool,
}

pub struct RecentStore {
    settings_path: Option<PathBuf>,
    paths: Vec<PathBuf>,
    missing: HashSet<PathBuf>,
    load_failure: Option<String>,
}

impl RecentStore {
    pub fn load(settings_path: Option<PathBuf>) -> Self {
        let (paths, load_failure) = match settings_path.as_deref().map(Self::read_paths) {
            Some(Ok(paths)) => (paths, None),
            Some(Err(error)) if error.kind() != io::ErrorKind::NotFound => {
                (Vec::new(), Some(error.to_string()))
            }
            Some(Err(_)) | None => (Vec::new(), None),
        };

        Self {
            settings_path,
            paths: Self::normalize_paths(paths),
            missing: HashSet::new(),
            load_failure,
        }
    }

    pub fn settings_path() -> Option<PathBuf> {
        dirs::config_dir().map(|directory| directory.join("rêve").join("settings.json"))
    }

    pub fn entries(&self) -> Vec<RecentFile> {
        self.paths
            .iter()
            .map(|path| RecentFile {
                path: path.clone(),
                name: file_name(path),
                folder: path
                    .parent()
                    .map(|folder| folder.display().to_string())
                    .unwrap_or_default(),
                available: !self.missing.contains(path),
            })
            .collect()
    }

    /// Why the saved list could not be read at startup, handed out once for the first window to show.
    pub fn take_load_failure(&mut self) -> Option<String> {
        self.load_failure.take()
    }

    pub fn record(&mut self, selected_path: impl AsRef<Path>) -> io::Result<()> {
        let selected_path = selected_path.as_ref();
        let path = fs::canonicalize(selected_path).unwrap_or_else(|_| selected_path.to_path_buf());
        self.paths
            .retain(|existing| !Self::same_path(existing, &path));
        self.paths.insert(0, path);
        self.paths.truncate(MAX_RECENT_FILES);
        self.persist()
    }

    pub fn remove(&mut self, stored_path: &Path) -> io::Result<()> {
        self.paths
            .retain(|existing| !Self::same_path(existing, stored_path));
        self.persist()
    }

    pub fn clear(&mut self) -> io::Result<()> {
        self.paths.clear();
        self.persist()
    }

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

    fn persist(&self) -> io::Result<()> {
        let Some(settings_path) = &self.settings_path else {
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
                .all(|existing| !Self::same_path(existing, &path))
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
}

impl Global for RecentStore {}

pub fn file_name(path: &Path) -> String {
    path.file_name().map_or_else(
        || path.display().to_string(),
        |name| name.to_string_lossy().into_owned(),
    )
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use gpui_kit::TestAppContext;

    use super::{MAX_RECENT_FILES, RecentStore};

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
        assert_eq!(paths(&store), [a, b]);
    }

    #[test]
    fn entries_name_the_file_and_its_folder_separately() {
        let mut store = RecentStore::load(None);
        store.record("/opt/samples/a.out").unwrap();

        let [file] = &store.entries()[..] else {
            panic!("one entry");
        };
        assert_eq!(
            (file.name.as_str(), file.folder.as_str()),
            ("a.out", "/opt/samples")
        );
    }

    #[test]
    fn a_list_that_cannot_be_read_says_why_once() {
        let dir = tempfile::tempdir().unwrap();
        let settings = dir.path().join("settings.json");
        assert_eq!(
            RecentStore::load(Some(settings.clone())).take_load_failure(),
            None,
            "no settings yet is not a failure"
        );

        fs::write(&settings, r#"{"version": 99, "paths": []}"#).unwrap();
        let mut store = RecentStore::load(Some(settings));
        assert_eq!(
            store.take_load_failure().as_deref(),
            Some("unsupported settings version 99")
        );
        assert_eq!(store.take_load_failure(), None);
        assert!(paths(&store).is_empty());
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
        assert_eq!(paths(&store), kept);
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

        assert_eq!(paths(&store), std::slice::from_ref(&b));
        assert_eq!(paths(&RecentStore::load(Some(settings))), [b]);
    }

    #[gpui::test]
    fn entries_show_availability_from_the_last_background_check(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (binary(dir.path(), "a"), binary(dir.path(), "b"));
        let mut store = RecentStore::load(None);
        store.record(&a).unwrap();
        store.record(&b).unwrap();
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

        assert_eq!(available(cx), [true, true]);
        cx.update(RecentStore::refresh);
        cx.run_until_parked();
        assert_eq!(available(cx), [true, false]);
    }
}
