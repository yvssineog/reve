use std::{
    fs::{self, File, TryLockError},
    io,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use reve_model::EditError;

use crate::edits::{EditStore, LoadError};

/// Where one session's edits are saved, decided once when its binary is opened.
pub(crate) enum EditFile {
    /// No edits directory: edits last for the session only.
    Unsaved,
    /// The lock is held for the session's lifetime so no other session writes this file.
    Owned { path: PathBuf, _lock: File },
    /// Saving would overwrite edits this session does not own; the reason is shown to the user.
    ReadOnly(String),
}

impl EditFile {
    pub(crate) fn open(path: Option<PathBuf>) -> (Self, EditStore) {
        let Some(path) = path else {
            return (Self::Unsaved, EditStore::default());
        };
        let lock = match Self::lock(&path) {
            Ok(lock) => lock,
            Err(why) => {
                return (
                    Self::ReadOnly(why),
                    EditStore::load(&path).unwrap_or_default(),
                );
            }
        };
        let refused = |why: String| (Self::ReadOnly(why), EditStore::default());
        match EditStore::load(&path) {
            Ok(edits) => (Self::Owned { path, _lock: lock }, edits),
            Err(LoadError::Unparseable(err)) => match Self::set_aside(&path, &err) {
                Ok(()) => (Self::Owned { path, _lock: lock }, EditStore::default()),
                Err(why) => refused(why),
            },
            Err(LoadError::Newer(version)) => refused(format!(
                "These edits were saved by a newer version of rêve (format {version}); \
                 edits are disabled so they are not overwritten."
            )),
            Err(LoadError::Unreadable(err)) => refused(format!(
                "Saved edits could not be read ({err}); \
                 edits are disabled so they are not overwritten."
            )),
        }
    }

    pub(crate) fn refusal(&self) -> Option<EditError> {
        match self {
            Self::ReadOnly(why) => Some(EditError::Refused(why.clone())),
            Self::Unsaved | Self::Owned { .. } => None,
        }
    }

    pub(crate) fn save(&self, edits: &EditStore) -> io::Result<()> {
        match self {
            Self::Owned { path, .. } => edits.save(path),
            Self::Unsaved | Self::ReadOnly(_) => Ok(()),
        }
    }

    fn lock(path: &Path) -> Result<File, String> {
        let unavailable =
            |err: io::Error| format!("Edits are disabled: the edit lock is unavailable ({err}).");
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir).map_err(unavailable)?;
        }
        let lock = File::options()
            .write(true)
            .create(true)
            .truncate(false)
            .open(path.with_extension("lock"))
            .map_err(unavailable)?;
        match lock.try_lock() {
            Ok(()) => Ok(lock),
            Err(TryLockError::WouldBlock) => Err(
                "This binary is open in another rêve session; edits are disabled here \
                 so the two do not overwrite each other."
                    .into(),
            ),
            Err(TryLockError::Error(err)) => Err(unavailable(err)),
        }
    }

    /// Renames an unparseable file so the session's first save cannot destroy it.
    fn set_aside(path: &Path, why: &serde_json::Error) -> Result<(), String> {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        let aside = path.with_extension(format!("unparseable-{stamp}.json"));
        fs::rename(path, &aside).map_err(|err| {
            format!(
                "Saved edits are unparseable and could not be set aside ({err}); \
                 edits are disabled so they are not overwritten."
            )
        })?;
        eprintln!("unparseable edits kept as {}: {why}", aside.display());
        Ok(())
    }
}
