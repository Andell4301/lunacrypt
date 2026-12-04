use std::{
    collections::BTreeMap,
    fs::File,
    sync::{Arc, Mutex, PoisonError},
};

use fs2::FileExt;

use super::AccessMode;
use crate::VaultError;

type FileIdentity = (u64, u64);

static ACTIVE_LOCKS: Mutex<BTreeMap<FileIdentity, ActiveLock>> = Mutex::new(BTreeMap::new());

struct ActiveLock {
    mode: AccessMode,
    sessions: usize,
    #[cfg(unix)]
    file: Arc<File>,
}

/// Holds a vault's lock across opening, initialization, and use of the volume.
pub(super) struct VaultLock {
    identity: FileIdentity,
    #[cfg(windows)]
    file: Arc<File>,
}

impl VaultLock {
    pub(super) fn acquire(file: &Arc<File>, mode: AccessMode) -> Result<Self, VaultError> {
        let metadata = file
            .metadata()
            .map_err(|error| VaultError::from_io("failed to inspect the vault backing", error))?;
        if !metadata.is_file() {
            return Err(VaultError::FileError(
                "vault backing must be a regular, seekable file".to_string(),
            ));
        }
        #[cfg(unix)]
        let identity = {
            use std::os::unix::fs::MetadataExt;
            (metadata.dev(), metadata.ino())
        };
        #[cfg(windows)]
        let identity = {
            let info = winx::winapi_util::file::information(file.as_ref()).map_err(|error| {
                VaultError::from_io("failed to identify the vault backing", error)
            })?;
            (info.volume_serial_number(), info.file_index())
        };
        let mut locks = ACTIVE_LOCKS.lock().unwrap_or_else(PoisonError::into_inner);
        let active = locks.get_mut(&identity);
        if active
            .as_ref()
            .is_some_and(|lock| lock.mode == AccessMode::ReadWrite || mode == AccessMode::ReadWrite)
        {
            return Err(lock_error(fs2::lock_contended_error()));
        }

        // A duplicated Unix descriptor shares its flock with the original.
        // Keep one shared lock until the last session closes. On Windows, take
        // a lock on each handle and prevent shared locks from overlapping an
        // exclusive lock, which LockFileEx permits on the same file handle.
        if cfg!(windows) || active.is_none() {
            match mode {
                AccessMode::ReadOnly => FileExt::try_lock_shared(file.as_ref()),
                AccessMode::ReadWrite => FileExt::try_lock_exclusive(file.as_ref()),
            }
            .map_err(lock_error)?;
        }
        if let Some(lock) = active {
            lock.sessions += 1;
        } else {
            locks.insert(
                identity,
                ActiveLock {
                    mode,
                    sessions: 1,
                    #[cfg(unix)]
                    file: Arc::clone(file),
                },
            );
        }
        Ok(Self {
            identity,
            #[cfg(windows)]
            file: Arc::clone(file),
        })
    }
}

impl Drop for VaultLock {
    fn drop(&mut self) {
        let mut locks = ACTIVE_LOCKS.lock().unwrap_or_else(PoisonError::into_inner);
        // Finish unlocking before a new session can claim the same file. Just
        // closing our handle could leave a duplicate holding the OS lock.
        #[cfg(windows)]
        let _ = FileExt::unlock(self.file.as_ref());
        if let Some(lock) = locks.get_mut(&self.identity) {
            lock.sessions -= 1;
            if lock.sessions == 0 {
                #[cfg(unix)]
                let _ = FileExt::unlock(lock.file.as_ref());
                locks.remove(&self.identity);
            }
        }
    }
}

fn lock_error(error: std::io::Error) -> VaultError {
    VaultError::from_io("failed to acquire the vault lock", error)
}
