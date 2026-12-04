use std::{
    collections::BTreeMap,
    fs::File,
    sync::{Arc, Mutex, PoisonError, Weak},
};

use fs2::FileExt;

use super::{
    AccessMode,
    file_identity::{FileIdentity, file_type_and_identity},
};
use crate::VaultError;

static ACTIVE_LOCKS: Mutex<BTreeMap<FileIdentity, Weak<FileLockEntry>>> =
    Mutex::new(BTreeMap::new());

struct FileLockEntry {
    identity: FileIdentity,
    active: Mutex<Option<ActiveLock>>,
}

impl FileLockEntry {
    fn for_identity(identity: FileIdentity) -> Arc<Self> {
        let mut locks = ACTIVE_LOCKS.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = locks.get(&identity).and_then(Weak::upgrade) {
            return entry;
        }
        let entry = Arc::new(Self {
            identity,
            active: Mutex::new(None),
        });
        locks.insert(identity, Arc::downgrade(&entry));
        entry
    }
}

impl Drop for FileLockEntry {
    fn drop(&mut self) {
        let mut locks = ACTIVE_LOCKS.lock().unwrap_or_else(PoisonError::into_inner);
        // Another opener may already have installed a new entry for this identity.
        if locks
            .get(&self.identity)
            .is_some_and(|entry| std::ptr::eq(entry.as_ptr(), self))
        {
            locks.remove(&self.identity);
        }
    }
}

struct ActiveLock {
    mode: AccessMode,
    sessions: usize,
    #[cfg(unix)]
    file: Arc<File>,
}

/// Holds a vault's lock across opening, initialization, and use of the volume.
pub(super) struct VaultLock {
    entry: Arc<FileLockEntry>,
    #[cfg(windows)]
    file: Arc<File>,
}

impl VaultLock {
    pub(super) fn acquire(file: &Arc<File>, mode: AccessMode) -> Result<Self, VaultError> {
        Self::acquire_with(file, mode, || match mode {
            AccessMode::ReadOnly => FileExt::try_lock_shared(file.as_ref()),
            AccessMode::ReadWrite => FileExt::try_lock_exclusive(file.as_ref()),
        })
    }

    fn acquire_with(
        file: &Arc<File>,
        mode: AccessMode,
        try_lock: impl FnOnce() -> std::io::Result<()>,
    ) -> Result<Self, VaultError> {
        let (file_type, identity) = file_type_and_identity(file.as_ref())
            .map_err(|error| VaultError::from_io("failed to inspect the vault backing", error))?;
        if !file_type.is_file() {
            return Err(VaultError::FileError(
                "vault backing must be a regular, seekable file".to_string(),
            ));
        }
        // A network filesystem can stall even a nonblocking OS lock request.
        // Only other sessions for this file should have to wait for it.
        let entry = FileLockEntry::for_identity(identity);
        let mut active = entry.active.lock().unwrap_or_else(PoisonError::into_inner);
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
            try_lock().map_err(lock_error)?;
        }
        if let Some(lock) = active.as_mut() {
            lock.sessions += 1;
        } else {
            *active = Some(ActiveLock {
                mode,
                sessions: 1,
                #[cfg(unix)]
                file: Arc::clone(file),
            });
        }
        drop(active);
        Ok(Self {
            entry,
            #[cfg(windows)]
            file: Arc::clone(file),
        })
    }
}

impl Drop for VaultLock {
    fn drop(&mut self) {
        let mut active = self
            .entry
            .active
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // Finish unlocking before a new session can claim the same file. Just
        // closing our handle could leave a duplicate holding the OS lock.
        #[cfg(windows)]
        let _ = FileExt::unlock(self.file.as_ref());
        if let Some(lock) = active.as_mut() {
            lock.sessions -= 1;
            if lock.sessions == 0 {
                #[cfg(unix)]
                let _ = FileExt::unlock(lock.file.as_ref());
                *active = None;
            }
        }
    }
}

fn lock_error(error: std::io::Error) -> VaultError {
    VaultError::from_io("failed to acquire the vault lock", error)
}

#[cfg(test)]
mod tests {
    use std::{sync::mpsc, thread, time::Duration};

    use super::*;
    use crate::test_support::TestPath;

    #[test]
    fn a_pending_lock_allows_another_vault_to_open_and_close() {
        let slow_path = TestPath::file("slow-lock");
        let other_path = TestPath::file("independent-lock");
        let slow_file = Arc::new(slow_path.create_file());
        let other_file = Arc::new(other_path.create_file());
        let (started, pending) = mpsc::channel();
        let (resume, paused) = mpsc::channel();
        let (closed, finished) = mpsc::channel();

        thread::scope(|scope| {
            scope.spawn(move || {
                let _lock = VaultLock::acquire_with(&slow_file, AccessMode::ReadWrite, || {
                    started.send(()).unwrap();
                    paused.recv().unwrap();
                    FileExt::try_lock_exclusive(slow_file.as_ref())
                })
                .unwrap();
            });
            pending.recv().unwrap();
            scope.spawn(move || {
                drop(VaultLock::acquire(&other_file, AccessMode::ReadWrite).unwrap());
                closed.send(()).unwrap();
            });
            let result = finished.recv_timeout(Duration::from_secs(5));
            resume.send(()).unwrap();
            result.expect("opening or closing another vault waited for the pending lock");
        });
    }
}
