use std::{
    collections::BTreeMap,
    fs::File,
    io,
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
    kind: LockKind,
    #[cfg(unix)]
    file: Arc<File>,
}

#[derive(Clone, Copy)]
pub(super) enum LockKind {
    FileExt,
    #[cfg(all(
        target_pointer_width = "64",
        any(target_os = "android", all(test, target_os = "linux"))
    ))]
    Ofd,
}

impl LockKind {
    fn unlock(self, file: &File) {
        match self {
            Self::FileExt => {
                let _ = FileExt::unlock(file);
            }
            #[cfg(all(
                target_pointer_width = "64",
                any(target_os = "android", all(test, target_os = "linux"))
            ))]
            Self::Ofd => {
                let _ = set_ofd_lock(file, nix::libc::F_UNLCK as _);
            }
        }
    }
}

pub(super) fn try_lock_os(file: &File, mode: AccessMode) -> io::Result<LockKind> {
    let lock_result = match mode {
        AccessMode::ReadOnly => FileExt::try_lock_shared(file),
        AccessMode::ReadWrite => FileExt::try_lock_exclusive(file),
    };
    // Bionic's 32-bit fcntl expects flock64 for OFD locks, but nix passes flock.
    #[cfg(all(target_os = "android", target_pointer_width = "64"))]
    {
        try_flock_or_ofd(file, mode, lock_result, || {
            use nix::sys::statfs::{FUSE_SUPER_MAGIC, fstatfs};

            Ok(fstatfs(file)?.filesystem_type() == FUSE_SUPER_MAGIC)
        })
    }

    #[cfg(not(all(target_os = "android", target_pointer_width = "64")))]
    lock_result.map(|()| LockKind::FileExt)
}

#[cfg(all(
    target_pointer_width = "64",
    any(target_os = "android", all(test, target_os = "linux"))
))]
fn try_flock_or_ofd(
    file: &File,
    mode: AccessMode,
    flock: io::Result<()>,
    is_fuse: impl FnOnce() -> io::Result<bool>,
) -> io::Result<LockKind> {
    use nix::{errno::Errno, libc};

    match flock {
        Ok(()) => Ok(LockKind::FileExt),
        // Android shared storage can lack flock support. The lock namespaces
        // can be independent, so contention must never trigger a fallback.
        Err(error) if error.raw_os_error() == Some(Errno::ENOSYS as i32) && is_fuse()? => {
            let lock_type = match mode {
                AccessMode::ReadOnly => libc::F_RDLCK,
                AccessMode::ReadWrite => libc::F_WRLCK,
            };
            set_ofd_lock(file, lock_type as _)?;
            Ok(LockKind::Ofd)
        }
        Err(error) => Err(error),
    }
}

#[cfg(all(
    target_pointer_width = "64",
    any(target_os = "android", all(test, target_os = "linux"))
))]
fn set_ofd_lock(file: &File, lock_type: nix::libc::c_short) -> io::Result<()> {
    use nix::{
        errno::Errno,
        fcntl::{FcntlArg, fcntl},
        libc,
    };

    let range = libc::flock {
        l_type: lock_type,
        l_whence: libc::SEEK_SET as _,
        l_start: 0,
        l_len: 0, // Through EOF, including bytes added after we lock.
        l_pid: 0,
    };
    loop {
        match fcntl(file, FcntlArg::F_OFD_SETLK(&range)) {
            Err(Errno::EINTR) => continue,
            result => return result.map(|_| ()).map_err(io::Error::from),
        }
    }
}

/// Holds a vault's lock across opening, initialization, and use of the volume.
pub(super) struct VaultLock {
    entry: Arc<FileLockEntry>,
    #[cfg(windows)]
    file: Arc<File>,
}

impl VaultLock {
    pub(super) fn acquire(file: &Arc<File>, mode: AccessMode) -> Result<Self, VaultError> {
        Self::acquire_with(file, mode, || try_lock_os(file, mode))
    }

    fn acquire_with(
        file: &Arc<File>,
        mode: AccessMode,
        try_lock: impl FnOnce() -> io::Result<LockKind>,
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

        // A duplicated Unix descriptor shares its lock with the original.
        // Keep one shared lock until the last session closes. On Windows, take
        // a lock on each handle and prevent shared locks from overlapping an
        // exclusive lock, which LockFileEx permits on the same file handle.
        if let Some(lock) = active.as_mut() {
            #[cfg(windows)]
            try_lock().map_err(lock_error)?;
            lock.sessions += 1;
        } else {
            *active = Some(ActiveLock {
                mode,
                sessions: 1,
                kind: try_lock().map_err(lock_error)?,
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
        if let Some(lock) = active.as_mut() {
            #[cfg(windows)]
            lock.kind.unlock(&self.file);
            lock.sessions -= 1;
            if lock.sessions == 0 {
                #[cfg(unix)]
                lock.kind.unlock(&lock.file);
                *active = None;
            }
        }
    }
}

fn lock_error(error: io::Error) -> VaultError {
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
                    try_lock_os(&slow_file, AccessMode::ReadWrite)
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

#[cfg(all(
    test,
    target_pointer_width = "64",
    any(target_os = "linux", target_os = "android")
))]
#[path = "file_lock/tests.rs"]
mod ofd_tests;
