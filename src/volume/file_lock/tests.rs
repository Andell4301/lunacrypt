use std::{
    fs::{self, File, OpenOptions},
    io,
    path::PathBuf,
    process::Command,
    sync::Arc,
};

use nix::libc::{EACCES, EAGAIN, EIO, ENOSYS, EOPNOTSUPP, F_RDLCK};

use super::{LockKind, VaultLock, set_ofd_lock, try_flock_or_ofd};
use crate::{AccessMode, test_support::TestPath};

#[test]
fn only_flock_enosys_on_fuse_allows_retry() {
    let backing = TestPath::file("ofd-fallback-selection");
    let file = backing.create_file();
    let mode = AccessMode::ReadWrite;
    let unexpected_probe = || panic!("unexpected filesystem probe");
    assert!(matches!(
        try_flock_or_ofd(&file, mode, Ok(()), unexpected_probe),
        Ok(LockKind::FileExt)
    ));
    for errno in [EACCES, EAGAIN, EIO, EOPNOTSUPP] {
        let flock = Err(io::Error::from_raw_os_error(errno));
        assert!(matches!(
            try_flock_or_ofd(&file, mode, flock, unexpected_probe),
            Err(error) if error.raw_os_error() == Some(errno)
        ));
    }
    assert!(matches!(
        try_flock_or_ofd(&file, mode, Err(io::Error::from_raw_os_error(ENOSYS)), || Ok(false)),
        Err(error) if error.raw_os_error() == Some(ENOSYS)
    ));
}

#[test]
fn ofd_locks_coordinate_separate_processes() {
    const CHILD_FILE: &str = "LUNACRYPT_TEST_OFD_FILE";
    const PARENT_LOCK: &str = "LUNACRYPT_TEST_OFD_PARENT_LOCK";

    if let Some(path) = std::env::var_os(CHILD_FILE) {
        let path = PathBuf::from(path);
        let parent_lock = std::env::var(PARENT_LOCK).unwrap();
        let reader = File::open(&path).unwrap();
        let shared = set_ofd_lock(&reader, F_RDLCK as _);
        if parent_lock == "exclusive" {
            assert!(matches!(
                shared.unwrap_err().raw_os_error(),
                Some(EAGAIN | EACCES)
            ));
        } else {
            shared.unwrap();
        }
        drop(reader);

        let writer = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let exclusive = try_ofd_fallback(&writer, AccessMode::ReadWrite);
        if parent_lock == "none" {
            assert!(matches!(exclusive, Ok(LockKind::Ofd)));
        } else {
            assert!(matches!(
                exclusive,
                Err(error) if matches!(error.raw_os_error(), Some(EAGAIN | EACCES))
            ));
        }

        fs::write(path.with_extension("probe-complete"), []).unwrap();
        return;
    }

    let backing = TestPath::file("ofd-process-lock");
    let probe = |parent_lock| {
        let (_, test_module) = module_path!().split_once("::").unwrap();
        let test_name = format!("{test_module}::ofd_locks_coordinate_separate_processes");
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &test_name])
            .env(CHILD_FILE, &backing.path)
            .env(PARENT_LOCK, parent_lock)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "lock probe failed:\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        // A misspelled filter also exits successfully, but leaves no marker.
        fs::remove_file(backing.path.with_extension("probe-complete")).unwrap();
    };

    let file = Arc::new(backing.create_file());
    let duplicate = file.try_clone().unwrap();
    let lock = VaultLock::acquire_with(&file, AccessMode::ReadWrite, || {
        try_ofd_fallback(&file, AccessMode::ReadWrite)
    })
    .unwrap();
    drop(File::open(&backing.path).unwrap());
    probe("exclusive");
    drop(lock);
    probe("none");

    assert!(matches!(
        try_ofd_fallback(&file, AccessMode::ReadOnly),
        Ok(LockKind::Ofd)
    ));
    drop(file);
    probe("shared");
    drop(duplicate);
    probe("none");
}

fn try_ofd_fallback(file: &File, mode: AccessMode) -> io::Result<LockKind> {
    try_flock_or_ofd(
        file,
        mode,
        Err(io::Error::from_raw_os_error(ENOSYS)),
        || Ok(true),
    )
}
