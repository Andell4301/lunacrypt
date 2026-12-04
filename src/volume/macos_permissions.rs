use std::os::fd::AsFd;

use calcifer_macos_acl::{Acl, TAG_DENY, read_acl};
use cap_std::fs::Dir;

use crate::errors::VaultError;

// Inheritance bits from Darwin's <sys/kauth.h>. A file-only grant may
// propagate through a directory to its children.
const FILE_INHERIT: u32 = 1 << 5;
const DIRECTORY_INHERIT: u32 = 1 << 6;

fn output_acl(node: &impl AsFd) -> Result<Acl, VaultError> {
    read_acl(node.as_fd())
        .map_err(|error| VaultError::from_io("failed to inspect the destination ACL", error))
}

fn check_parent(parent: &Dir, inheritance: u32) -> Result<(), VaultError> {
    let mount = rustix::fs::fstatfs(parent).map_err(|error| {
        VaultError::from_io("failed to inspect the destination mount", error.into())
    })?;
    if mount.f_flags & libc::MNT_IGNORE_OWNERSHIP as u32 != 0 {
        return Err(VaultError::FileError(
            "the destination filesystem ignores file ownership".to_string(),
        ));
    }

    let acl = output_acl(parent)?;
    if acl.flags != 0
        || acl
            .entries
            .iter()
            .any(|entry| entry.tag != TAG_DENY && entry.flags & inheritance != 0)
    {
        return Err(VaultError::FileError(
            "the destination ACL does not guarantee private output permissions".to_string(),
        ));
    }
    Ok(())
}

pub(super) fn check_file_parent(parent: &Dir) -> Result<(), VaultError> {
    check_parent(parent, FILE_INHERIT)
}

pub(super) fn check_directory_parent(parent: &Dir) -> Result<(), VaultError> {
    check_parent(parent, FILE_INHERIT | DIRECTORY_INHERIT)
}

pub(super) fn check_new_output(node: &impl AsFd) -> Result<(), VaultError> {
    let metadata = rustix::fs::fstat(node).map_err(|error| {
        VaultError::from_io("failed to inspect output permissions", error.into())
    })?;
    let acl = output_acl(node)?;
    // An inherited allow entry can override mode 0600 or 0700. Clearing it
    // here could leave a handle someone opened while the grant was in force.
    // Also reject ACL flags, which can defer inheritance until publication.
    if metadata.st_mode & 0o077 != 0
        || metadata.st_uid != rustix::process::geteuid().as_raw()
        || acl.flags != 0
        || acl.entries.iter().any(|entry| entry.tag != TAG_DENY)
    {
        return Err(VaultError::FileError(
            "the filesystem did not create an owner-only output".to_string(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{fs::OpenOptions, os::unix::fs::OpenOptionsExt};

    use crate::test_support::TestPath;

    #[test]
    fn an_allow_entry_on_the_opened_file_overrides_its_private_mode() {
        let path = TestPath::file("output-acl");
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path.path)
            .unwrap();
        super::check_new_output(&file).unwrap();
        assert!(
            std::process::Command::new("/bin/chmod")
                .args(["+a", "group:everyone allow read"])
                .arg(&path.path)
                .status()
                .unwrap()
                .success()
        );
        assert!(super::check_new_output(&file).is_err());
    }
}
