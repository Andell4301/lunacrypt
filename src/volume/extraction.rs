use std::{
    collections::BTreeMap,
    ffi::OsStr,
    io,
    path::{Component, Path, PathBuf},
};

use cap_fs_ext::DirExt;
use cap_std::{ambient_authority, fs::Dir};

use super::{
    Volume,
    file_identity::{FileIdentity, file_type_and_identity},
    path_io::{PendingFile, parent_or_current_dir, sync_directory},
};
use crate::errors::VaultError;

fn portable_relative_path(path: &str) -> PathBuf {
    path.split('/').collect()
}

fn subtree_relative<'a>(path: &'a str, prefix: &str) -> Result<&'a str, VaultError> {
    path.strip_prefix(prefix)
        .ok_or_else(|| VaultError::corrupt("subtree path escaped its catalog prefix"))
}

fn create_directory(parent: &Dir, name: &OsStr) -> io::Result<()> {
    #[cfg(windows)]
    {
        let base = super::windows_paths::directory_path(parent)?;
        std::fs::create_dir(super::windows_paths::child_path(&base, name)?)
    }
    #[cfg(not(windows))]
    {
        let mut builder = cap_std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use cap_std::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        parent.create_dir_with(name, &builder)
    }
}

fn create_and_open_directory(parent: &Dir, name: &OsStr) -> Result<Dir, VaultError> {
    #[cfg(target_os = "macos")]
    super::macos_permissions::check_directory_parent(parent)?;
    let created = match create_directory(parent, name) {
        Ok(()) => true,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => false,
        Err(error) => {
            return Err(VaultError::from_io(
                "failed to create an extraction directory",
                error,
            ));
        }
    };
    let directory = parent
        .open_dir_nofollow(name)
        .map_err(|error| VaultError::from_io("failed to open an extraction directory", error))?;
    if created {
        #[cfg(target_os = "macos")]
        super::macos_permissions::check_new_output(&directory)?;
        sync_directory(parent)?;
    }
    Ok(directory)
}

/// Opens each component without following links. During preparation, missing
/// directories are created with mode 0700 on Unix and synchronized.
fn open_directories(root: &Dir, path: &Path, create_missing: bool) -> Result<Dir, VaultError> {
    let mut parent = root
        .try_clone()
        .map_err(|error| VaultError::from_io("failed to retain an extraction directory", error))?;
    for component in path.components() {
        let name = match component {
            Component::CurDir => continue,
            Component::Normal(name) => name,
            _ => return Err(VaultError::FileError("invalid extraction path".to_string())),
        };
        parent = match parent.open_dir_nofollow(name) {
            Ok(directory) => directory,
            Err(error) if create_missing && error.kind() == io::ErrorKind::NotFound => {
                create_and_open_directory(&parent, name)?
            }
            Err(error) => {
                return Err(VaultError::from_io(
                    "failed to open an extraction directory",
                    error,
                ));
            }
        };
    }
    Ok(parent)
}

fn open_destination(destination: &Path) -> Result<Dir, VaultError> {
    // The destination may not exist yet. Find a parent we can open, then create
    // the missing directories through that handle. This keeps us in the same
    // directory if a parent is renamed, and lets us set the Unix mode at creation.
    let mut ancestor = destination;
    let mut missing = Vec::new();
    loop {
        match Dir::open_ambient_dir(ancestor, ambient_authority()) {
            Ok(root) => {
                let relative: PathBuf = missing.iter().rev().collect();
                return open_directories(&root, &relative, true);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let name = ancestor.file_name().ok_or_else(|| {
                    VaultError::FileError("invalid extraction destination".to_string())
                })?;
                missing.push(name);
                ancestor = parent_or_current_dir(ancestor);
            }
            Err(error) => {
                return Err(VaultError::from_io(
                    "failed to open the extraction destination",
                    error,
                ));
            }
        }
    }
}

fn directory_identity(directory: &Dir) -> Result<FileIdentity, VaultError> {
    let (_, identity) = file_type_and_identity(directory).map_err(|error| {
        VaultError::from_io("failed to identify an extraction directory", error)
    })?;
    Ok(identity)
}

fn record_directory<'a>(
    directories: &mut BTreeMap<FileIdentity, &'a str>,
    directory: &Dir,
    relative: &'a str,
) -> Result<(), VaultError> {
    if directories
        .insert(directory_identity(directory)?, relative)
        .is_some()
    {
        return Err(VaultError::FileError(format!(
            "destination directory for '{relative}' conflicts with another stored directory"
        )));
    }
    Ok(())
}

impl Volume {
    fn extract_file_in_directory(
        &self,
        source: &str,
        parent: Dir,
        target_name: &OsStr,
    ) -> Result<(), VaultError> {
        let (pending, mut file) = PendingFile::create_in(parent, target_name)?;
        // A later chunk can fail authentication after earlier chunks were
        // written. Keep them in the temporary file until the whole file passes,
        // so the requested filename never refers to an incomplete extraction.
        self.extract_file_to_writer(source, &mut file)?;
        file.sync_all().map_err(|error| {
            VaultError::from_io("failed to synchronize extracted plaintext", error)
        })?;
        drop(file);
        pending.publish()
    }

    /// Extracts one file under the requested name only after it is complete.
    /// Existing destination files are never overwritten.
    ///
    /// Plaintext is first written to a temporary file in the same directory.
    /// Unix requests mode 0600. On macOS, creation fails if the filesystem
    /// cannot confirm owner-only access. The file receives the requested name
    /// only after every chunk passes authentication.
    /// The destination's parent directory must already exist.
    ///
    /// # Errors
    ///
    /// Fails for a missing source or parent directory, a source that is a
    /// directory, an existing destination, failed authentication, or filesystem
    /// errors. [`VaultError::CommitUncertain`]
    /// can mean the complete plaintext file received its final name, but saving
    /// the directory change could not be confirmed. Temporary files are removed
    /// on failure when possible; removal does not securely erase bytes on disk.
    pub fn extract_file_to_path(&self, source: &str, destination: &Path) -> Result<(), VaultError> {
        self.ensure_readable()?;
        if self.stat(source)?.is_directory {
            return Err(VaultError::FileError(format!(
                "'{source}' is a directory; use extract_tree_to_directory"
            )));
        }
        let file_name = destination
            .file_name()
            .ok_or_else(|| VaultError::FileError("destination has no filename".to_string()))?;
        let root = Dir::open_ambient_dir(parent_or_current_dir(destination), ambient_authority())
            .map_err(|error| {
            VaultError::from_io("failed to open the extraction destination", error)
        })?;
        self.extract_file_in_directory(source, root, file_name)
    }

    /// Extracts a stored directory's contents beneath `destination`.
    ///
    /// Every file inside the source directory passes authentication before the
    /// destination is created or changed. Files then receive their final names
    /// one at a time, after completion, without overwriting existing files.
    /// A later filesystem or synchronization error can leave completed files
    /// and directories behind; those earlier changes are not undone.
    ///
    /// Files and directories inside the destination are accessed through open
    /// directory handles; symbolic links to directories are rejected. Unix
    /// requests mode 0700 for new directories. On macOS, newly created
    /// directories must pass the same owner-only checks as output files.
    /// The caller-selected destination itself may pass through symbolic links.
    /// If two stored directories resolve to the same destination directory,
    /// extraction fails before publishing any file.
    ///
    /// # Errors
    ///
    /// Fails if the source is absent or is not a directory, any file fails
    /// authentication, a target file already exists, or filesystem operations
    /// fail. As with [`Self::extract_file_to_path`], errors while giving a file
    /// its final name can leave completed plaintext files; temporary files are
    /// removed when possible.
    pub fn extract_tree_to_directory(
        &self,
        source_directory: &str,
        destination: &Path,
    ) -> Result<(), VaultError> {
        self.ensure_readable()?;
        if !self.stat(source_directory)?.is_directory {
            return Err(VaultError::FileError(format!(
                "'{source_directory}' is not a directory"
            )));
        }
        let prefix = format!("{source_directory}/");
        let entries = self.list_subtree(source_directory)?;

        // Read every file once without saving the plaintext. If a later file
        // is corrupt, this catches it before we create any output. We then read
        // the files again to extract them one at a time. Filesystem errors can
        // still leave earlier files extracted; those changes are not undone.
        for entry in entries.iter().filter(|entry| !entry.is_directory) {
            self.extract_file_to_writer(&entry.path, &mut io::sink())?;
        }

        let root = open_destination(destination)?;
        // A filesystem may give a directory another name, such as a Windows
        // 8.3 alias. Identify all directories before publishing plaintext so
        // distinct catalog folders cannot accidentally merge on extraction.
        let mut directories = BTreeMap::new();
        record_directory(&mut directories, &root, "")?;
        let descendants = &entries[1..];
        for entry in descendants.iter().filter(|entry| entry.is_directory) {
            let relative = subtree_relative(&entry.path, &prefix)?;
            let directory = open_directories(&root, &portable_relative_path(relative), true)?;
            record_directory(&mut directories, &directory, relative)?;
            sync_directory(&directory)?;
        }
        for entry in descendants.iter().filter(|entry| !entry.is_directory) {
            let relative = subtree_relative(&entry.path, &prefix)?;
            let (parent_path, name) = relative.rsplit_once('/').unwrap_or(("", relative));
            let parent = open_directories(&root, &portable_relative_path(parent_path), false)?;
            if directories.get(&directory_identity(&parent)?) != Some(&parent_path) {
                return Err(VaultError::FileError(
                    "extraction directory changed before the file could be saved".to_string(),
                ));
            }
            self.extract_file_in_directory(&entry.path, parent, OsStr::new(name))?;
        }
        sync_directory(&root)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TestPath;

    #[test]
    fn each_catalog_directory_requires_a_distinct_filesystem_identity() {
        let destination = TestPath::directory("extraction-directory-identities");
        let root = Dir::open_ambient_dir(&destination.path, ambient_authority()).unwrap();
        std::fs::create_dir(destination.path.join("first")).unwrap();
        std::fs::create_dir(destination.path.join("second")).unwrap();
        let first = root.open_dir_nofollow("first").unwrap();
        let second = root.open_dir_nofollow("second").unwrap();
        let same_directory = root.open_dir_nofollow("first").unwrap();
        let mut directories = BTreeMap::new();
        record_directory(&mut directories, &first, "one").unwrap();
        record_directory(&mut directories, &second, "two").unwrap();
        assert!(matches!(
            record_directory(&mut directories, &same_directory, "three"),
            Err(VaultError::FileError(_))
        ));
    }
}
