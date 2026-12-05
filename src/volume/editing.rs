use std::{fmt, io};

use ctutils::CtEq;
use zeroize::Zeroize;

use super::{
    Volume,
    file_table::{EntryKind, FILE_ID_LEN, FileEntry, validate_path},
};
use crate::{VaultError, header::CONTAINER_ID_LEN};

/// An opaque identity for one set of file contents in a vault.
///
/// Moving a file preserves its revision. Adding new contents gives them a
/// new revision, even if the path, size, and plaintext are identical.
/// Revisions can be used after reopening the vault. A vault copy or rollback
/// can contain the same revisions as the original vault.
#[derive(Clone, PartialEq, Eq)]
pub struct FileRevision {
    container_id: [u8; CONTAINER_ID_LEN],
    file_id: [u8; FILE_ID_LEN],
}

impl FileRevision {
    fn matches(&self, container_id: &[u8; CONTAINER_ID_LEN], entry: &FileEntry) -> bool {
        entry.kind == EntryKind::File
            && (self.container_id.ct_eq(container_id) & self.file_id.ct_eq(&entry.file_id))
                .to_bool()
    }
}

impl fmt::Debug for FileRevision {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FileRevision")
            .finish_non_exhaustive()
    }
}

impl Drop for FileRevision {
    fn drop(&mut self) {
        self.container_id.zeroize();
        self.file_id.zeroize();
    }
}

impl Volume {
    /// Gets the current revision of the file at an exact vault path.
    ///
    /// If the revision will guard an edit, obtain it and read the file before
    /// letting another operation modify the vault. A revision identifies the
    /// catalog entry's immutable contents. Use a file read to authenticate
    /// those contents.
    ///
    /// # Errors
    ///
    /// Fails if the path is invalid, missing, or a directory, or the open
    /// volume is unusable.
    pub fn file_revision(&self, path: &str) -> Result<FileRevision, VaultError> {
        self.ensure_readable()?;
        validate_path(path)?;
        let entry = self
            .catalog
            .find(path)
            .filter(|entry| entry.kind == EntryKind::File)
            .ok_or_else(|| VaultError::FileError(format!("'{path}' does not name a file")))?;
        Ok(FileRevision {
            container_id: self.container_id,
            file_id: entry.file_id,
        })
    }

    /// Moves a file or directory to an unoccupied vault path in one catalog update.
    ///
    /// A directory's descendants move with it. Existing file contents stay in
    /// place and retain their revisions. The destination's parent must already
    /// exist, unless the destination is at the vault root.
    ///
    /// # Errors
    ///
    /// Fails for invalid or conflicting paths, a missing source or destination
    /// parent, identical paths, a directory moved into its own subtree, or
    /// insufficient catalog capacity. A successful update revokes open preview
    /// readers. If saving returns [`VaultError::CommitUncertain`], reopen and
    /// inspect both paths before retrying.
    pub fn move_entry(&mut self, source: &str, destination: &str) -> Result<(), VaultError> {
        self.ensure_writable()?;
        validate_move_paths(source, destination)?;
        let entry = self
            .catalog
            .find(source)
            .ok_or_else(|| VaultError::FileError(format!("'{source}' not found")))?;
        if self.catalog.find(destination).is_some() {
            return Err(VaultError::FileError(format!(
                "'{destination}' already exists"
            )));
        }
        if entry.kind == EntryKind::Directory
            && destination
                .strip_prefix(source)
                .is_some_and(|suffix| suffix.starts_with('/'))
        {
            return Err(VaultError::FileError(
                "cannot move a directory into its own subtree".to_string(),
            ));
        }
        let candidate = self.catalog.relocated(entry, destination, None)?;
        let prepared = self.prepare_catalog(candidate)?;
        self.commit_catalog(prepared)
    }

    /// Authenticates a staged vault file and moves it to the destination in one
    /// catalog update.
    ///
    /// Both paths are exact vault paths. The source must have `expected_source`
    /// as its revision. Pass `None` to require a vacant destination or
    /// `Some(revision)` to replace the file with that revision. The destination
    /// parent must already exist, unless the destination is at the vault root.
    /// On success the source path is removed and its revision follows it to the
    /// destination. Replaced chunks become available after both catalog copies
    /// commit. Their old encrypted contents are left on disk until overwritten.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::EntryChanged`] when a revision or absence check
    /// fails, before saving any changes. Invalid or conflicting paths, lack of
    /// catalog capacity, and a failure to read or authenticate the staged file
    /// also prevent publication. If saving returns [`VaultError::CommitUncertain`],
    /// reopen and inspect both paths before retrying or removing the staged file.
    pub fn publish_file(
        &mut self,
        source: &str,
        expected_source: &FileRevision,
        destination: &str,
        expected_destination: Option<&FileRevision>,
    ) -> Result<(), VaultError> {
        self.ensure_writable()?;
        validate_move_paths(source, destination)?;
        let entry = self
            .catalog
            .find(source)
            .filter(|entry| expected_source.matches(&self.container_id, entry))
            .ok_or(VaultError::EntryChanged)?;
        let replaced = match (self.catalog.find(destination), expected_destination) {
            (None, None) => None,
            (Some(entry), Some(expected)) if expected.matches(&self.container_id, entry) => {
                Some(entry)
            }
            _ => return Err(VaultError::EntryChanged),
        };
        let candidate = self.catalog.relocated(entry, destination, replaced)?;
        let prepared = self.prepare_catalog(candidate)?;
        self.extract_file_to_writer(source, &mut io::sink())?;
        self.commit_catalog(prepared)
    }
}

fn validate_move_paths(source: &str, destination: &str) -> Result<(), VaultError> {
    validate_path(source)?;
    validate_path(destination)?;
    if source == destination {
        return Err(VaultError::FileError(
            "source and destination must be different vault paths".to_string(),
        ));
    }
    Ok(())
}
