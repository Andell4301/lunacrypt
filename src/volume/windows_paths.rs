use std::{
    ffi::OsStr,
    fs::File,
    io,
    path::{Component, Path, PathBuf, Prefix},
};

use cap_std::{fs::Dir, io_lifetimes::AsFilelike};

use super::file_table::is_windows_reserved;

/// cap-std opens these directories without FILE_SHARE_DELETE so their names
/// stay anchored while the handles are held. Keep the complete verbatim path:
/// stripping the prefix from a UNC path would make it relative to the CWD.
pub(super) fn directory_path(directory: &Dir) -> io::Result<PathBuf> {
    let path = winx::file::get_file_path(&directory.as_filelike_view::<File>())?;
    if !is_verbatim_absolute(&path) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the directory handle did not resolve to an absolute Windows drive or share path",
        ));
    }
    Ok(path)
}

fn is_verbatim_absolute(path: &Path) -> bool {
    let mut components = path.components();
    let Some(Component::Prefix(prefix)) = components.next() else {
        return false;
    };
    match prefix.kind() {
        Prefix::VerbatimDisk(_) => matches!(components.next(), Some(Component::RootDir)),
        Prefix::VerbatimUNC(server, share) => !server.is_empty() && !share.is_empty(),
        _ => false,
    }
}

/// Only a literal filename may be appended to a handle's verbatim path.
/// In particular, Windows drive prefixes can replace the parent on join,
/// and a colon elsewhere in the name can select an alternate data stream.
pub(super) fn child_path(parent: &Path, name: &OsStr) -> io::Result<PathBuf> {
    let bytes = name.as_encoded_bytes();
    let stem = bytes.split(|byte| *byte == b'.').next().unwrap_or_default();
    if Path::new(name).file_name() != Some(name)
        || bytes.iter().any(|byte| {
            matches!(
                byte,
                0..=31 | b'<' | b'>' | b':' | b'"' | b'|' | b'?' | b'*' | b'/' | b'\\'
            )
        })
        || bytes.ends_with(b".")
        || bytes.ends_with(b" ")
        || std::str::from_utf8(stem).is_ok_and(is_windows_reserved)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid Windows output filename",
        ));
    }
    // PathBuf::join normalizes verbatim paths. Keep the exact parent name
    // reported for the handle, including its namespace and UTF-16 spelling.
    let mut path = parent.as_os_str().to_owned();
    if !path.as_encoded_bytes().ends_with(b"\\") {
        path.push(r"\");
    }
    path.push(name);
    Ok(PathBuf::from(path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handle_paths_preserve_drive_and_network_namespaces() {
        for (base, expected) in [
            (r"\\?\C:\dir", r"\\?\C:\dir\output"),
            (
                r"\\?\UNC\server\share\dir",
                r"\\?\UNC\server\share\dir\output",
            ),
            (r"\\?\UNC\server\share", r"\\?\UNC\server\share\output"),
            (r"\\?\UNC\server\share\", r"\\?\UNC\server\share\output"),
        ] {
            let base = Path::new(base);
            assert!(is_verbatim_absolute(base));
            assert_eq!(
                child_path(base, OsStr::new("output")).unwrap().as_os_str(),
                OsStr::new(expected)
            );
        }
        for invalid in [
            r"UNC\server\share",
            r"C:relative",
            r"\\?\GLOBALROOT\Device",
            r"\\?\UNC\server",
        ] {
            assert!(!is_verbatim_absolute(Path::new(invalid)));
        }
    }

    #[test]
    fn output_must_name_an_ordinary_child() {
        let parent = Path::new(r"\\?\UNC\server\share\dir");
        for name in [
            r"D:file",
            r"\root",
            r"..\file",
            r"child/file",
            "file:stream",
            ".",
            "..",
            "NUL .txt",
            "name.",
            "name ",
            "x\0y",
        ] {
            assert!(child_path(parent, OsStr::new(name)).is_err(), "{name:?}");
        }
    }
}
