use std::{
    fs::{File, FileType},
    io,
    num::NonZeroU64,
};

use cap_std::io_lifetimes::AsFilelike;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct FileIdentity {
    device: u64,
    index: NonZeroU64,
}

impl FileIdentity {
    fn from_parts(device: u64, index: u64) -> io::Result<Self> {
        // Lock sharing and extraction both rely on distinguishing open
        // filesystem objects. A missing index would make unrelated ones equal.
        let index = NonZeroU64::new(index).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "filesystem supplied no file identifier",
            )
        })?;
        Ok(Self { device, index })
    }
}

/// Inspect the open handle so a concurrent rename cannot change what we identify.
pub(super) fn file_type_and_identity(
    handle: &impl AsFilelike,
) -> io::Result<(FileType, FileIdentity)> {
    let file = handle.as_filelike_view::<File>();
    let metadata = file.metadata()?;
    #[cfg(unix)]
    let identity = {
        use std::os::unix::fs::MetadataExt;
        FileIdentity::from_parts(metadata.dev(), metadata.ino())?
    };
    #[cfg(windows)]
    let identity = {
        let info = winx::winapi_util::file::information(&*file)?;
        FileIdentity::from_parts(info.volume_serial_number(), info.file_index())?
    };
    Ok((metadata.file_type(), identity))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_identity_requires_an_index_and_includes_the_device() {
        assert_eq!(
            FileIdentity::from_parts(7, 0).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        assert_ne!(
            FileIdentity::from_parts(0, 1).unwrap(),
            FileIdentity::from_parts(7, 1).unwrap()
        );
    }
}
