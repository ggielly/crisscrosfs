//! NTFS alternate data streams mapped to XFS `user.*` extended attributes.
//!
//! WinFsp passes stream names as part of the file name (`file.txt:stream`,
//! optionally followed by `:$DATA`). The adapter resolves the base file
//! normally and keeps the stream content in the `user.<stream>` xattr, so a
//! stream grows, shrinks and disappears with the file that owns it.

use fs_abstraction::{FsError, FsResult, VfsFileSystem};

/// Namespace of the xattrs that back streams.
pub const STREAM_XATTR_PREFIX: &str = "user.";

/// Split a WinFsp file name into its base file and alternate stream.
///
/// `file.txt:stream` and `file.txt:stream:$DATA` both select `stream` on
/// `file.txt`; `file.txt:$DATA` and `file.txt::$DATA` are the unnamed stream,
/// i.e. the file itself. A drive-letter colon (`X:\...`) is never a stream
/// separator.
pub fn split_stream_name(name: &str) -> (&str, Option<&str>) {
    let trimmed = name.strip_suffix(":$DATA").unwrap_or(name);
    let search_from = if trimmed.len() >= 2 && trimmed.as_bytes()[1] == b':' {
        2
    } else {
        0
    };
    match trimmed[search_from..].rfind(':') {
        Some(relative) => {
            let colon = search_from + relative;
            let stream = &trimmed[colon + 1..];
            if stream.is_empty() {
                (&trimmed[..colon], None)
            } else {
                (&trimmed[..colon], Some(stream))
            }
        }
        None => (trimmed, None),
    }
}

/// Xattr that stores `stream`.
pub fn stream_xattr_name(stream: &str) -> String {
    format!("{STREAM_XATTR_PREFIX}{stream}")
}

/// Streams (xattr suffixes) of an inode, sorted.
pub fn list_streams(fs: &dyn VfsFileSystem, ino: u64) -> FsResult<Vec<String>> {
    Ok(fs
        .list_xattr(ino)?
        .into_iter()
        .filter_map(|name| name.strip_prefix(STREAM_XATTR_PREFIX).map(str::to_string))
        .collect())
}

/// Current length of a stream.
pub fn stream_size(fs: &dyn VfsFileSystem, ino: u64, stream: &str) -> FsResult<u64> {
    Ok(fs.get_xattr(ino, &stream_xattr_name(stream))?.len() as u64)
}

/// Create the stream if it is missing, optionally truncating it.
pub fn create_stream(
    fs: &dyn VfsFileSystem,
    ino: u64,
    stream: &str,
    truncate: bool,
) -> FsResult<()> {
    let name = stream_xattr_name(stream);
    if truncate {
        return fs.set_xattr(ino, &name, &[]);
    }
    match fs.get_xattr(ino, &name) {
        Ok(_) => Ok(()),
        Err(FsError::NotFound) => fs.set_xattr(ino, &name, &[]),
        Err(error) => Err(error),
    }
}

/// Read `buffer.len()` bytes of a stream at `offset`.
pub fn read_stream(
    fs: &dyn VfsFileSystem,
    ino: u64,
    stream: &str,
    offset: u64,
    buffer: &mut [u8],
) -> FsResult<u32> {
    let value = fs.get_xattr(ino, &stream_xattr_name(stream))?;
    let offset = usize::try_from(offset).map_err(|_| FsError::InvalidArgument)?;
    if offset >= value.len() {
        return Ok(0);
    }
    let count = buffer.len().min(value.len() - offset);
    buffer[..count].copy_from_slice(&value[offset..offset + count]);
    u32::try_from(count).map_err(|_| FsError::FileTooLarge)
}

/// Write `data` into a stream at `offset`, growing it with zeros first.
pub fn write_stream(
    fs: &dyn VfsFileSystem,
    ino: u64,
    stream: &str,
    offset: u64,
    data: &[u8],
) -> FsResult<u32> {
    let name = stream_xattr_name(stream);
    let mut value = match fs.get_xattr(ino, &name) {
        Ok(value) => value,
        Err(FsError::NotFound) => Vec::new(),
        Err(error) => return Err(error),
    };
    let offset = usize::try_from(offset).map_err(|_| FsError::InvalidArgument)?;
    let end = offset
        .checked_add(data.len())
        .ok_or(FsError::FileTooLarge)?;
    if value.len() < end {
        value.resize(end, 0);
    }
    value[offset..end].copy_from_slice(data);
    fs.set_xattr(ino, &name, &value)?;
    u32::try_from(data.len()).map_err(|_| FsError::FileTooLarge)
}

/// Truncate or zero-extend a stream.
pub fn set_stream_size(fs: &dyn VfsFileSystem, ino: u64, stream: &str, size: u64) -> FsResult<()> {
    let size = usize::try_from(size).map_err(|_| FsError::FileTooLarge)?;
    let name = stream_xattr_name(stream);
    let mut value = match fs.get_xattr(ino, &name) {
        Ok(value) => value,
        Err(FsError::NotFound) => Vec::new(),
        Err(error) => return Err(error),
    };
    value.resize(size, 0);
    fs.set_xattr(ino, &name, &value)
}

/// Delete a stream.
pub fn remove_stream(fs: &dyn VfsFileSystem, ino: u64, stream: &str) -> FsResult<()> {
    fs.remove_xattr(ino, &stream_xattr_name(stream))
}

#[cfg(test)]
mod tests {
    use std::{
        fs::File,
        io::{Read, Seek, SeekFrom, Write},
        path::Path,
        sync::{Arc, Mutex},
    };

    use fs_abstraction::BlockDevice;
    use xfs_vfs::{
        format::{format_device, FormatOptions},
        XfsVfs,
    };

    use super::*;

    struct FileDevice {
        file: Mutex<File>,
        size: u64,
    }

    impl FileDevice {
        fn open(path: &Path) -> std::io::Result<Self> {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)?;
            let size = file.metadata()?.len();
            Ok(Self {
                file: Mutex::new(file),
                size,
            })
        }
    }

    impl BlockDevice for FileDevice {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> FsResult<usize> {
            let mut file = self.file.lock().unwrap();
            file.seek(SeekFrom::Start(offset))
                .map_err(|_| FsError::DiskError)?;
            file.read(buf).map_err(|_| FsError::DiskError)
        }

        fn write_at(&self, offset: u64, data: &[u8]) -> FsResult<usize> {
            let mut file = self.file.lock().unwrap();
            file.seek(SeekFrom::Start(offset))
                .map_err(|_| FsError::DiskError)?;
            file.write(data).map_err(|_| FsError::DiskError)
        }

        fn size(&self) -> u64 {
            self.size
        }

        fn supports_write(&self) -> bool {
            true
        }

        fn flush(&self) -> FsResult<()> {
            self.file
                .lock()
                .unwrap()
                .sync_all()
                .map_err(|_| FsError::DiskError)
        }
    }

    #[test]
    fn stream_names_are_split_from_the_base_file() {
        assert_eq!(split_stream_name("file.txt"), ("file.txt", None));
        assert_eq!(
            split_stream_name("file.txt:stream"),
            ("file.txt", Some("stream"))
        );
        assert_eq!(
            split_stream_name("file.txt:stream:$DATA"),
            ("file.txt", Some("stream"))
        );
        assert_eq!(split_stream_name("file.txt:$DATA"), ("file.txt", None));
        assert_eq!(split_stream_name("file.txt::$DATA"), ("file.txt", None));
        assert_eq!(
            split_stream_name(r"X:\dir\file.txt:stream"),
            (r"X:\dir\file.txt", Some("stream"))
        );
        // A drive letter colon is not a stream separator.
        assert_eq!(split_stream_name(r"X:\file.txt"), (r"X:\file.txt", None));
    }

    #[test]
    fn streams_round_trip_without_touching_the_base_file() {
        use fs_abstraction::VfsFileSystem;

        let temp = tempfile::NamedTempFile::new().unwrap();
        let size = 64 * 1024 * 1024u64;
        temp.as_file().set_len(size).unwrap();
        let device = Arc::new(FileDevice::open(temp.path()).unwrap());
        format_device(device, size, &FormatOptions::default()).unwrap();

        let device = Arc::new(FileDevice::open(temp.path()).unwrap());
        let fs = XfsVfs::with_options(device, false).unwrap();
        let base = fs.create_file(fs.root_inode(), "base.txt", 0o644).unwrap();
        let original = b"base file content";
        fs.write(base.ino, 0, original).unwrap();
        fs.flush_file(base.ino).unwrap();

        create_stream(&fs, base.ino, "stream", false).unwrap();
        let payload = b"stream payload";
        assert_eq!(
            write_stream(&fs, base.ino, "stream", 0, payload).unwrap(),
            payload.len() as u32
        );
        assert_eq!(
            stream_size(&fs, base.ino, "stream").unwrap(),
            payload.len() as u64
        );

        let mut buffer = [0u8; 32];
        let read = read_stream(&fs, base.ino, "stream", 0, &mut buffer).unwrap();
        assert_eq!(&buffer[..read as usize], payload);

        // The base file is unchanged and the stream is a separate xattr.
        let mut base_buffer = [0u8; 32];
        let read = fs.read(base.ino, 0, &mut base_buffer).unwrap();
        assert_eq!(&base_buffer[..read], original);
        assert_eq!(list_streams(&fs, base.ino).unwrap(), vec!["stream"]);

        set_stream_size(&fs, base.ino, "stream", 4).unwrap();
        assert_eq!(stream_size(&fs, base.ino, "stream").unwrap(), 4);
        remove_stream(&fs, base.ino, "stream").unwrap();
        assert!(list_streams(&fs, base.ino).unwrap().is_empty());
        assert!(matches!(
            read_stream(&fs, base.ino, "stream", 0, &mut buffer),
            Err(FsError::NotFound)
        ));
        fs.shutdown().unwrap();
    }
}
