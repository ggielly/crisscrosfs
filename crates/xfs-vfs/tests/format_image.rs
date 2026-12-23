//! Format a real image file, then reopen it through the VFS: read-only first,
//! then read-write to create and read back a file.

use std::{
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
    sync::{Arc, Mutex},
};

use fs_abstraction::{BlockDevice, FsError, FsResult, VfsFileSystem, VfsFileType};
use xfs_vfs::{
    format::{format_device, FormatOptions},
    XfsVfs,
};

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
fn formats_a_file_and_reopens_it_read_only_then_read_write() {
    let temp = tempfile::NamedTempFile::new().unwrap();
    let size = 64 * 1024 * 1024u64;
    temp.as_file().set_len(size).unwrap();

    let device = Arc::new(FileDevice::open(temp.path()).unwrap());
    let report = format_device(device, size, &FormatOptions::default()).unwrap();
    assert_eq!(report.ag_count, 4);
    assert_eq!(report.root_inode, 128);
    assert!(report.free_blocks > 0);

    // 1. Read-only reopen: the root directory exists and is empty.
    let device = Arc::new(FileDevice::open(temp.path()).unwrap());
    let fs = XfsVfs::read_only(device).unwrap();
    let root = fs.stat(fs.root_inode()).unwrap();
    assert_eq!(root.file_type, VfsFileType::Directory);
    assert_eq!(root.mode & 0o777, 0o755);
    assert!(fs.readdir(fs.root_inode()).unwrap().is_empty());
    drop(fs);

    // 2. Read-write reopen: create, write, flush, clean shutdown.
    let device = Arc::new(FileDevice::open(temp.path()).unwrap());
    let fs = XfsVfs::with_options(device, false).unwrap();
    let created = fs.create_file(fs.root_inode(), "hello.txt", 0o644).unwrap();
    let payload = b"hello from a formatted image";
    assert_eq!(fs.write(created.ino, 0, payload).unwrap(), payload.len());
    fs.flush_file(created.ino).unwrap();
    fs.shutdown().unwrap();
    drop(fs);

    // 3. Reopen read-only: the file and its data survived.
    let device = Arc::new(FileDevice::open(temp.path()).unwrap());
    let fs = XfsVfs::read_only(device).unwrap();
    let ino = fs.resolve_path("/hello.txt").unwrap();
    let mut buffer = [0u8; 64];
    let read = fs.read(ino, 0, &mut buffer).unwrap();
    assert_eq!(&buffer[..read], payload);
    let names: Vec<_> = fs
        .readdir(fs.root_inode())
        .unwrap()
        .into_iter()
        .map(|entry| entry.name)
        .collect();
    assert_eq!(names, vec!["hello.txt".to_string()]);
}
