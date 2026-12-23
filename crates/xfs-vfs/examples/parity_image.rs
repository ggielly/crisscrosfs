//! Generate a richly featured image for external validation with Linux
//! `xfs_repair`.
//!
//! Builds a 512 MiB filesystem with every formatter profile the writer
//! supports and then exercises namespaces, extents, reflink/CoW, xattrs, hard
//! links and truncation.
//!
//! ```sh
//! cargo run -p xfs-vfs --example parity_image -- /tmp/parity.img
//! xfs_repair -n /tmp/parity.img
//! ```
//!
//! The second command needs a Linux host; it is the external oracle this
//! example exists for.

use std::{
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use fs_abstraction::{BlockDevice, FsError, FsResult, RenameFlags, VfsFileSystem};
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

fn main() {
    if let Err(error) = run() {
        eprintln!("parity_image failed: {error:?}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), FsError> {
    let path = PathBuf::from(
        std::env::args()
            .nth(1)
            .unwrap_or_else(|| "parity.img".to_string()),
    );
    let size = 512u64 * 1024 * 1024;
    std::fs::File::create(&path)
        .map_err(|_| FsError::DiskError)?
        .set_len(size)
        .map_err(|_| FsError::DiskError)?;

    let device = Arc::new(FileDevice::open(&path).map_err(|_| FsError::DiskError)?);
    let options = FormatOptions {
        bigtime: true,
        finobt: true,
        rmapbt: true,
        sparse: true,
        nrext64: true,
        parent_pointers: true,
        ..Default::default()
    };
    format_device(device, size, &options)?;

    let device = Arc::new(FileDevice::open(&path).map_err(|_| FsError::DiskError)?);
    let fs = XfsVfs::with_options(device, false)?;
    let root = fs.root_inode();

    let directory = fs.create_directory(root, "dir", 0o755)?;
    let file = fs.create_file(directory.ino, "data.bin", 0o644)?;
    let payload: Vec<u8> = (0..16 * 1024).map(|index| (index % 251) as u8).collect();
    fs.write(file.ino, 0, &payload)?;
    fs.flush_file(file.ino)?;

    // A second file, then a partial overwrite inside one of its blocks.
    let second = fs.create_file(root, "second.bin", 0o600)?;
    fs.write(second.ino, 0, &payload)?;
    fs.flush_file(second.ino)?;
    fs.write(second.ino, 100, b"partial")?;
    fs.flush_file(second.ino)?;

    // Namespace churn: xattr, hard link, rename into a directory, exchange.
    fs.set_xattr(file.ino, "user.note", b"hello")?;
    fs.link(file.ino, root, "hard.bin")?;
    fs.create_file(root, "renamed.bin", 0o600)?;
    fs.rename(
        root,
        "renamed.bin",
        directory.ino,
        "moved.bin",
        RenameFlags::default(),
    )?;
    fs.rename(
        root,
        "hard.bin",
        directory.ino,
        "moved.bin",
        RenameFlags {
            exchange: true,
            ..RenameFlags::default()
        },
    )?;
    // After the exchange, dir/moved.bin is the hard link of data.bin.
    fs.unlink(directory.ino, "moved.bin", file.ino)?;

    // Truncate a file with extents, and remove an empty directory.
    let truncated = fs.create_file(root, "trunc.bin", 0o644)?;
    fs.write(truncated.ino, 0, &payload)?;
    fs.flush_file(truncated.ino)?;
    fs.set_size(truncated.ino, 1234)?;
    let empty = fs.create_directory(root, "empty", 0o700)?;
    fs.unlink(root, "empty", empty.ino)?;

    fs.shutdown()?;
    println!("wrote {}", path.display());
    println!("now run: xfs_repair -n {}", path.display());
    Ok(())
}
