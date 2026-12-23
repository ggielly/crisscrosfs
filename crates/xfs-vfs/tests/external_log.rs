//! External log device: the log lives in its own file, metadata in the image.

use std::{
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
    sync::{Arc, Mutex},
};

use fs_abstraction::{BlockDevice, FsError, FsResult, VfsFileSystem};
use xfs_vfs::XfsVfs;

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

fn fixture_path() -> Option<std::path::PathBuf> {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("test-images")
        .join("xfs-16M.img");
    fixture.is_file().then_some(fixture)
}

/// Copy the fixture's internal log into a separate file and clear
/// `sb_logstart`, producing an external-log image.
fn external_log_image(
    fixture: &Path,
    image: &Path,
    log: &Path,
) -> std::io::Result<xfs_rs::Superblock> {
    std::fs::copy(fixture, image)?;
    let mut bytes = std::fs::read(image)?;
    let mut sector = [0u8; 512];
    sector.copy_from_slice(&bytes[..512]);
    let mut superblock = xfs_rs::Superblock::parse(&sector).unwrap();
    let block_size = u64::from(superblock.block_size);
    let log_start = superblock.log_start * block_size;
    let log_size = u64::from(superblock.log_blocks) * block_size;
    let start = usize::try_from(log_start).unwrap();
    let end = usize::try_from(log_start + log_size).unwrap();
    std::fs::write(log, &bytes[start..end])?;

    superblock.log_start = 0;
    let patched = superblock.apply_to_sector(&sector).unwrap();
    bytes[..512].copy_from_slice(&patched);
    std::fs::write(image, bytes)?;
    Ok(superblock)
}

#[test]
fn writable_mount_uses_the_external_log_device() {
    let Some(fixture) = fixture_path() else {
        return;
    };
    let directory = tempfile::tempdir().unwrap();
    let image = directory.path().join("data.img");
    let log = directory.path().join("log.img");
    external_log_image(&fixture, &image, &log).unwrap();

    let log_before = std::fs::read(&log).unwrap();

    // A writable mount needs the external log device.
    let data = Arc::new(FileDevice::open(&image).unwrap());
    assert!(matches!(
        XfsVfs::with_options(data, false),
        Err(FsError::NotSupported)
    ));

    // Read-only without the log device still opens (it only warns).
    let data = Arc::new(FileDevice::open(&image).unwrap());
    assert!(XfsVfs::read_only(data).is_ok());

    // With the log device: replay/commit go to the log file.
    let data = Arc::new(FileDevice::open(&image).unwrap());
    let log_device = Arc::new(FileDevice::open(&log).unwrap());
    let fs = XfsVfs::with_options_and_log(data, Some(log_device), false).unwrap();
    let created = fs
        .create_file(fs.root_inode(), "external.txt", 0o644)
        .unwrap();
    fs.write(created.ino, 0, b"external log").unwrap();
    fs.flush_file(created.ino).unwrap();
    fs.shutdown().unwrap();
    drop(fs);

    let log_after = std::fs::read(&log).unwrap();
    assert_ne!(
        log_before, log_after,
        "the log file must receive the records"
    );

    // Metadata landed in the data image, not in the log file.
    let data = Arc::new(FileDevice::open(&image).unwrap());
    let log_device = Arc::new(FileDevice::open(&log).unwrap());
    let reopened = XfsVfs::with_options_and_log(data, Some(log_device), true).unwrap();
    let ino = reopened.resolve_path("/external.txt").unwrap();
    let mut buffer = [0u8; 32];
    let read = reopened.read(ino, 0, &mut buffer).unwrap();
    assert_eq!(&buffer[..read], b"external log");
}
