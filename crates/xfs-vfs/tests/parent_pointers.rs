//! Parent-pointer records: the audit must cross-check forward dirents with
//! the reverse records stored in the parent attribute namespace.

use std::{
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
    sync::{Arc, Mutex},
};

use fs_abstraction::{BlockDevice, FsError, FsResult, RenameFlags, VfsFileSystem};
use xfs_rs::attr::ParentRec;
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
fn parent_records_cross_check_after_namespace_operations() {
    let temp = tempfile::NamedTempFile::new().unwrap();
    let size = 64 * 1024 * 1024u64;
    temp.as_file().set_len(size).unwrap();
    let device = Arc::new(FileDevice::open(temp.path()).unwrap());
    format_device(device, size, &FormatOptions::default()).unwrap();

    let device = Arc::new(FileDevice::open(temp.path()).unwrap());
    let fs = XfsVfs::with_options(device, false).unwrap();
    let root = fs.root_inode();
    let root_gen = fs.inode_generation(root).unwrap();
    let dir = fs.create_directory(root, "pp", 0o755).unwrap();
    let dir_gen = fs.inode_generation(dir.ino).unwrap();
    let file = fs.create_file(dir.ino, "f.txt", 0o644).unwrap();

    // The namespace layer does not maintain parent pointers yet, so write the
    // records the audit is meant to cross-check: one per dirent.
    fs.set_xattr(
        dir.ino,
        "parent.pp",
        &ParentRec {
            parent_ino: root,
            parent_gen: root_gen,
        }
        .to_bytes(),
    )
    .unwrap();
    fs.set_xattr(
        file.ino,
        "parent.f.txt",
        &ParentRec {
            parent_ino: dir.ino,
            parent_gen: dir_gen,
        }
        .to_bytes(),
    )
    .unwrap();

    let audit = fs.audit_parent_pointers().unwrap();
    assert!(audit.is_clean(), "{:?}", audit.problems);
    assert_eq!(audit.entries_checked, 2);
    assert_eq!(audit.records_checked, 2);

    // A record naming the wrong parent is detected in both directions.
    fs.set_xattr(
        file.ino,
        "parent.f.txt",
        &ParentRec {
            parent_ino: root,
            parent_gen: root_gen,
        }
        .to_bytes(),
    )
    .unwrap();
    let audit = fs.audit_parent_pointers().unwrap();
    assert!(!audit.is_clean());
    assert!(
        audit
            .problems
            .iter()
            .any(|problem| problem.contains("has no parent record")),
        "{:?}",
        audit.problems
    );
    assert!(
        audit
            .problems
            .iter()
            .any(|problem| problem.contains("does not resolve")),
        "{:?}",
        audit.problems
    );

    // Restore the record, then verify the audit after a clean remount.
    fs.set_xattr(
        file.ino,
        "parent.f.txt",
        &ParentRec {
            parent_ino: dir.ino,
            parent_gen: dir_gen,
        }
        .to_bytes(),
    )
    .unwrap();
    fs.shutdown().unwrap();
    drop(fs);

    let device = Arc::new(FileDevice::open(temp.path()).unwrap());
    let reopened = XfsVfs::read_only(device).unwrap();
    let audit = reopened.audit_parent_pointers().unwrap();
    assert!(audit.is_clean(), "{:?}", audit.problems);
    assert_eq!(audit.records_checked, 2);
}

/// Turn on the PARENT feature bit in every superblock copy of a formatted
/// image.
fn enable_parent_feature(path: &Path) {
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    let mut sector = [0u8; 512];
    file.seek(SeekFrom::Start(0)).unwrap();
    file.read_exact(&mut sector).unwrap();
    let mut superblock = xfs_rs::Superblock::parse(&sector).unwrap();
    superblock.features_incompat |= xfs_rs::XFS_SB_FEAT_INCOMPAT_PARENT;
    let raw = superblock.apply_to_sector(&sector).unwrap();
    for ag in 0..superblock.ag_count {
        let offset =
            u64::from(ag) * u64::from(superblock.ag_blocks) * u64::from(superblock.block_size);
        file.seek(SeekFrom::Start(offset)).unwrap();
        file.write_all(&raw).unwrap();
    }
    file.sync_all().unwrap();
}

fn audit(fs: &XfsVfs) -> xfs_vfs::ParentAudit {
    let audit = fs.audit_parent_pointers().unwrap();
    assert!(audit.is_clean(), "{:?}", audit.problems);
    audit
}

#[test]
fn namespace_operations_maintain_parent_records() {
    let temp = tempfile::NamedTempFile::new().unwrap();
    let size = 64 * 1024 * 1024u64;
    temp.as_file().set_len(size).unwrap();
    let device = Arc::new(FileDevice::open(temp.path()).unwrap());
    format_device(device, size, &FormatOptions::default()).unwrap();
    enable_parent_feature(temp.path());

    let device = Arc::new(FileDevice::open(temp.path()).unwrap());
    let fs = XfsVfs::with_options(device, false).unwrap();
    let root = fs.root_inode();
    let dir = fs.create_directory(root, "pp", 0o755).unwrap();
    assert_eq!(audit(&fs).records_checked, 1);

    let file = fs.create_file(dir.ino, "f.txt", 0o644).unwrap();
    fs.write(file.ino, 0, b"hello parent pointers").unwrap();
    fs.flush_file(file.ino).unwrap();
    assert_eq!(audit(&fs).records_checked, 2);

    // A second hard link adds a second record for the same inode.
    fs.link(file.ino, root, "hard.txt").unwrap();
    assert_eq!(audit(&fs).records_checked, 3);

    // Renames move the records with the entries.
    fs.rename(dir.ino, "f.txt", root, "moved.txt", RenameFlags::default())
        .unwrap();
    assert_eq!(audit(&fs).records_checked, 3);
    fs.rename(
        root,
        "hard.txt",
        dir.ino,
        "renamed.txt",
        RenameFlags::default(),
    )
    .unwrap();
    assert_eq!(audit(&fs).records_checked, 3);

    // Unlinking one link keeps the other record; unlinking the last link
    // frees the inode and its records.
    fs.unlink(dir.ino, "renamed.txt", file.ino).unwrap();
    assert_eq!(audit(&fs).records_checked, 2);
    fs.unlink(root, "moved.txt", file.ino).unwrap();
    assert_eq!(audit(&fs).records_checked, 1);
    fs.unlink(root, "pp", dir.ino).unwrap();
    assert_eq!(audit(&fs).records_checked, 0);

    fs.shutdown().unwrap();
    drop(fs);

    let device = Arc::new(FileDevice::open(temp.path()).unwrap());
    let reopened = XfsVfs::read_only(device).unwrap();
    assert!(reopened.audit_parent_pointers().unwrap().is_clean());
}

#[test]
fn exchange_swaps_parent_records() {
    let temp = tempfile::NamedTempFile::new().unwrap();
    let size = 64 * 1024 * 1024u64;
    temp.as_file().set_len(size).unwrap();
    let device = Arc::new(FileDevice::open(temp.path()).unwrap());
    format_device(device, size, &FormatOptions::default()).unwrap();
    enable_parent_feature(temp.path());

    let device = Arc::new(FileDevice::open(temp.path()).unwrap());
    let fs = XfsVfs::with_options(device, false).unwrap();
    let root = fs.root_inode();
    let left_dir = fs.create_directory(root, "left", 0o755).unwrap();
    let right_dir = fs.create_directory(root, "right", 0o755).unwrap();
    let left = fs.create_file(left_dir.ino, "a.txt", 0o644).unwrap();
    let right = fs.create_file(right_dir.ino, "b.txt", 0o644).unwrap();
    fs.write(left.ino, 0, b"left content").unwrap();
    fs.flush_file(left.ino).unwrap();
    fs.write(right.ino, 0, b"right content").unwrap();
    fs.flush_file(right.ino).unwrap();

    // Records before the exchange: left/a.txt and right/b.txt.
    assert_eq!(audit(&fs).records_checked, 4);
    fs.rename(
        left_dir.ino,
        "a.txt",
        right_dir.ino,
        "b.txt",
        RenameFlags {
            exchange: true,
            ..RenameFlags::default()
        },
    )
    .unwrap();
    assert_eq!(audit(&fs).records_checked, 4);

    // The records followed the exchanged entries.
    let left_records = fs.parent_records(left.ino).unwrap();
    assert!(
        left_records
            .iter()
            .any(|record| record.name == b"b.txt" && record.parent_ino == right_dir.ino),
        "{left_records:?}"
    );
    let right_records = fs.parent_records(right.ino).unwrap();
    assert!(
        right_records
            .iter()
            .any(|record| record.name == b"a.txt" && record.parent_ino == left_dir.ino),
        "{right_records:?}"
    );

    fs.shutdown().unwrap();
    drop(fs);

    let device = Arc::new(FileDevice::open(temp.path()).unwrap());
    let reopened = XfsVfs::read_only(device).unwrap();
    assert!(reopened.audit_parent_pointers().unwrap().is_clean());
}
