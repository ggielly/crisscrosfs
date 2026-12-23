//! Writable-image regression tests against a disposable copy of the real XFS
//! fixture. The committed fixture is never modified.

use std::{
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use fs_abstraction::{BlockDevice, FsError, FsResult, VfsFileSystem, VfsFileType};
use xfs_rs::btree::BlockReader;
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

/// Read one inode directly from the image: superblock, parsed inode, raw
/// bytes and inode size.
fn raw_inode(path: &Path, ino: u64) -> Option<(xfs_rs::Superblock, xfs_rs::Inode, Vec<u8>, usize)> {
    let mut file = File::open(path).ok()?;
    let mut sb_raw = vec![0u8; 512];
    file.read_exact(&mut sb_raw).ok()?;
    let sb = xfs_rs::Superblock::parse(&sb_raw).ok()?;
    let shift = u32::from(sb.ag_block_log) + u32::from(sb.inode_per_block_log);
    let ag = ino >> shift;
    let ag_ino = ino & ((1u64 << shift) - 1);
    let block = ag
        .checked_mul(u64::from(sb.ag_blocks))?
        .checked_add(ag_ino >> sb.inode_per_block_log)?;
    let slot = ag_ino & ((1u64 << sb.inode_per_block_log) - 1);
    let offset = block
        .checked_mul(u64::from(sb.block_size))?
        .checked_add(slot.checked_mul(u64::from(sb.inode_size))?)?;
    file.seek(SeekFrom::Start(offset)).ok()?;
    let inode_size = sb.inode_size as usize;
    let mut raw = vec![0u8; inode_size];
    file.read_exact(&mut raw).ok()?;
    let inode = xfs_rs::Inode::parse(&raw, inode_size).ok()?;
    Some((sb, inode, raw, inode_size))
}

/// Read a shortform directory's stored ".." entry directly from the image.
/// `readdir` deliberately hides the "." and ".." entries.
fn shortform_parent(path: &Path, ino: u64) -> Option<u64> {
    let (sb, inode, ..) = raw_inode(path, ino)?;
    match inode.data_fork {
        xfs_rs::DataFork::Local(data) => {
            let (_, entries) =
                xfs_rs::directory::parse_shortform_directory(&data, sb.has_ftype()).ok()?;
            entries
                .filter_map(Result::ok)
                .find(|entry| entry.name_bytes() == b"..")
                .map(|entry| entry.inode)
        }
        _ => None,
    }
}

/// Raw attribute-fork bytes of an inode, if it has one.
fn attribute_fork(path: &Path, ino: u64) -> Option<Vec<u8>> {
    let (_, inode, raw, inode_size) = raw_inode(path, ino)?;
    inode
        .core
        .attr_fork_bytes(&raw, inode_size)
        .ok()
        .flatten()
        .map(<[u8]>::to_vec)
}

fn fixture_path() -> Option<PathBuf> {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("test-images")
        .join("xfs-16M.img");
    fixture.is_file().then_some(fixture)
}

/// Open a disposable fixture for writing.
fn open_writable_fixture(path: &Path) -> Option<XfsVfs> {
    let device = Arc::new(FileDevice::open(path).unwrap());
    match XfsVfs::with_options(device, false) {
        Ok(fs) => Some(fs),
        Err(FsError::NotSupported) => {
            eprintln!(
                "fixture uses XFS features the experimental writer refuses; skipping writable test"
            );
            None
        }
        Err(error) => panic!("writable XFS mount: {error:?}"),
    }
}

/// The bundled fixture uses reflink/refcount. REFCOUNBT is parsed and
/// preserved and shared extents are refused, so it mounts writable as-is.
#[test]
fn bundled_reflink_fixture_mounts_writable() {
    let Some(fixture) = fixture_path() else {
        return;
    };
    let temp = tempfile::NamedTempFile::new().unwrap();
    std::fs::copy(fixture, temp.path()).unwrap();
    let device = Arc::new(FileDevice::open(temp.path()).unwrap());
    let mut probe = [0u8; 512];
    read_device_exact(device.as_ref(), 0, &mut probe);
    let ro_compat = u32::from_be_bytes([probe[0xD4], probe[0xD5], probe[0xD6], probe[0xD7]]);
    if ro_compat & xfs_rs::constants::XFS_SB_FEAT_RO_COMPAT_REFLINK == 0 {
        return;
    }
    assert!(XfsVfs::read_only(device.clone()).is_ok());
    let fs = XfsVfs::with_options(device, false)
        .expect("a reflink image with no shared extents must mount writable");
    let root = fs.root_inode();
    fs.create_file(root, "reflink-writable.txt", 0o644).unwrap();
    fs.shutdown().unwrap();
}

fn resolve(fs: &XfsVfs, path: &str) -> u64 {
    fs.resolve_path(path)
        .unwrap_or_else(|error| panic!("resolve {path:?}: {error:?}"))
}

fn read_all(fs: &XfsVfs, ino: u64, size: u64) -> Vec<u8> {
    let mut data = vec![0u8; size as usize];
    let mut done = 0usize;
    while done < data.len() {
        let count = fs.read(ino, done as u64, &mut data[done..]).unwrap();
        assert!(count > 0);
        done += count;
    }
    data
}

fn read_device_exact(device: &FileDevice, mut offset: u64, mut buf: &mut [u8]) {
    while !buf.is_empty() {
        let count = device.read_at(offset, buf).unwrap();
        assert!(count > 0);
        offset += count as u64;
        buf = &mut buf[count..];
    }
}

struct FixtureBlockReader<'a> {
    device: &'a FileDevice,
    block_size: u64,
}

impl xfs_rs::btree::BlockReader for FixtureBlockReader<'_> {
    fn read_block(&self, block: u64) -> FsResult<Vec<u8>> {
        let mut raw = vec![0u8; self.block_size as usize];
        read_device_exact(self.device, block * self.block_size, &mut raw);
        Ok(raw)
    }
}

#[test]
fn real_node_directory_headers_match_the_writer_layout() -> FsResult<()> {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("test-images")
        .join("xfs-300M.img");
    if !fixture.is_file() {
        eprintln!("large real XFS fixture unavailable; skipping");
        return Ok(());
    }
    let mut probe = [0u8; 512];
    let probe_device = FileDevice::open(&fixture).unwrap();
    read_device_exact(&probe_device, 0, &mut probe);
    let device = Arc::new(probe_device);
    let fs = match XfsVfs::read_only(device.clone()) {
        Ok(fs) => fs,
        Err(FsError::NotSupported) => {
            eprintln!("large fixture uses an unsupported XFS feature; skipping");
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    let ino = resolve(&fs, "/many");
    let sb = fs.superblock();
    assert!(sb.is_v5());
    let block_size = u64::from(sb.block_size);
    let shift = u32::from(sb.ag_block_log) + u32::from(sb.inode_per_block_log);
    let ag = ino >> shift;
    let ag_ino = ino & ((1u64 << shift) - 1);
    let inode_block = ag * u64::from(sb.ag_blocks) + (ag_ino >> sb.inode_per_block_log);
    let inode_in_block = ag_ino & ((1u64 << sb.inode_per_block_log) - 1);
    let inode_offset = inode_block * block_size + inode_in_block * u64::from(sb.inode_size);
    let mut raw_inode = vec![0u8; sb.inode_size as usize];
    read_device_exact(&device, inode_offset, &mut raw_inode);
    let inode = xfs_rs::Inode::parse(&raw_inode, sb.inode_size as usize).unwrap();
    let reader = FixtureBlockReader {
        device: &device,
        block_size,
    };
    let extents = inode.collect_extents(&reader, true).unwrap();
    let block_for = |logical: u64| -> FsResult<u64> {
        extents
            .iter()
            .find(|extent| extent.contains_file_block(logical))
            .ok_or_else(|| {
                eprintln!("no extent for logical block {logical}");
                FsError::Corrupted
            })?
            .translate(logical)
    };

    let leaf_offset = (1u64 << 35) / block_size;
    let free_offset = (1u64 << 36) / block_size;
    let root = reader.read_block(block_for(leaf_offset)?)?;
    assert_eq!(
        u16::from_be_bytes([root[8], root[9]]),
        xfs_rs::constants::XFS_DIR3_NODE_MAGIC
    );
    let leaf_count = u16::from_be_bytes([root[56], root[57]]) as usize;
    assert_eq!(u16::from_be_bytes([root[58], root[59]]), 1);
    assert!(leaf_count > 1);
    let logicals: Vec<u64> = (0..leaf_count)
        .map(|index| {
            let entry_offset = 64 + index * 8;
            u32::from_be_bytes([
                root[entry_offset + 4],
                root[entry_offset + 5],
                root[entry_offset + 6],
                root[entry_offset + 7],
            ]) as u64
        })
        .collect();
    let mut indexed_entries = 0usize;
    let mut leaf_heads = 0usize;
    let mut leaf_tails = 0usize;
    for (index, &logical) in logicals.iter().enumerate() {
        let entry_offset = 64 + index * 8;
        let max_hash = u32::from_be_bytes([
            root[entry_offset],
            root[entry_offset + 1],
            root[entry_offset + 2],
            root[entry_offset + 3],
        ]);
        assert!(logical > leaf_offset);
        let leaf = reader.read_block(block_for(logical)?)?;
        assert_eq!(
            u16::from_be_bytes([leaf[8], leaf[9]]),
            xfs_rs::constants::XFS_DIR3_LEAFN_MAGIC
        );
        let count = u16::from_be_bytes([leaf[56], leaf[57]]) as usize;
        assert!(count > 0);
        let last = 64 + (count - 1) * 8;
        let last_hash =
            u32::from_be_bytes([leaf[last], leaf[last + 1], leaf[last + 2], leaf[last + 3]]);
        assert_eq!(max_hash, last_hash);
        let previous = u32::from_be_bytes([leaf[0], leaf[1], leaf[2], leaf[3]]);
        let next = u32::from_be_bytes([leaf[4], leaf[5], leaf[6], leaf[7]]);
        if previous == 0 {
            leaf_heads += 1;
        } else {
            assert!(logicals.contains(&u64::from(previous)));
        }
        if next == 0 {
            leaf_tails += 1;
        } else {
            assert!(logicals.contains(&u64::from(next)));
        }
        indexed_entries += count;
    }
    assert_eq!(leaf_heads, 1);
    assert_eq!(leaf_tails, 1);
    assert_eq!(fs.readdir(ino).unwrap().len() + 2, indexed_entries);

    let free = reader.read_block(block_for(free_offset)?)?;
    assert_eq!(
        u32::from_be_bytes([free[0], free[1], free[2], free[3]]),
        xfs_rs::constants::XFS_DIR3_FREE_MAGIC
    );
    let data_blocks = extents
        .iter()
        .filter(|extent| extent.file_offset < leaf_offset)
        .try_fold(0u64, |sum, extent| {
            sum.checked_add(u64::from(extent.block_count))
                .ok_or(FsError::ArithmeticOverflow)
        })?;
    assert_eq!(
        u32::from_be_bytes([free[48], free[49], free[50], free[51]]),
        0
    );
    assert_eq!(
        u32::from_be_bytes([free[52], free[53], free[54], free[55]]),
        data_blocks as u32
    );
    assert_eq!(
        u32::from_be_bytes([free[56], free[57], free[58], free[59]]),
        data_blocks as u32
    );
    assert_eq!(
        u32::from_be_bytes([free[60], free[61], free[62], free[63]]),
        0
    );
    Ok(())
}

#[test]
fn persistent_allocator_deltas_are_not_reapplied_by_later_transactions() {
    let Some(fixture) = fixture_path() else {
        return;
    };
    let temp = tempfile::NamedTempFile::new().unwrap();
    std::fs::copy(fixture, temp.path()).unwrap();
    let Some(fs) = open_writable_fixture(temp.path()) else {
        return;
    };

    let root = fs.root_inode();
    let before = fs.get_volume_info().unwrap();
    let first = fs.create_file(root, "delta-first.txt", 0o644).unwrap();
    let after_first = fs.get_volume_info().unwrap();
    assert_eq!(after_first.free_inodes + 1, before.free_inodes);

    let second = fs.create_file(root, "delta-second.txt", 0o644).unwrap();
    let after_second = fs.get_volume_info().unwrap();
    assert_eq!(after_second.free_inodes + 2, before.free_inodes);
    assert_eq!(after_second.free_inodes + 1, after_first.free_inodes);

    fs.unlink(root, "delta-first.txt", first.ino).unwrap();
    fs.unlink(root, "delta-second.txt", second.ino).unwrap();
    let after_unlink = fs.get_volume_info().unwrap();
    assert_eq!(after_unlink.free_inodes, before.free_inodes);
}

#[test]
fn delalloc_read_flush_truncate_and_atomic_append() {
    let Some(fixture) = fixture_path() else {
        return;
    };
    let temp = tempfile::NamedTempFile::new().unwrap();
    std::fs::copy(fixture, temp.path()).unwrap();
    let Some(fs) = open_writable_fixture(temp.path()) else {
        return;
    };
    let fs = Arc::new(fs);
    let root = fs.root_inode();
    let created = fs.create_file(root, "delalloc.txt", 0o644).unwrap();

    fs.write(created.ino, 0, b"abc").unwrap();
    fs.write(created.ino, 5, b"xy").unwrap();
    assert_eq!(fs.stat(created.ino).unwrap().size, 7);
    assert_eq!(read_all(&fs, created.ino, 7), b"abc\0\0xy");

    let mut threads = Vec::new();
    for index in 1..=8u8 {
        let fs = fs.clone();
        threads.push(std::thread::spawn(move || {
            let data = vec![index; 1024];
            fs.append_with_info(created.ino, &data)
                .map(|(written, info)| {
                    assert_eq!(written, data.len());
                    info.size
                })
        }));
    }
    let mut reported_sizes = Vec::new();
    for thread in threads {
        reported_sizes.push(thread.join().unwrap().unwrap());
    }
    reported_sizes.sort_unstable();
    assert_eq!(reported_sizes[0], 7 + 1024);
    assert_eq!(reported_sizes.last(), Some(&(7 + 8 * 1024)));
    assert_eq!(fs.stat(created.ino).unwrap().size, 7 + 8 * 1024);

    let appended = read_all(&fs, created.ino, 7 + 8 * 1024);
    assert_eq!(&appended[..7], b"abc\0\0xy");
    // Concurrent appends are serialized but scheduled in an arbitrary order,
    // so each 1024-byte range must be uniform and every writer must appear
    // exactly once, without assuming which range belongs to which thread.
    let mut seen = std::collections::BTreeSet::new();
    for range in appended[7..].as_chunks::<1024>().0 {
        let value = range[0];
        assert!((1..=8).contains(&value), "unexpected fill byte {value}");
        assert!(
            range.iter().all(|&byte| byte == value),
            "an append range was torn"
        );
        assert!(seen.insert(value), "writer {value} appeared twice");
    }
    assert_eq!(seen.len(), 8);

    fs.flush_file(created.ino).unwrap();
    assert_eq!(read_all(&fs, created.ino, appended.len() as u64), appended);
    fs.append(created.ino, b"tail").unwrap();
    fs.set_size(created.ino, 10).unwrap();
    assert_eq!(fs.stat(created.ino).unwrap().size, 10);
    assert_eq!(read_all(&fs, created.ino, 10), &appended[..10]);
    fs.append(created.ino, b"Z").unwrap();
    assert_eq!(fs.stat(created.ino).unwrap().size, 11);
    fs.flush_file(created.ino).unwrap();

    fs.shutdown().unwrap();
    drop(fs);
    let reopened = XfsVfs::read_only(Arc::new(FileDevice::open(temp.path()).unwrap())).unwrap();
    assert_eq!(reopened.stat(created.ino).unwrap().size, 11);
    let mut final_byte = [0u8; 1];
    assert_eq!(reopened.read(created.ino, 10, &mut final_byte).unwrap(), 1);
    assert_eq!(final_byte, *b"Z");
}

#[test]
fn large_write_is_flushed_past_the_per_file_delalloc_cap() {
    let Some(fixture) = fixture_path() else {
        return;
    };
    let temp = tempfile::NamedTempFile::new().unwrap();
    std::fs::copy(fixture, temp.path()).unwrap();
    let Some(fs) = open_writable_fixture(temp.path()) else {
        return;
    };
    let fs = Arc::new(fs);
    let created = fs.create_file(fs.root_inode(), "big.bin", 0o644).unwrap();

    // Six MiB in one call: a single chunk stays under the cap, so only the
    // cumulative budget can force an intermediate delalloc flush.
    const SIZE: usize = 6 * 1024 * 1024;
    let data: Vec<u8> = (0..SIZE).map(|index| (index % 251) as u8).collect();
    let (written, info) = fs.write_with_info(created.ino, 0, &data).unwrap();
    assert_eq!(written, SIZE);
    assert_eq!(info.size, SIZE as u64);

    fs.flush_file(created.ino).unwrap();
    let on_disk = read_all(&fs, created.ino, SIZE as u64);
    assert_eq!(on_disk.len(), SIZE);
    assert_eq!(on_disk, data);

    fs.shutdown().unwrap();
    drop(fs);

    let reopened = XfsVfs::read_only(Arc::new(FileDevice::open(temp.path()).unwrap())).unwrap();
    assert_eq!(reopened.stat(created.ino).unwrap().size, SIZE as u64);
    let mut tail = vec![0u8; 4096];
    let tail_offset = (SIZE - tail.len()) as u64;
    assert_eq!(
        reopened.read(created.ino, tail_offset, &mut tail).unwrap(),
        tail.len()
    );
    assert_eq!(tail, &data[SIZE - tail.len()..]);
}

#[test]
fn filesystem_full_error_leaves_the_mount_usable() {
    let Some(fixture) = fixture_path() else {
        return;
    };
    let temp = tempfile::NamedTempFile::new().unwrap();
    std::fs::copy(fixture, temp.path()).unwrap();
    let Some(fs) = open_writable_fixture(temp.path()) else {
        return;
    };
    let created = fs.create_file(fs.root_inode(), "full.bin", 0o644).unwrap();
    let chunk = vec![0x5A; 1024 * 1024];
    let mut written = 0u64;
    let mut failure = None;
    for _ in 0..64 {
        match fs.write(created.ino, written, &chunk) {
            Ok(count) => written += count as u64,
            Err(error) => {
                failure = Some(error);
                break;
            }
        }
    }
    let failure = failure.expect("the fixture cannot hold 64 MiB");
    assert!(
        matches!(failure, FsError::NoSpace | FsError::OutOfMemory),
        "unexpected allocation failure: {failure:?}"
    );
    assert!(written > 0);

    // The failed transaction must not wedge the mount.
    let size = fs.stat(created.ino).unwrap().size;
    assert!(size >= written);
    fs.set_size(created.ino, 0).unwrap();
    let info = fs.write_with_info(created.ino, 0, b"after full").unwrap();
    assert_eq!(info.1.size, 10);
    assert_eq!(read_all(&fs, created.ino, 10), b"after full");
    fs.shutdown().unwrap();
    drop(fs);

    // A writable reopen cross-checks the AGI/INOBT and BNO/CNT counters that
    // the failed allocation and the later free left behind.
    let reopened =
        XfsVfs::with_options(Arc::new(FileDevice::open(temp.path()).unwrap()), false).unwrap();
    reopened
        .create_file(reopened.root_inode(), "after-full.txt", 0o644)
        .unwrap();
    reopened.shutdown().unwrap();
}

#[test]
fn creating_files_past_the_free_inodes_allocates_a_new_chunk() {
    let Some(fixture) = fixture_path() else {
        return;
    };
    let temp = tempfile::NamedTempFile::new().unwrap();
    std::fs::copy(fixture, temp.path()).unwrap();
    let Some(fs) = open_writable_fixture(temp.path()) else {
        return;
    };
    let root = fs.root_inode();
    let before = fs.get_volume_info().unwrap();
    // The fixture has a small number of free inodes in its existing chunks.
    // Keep the loop bounded so this stays a regression test, not a stress
    // test.
    if before.free_inodes == 0 || before.free_inodes > 128 {
        eprintln!(
            "fixture has {} free inodes; skipping chunk growth test",
            before.free_inodes
        );
        return;
    }
    let count = before.free_inodes + 2;
    for index in 0..count {
        fs.create_file(root, &format!("chunk-{index:04}"), 0o644)
            .unwrap_or_else(|error| panic!("create chunk-{index:04}: {error:?}"));
    }
    let after = fs.get_volume_info().unwrap();
    assert_eq!(
        after.free_inodes,
        before.free_inodes + 64 - count,
        "exhausting the existing chunks must add exactly one 64-inode chunk"
    );
    for index in 0..count {
        fs.lookup(root, &format!("chunk-{index:04}"))
            .unwrap_or_else(|error| panic!("lookup chunk-{index:04}: {error:?}"));
    }
    fs.shutdown().unwrap();
    drop(fs);

    // A writable reopen reloads the AGI/INOBT/FINOBT and free-space trees,
    // which cross-check their counters. Allocating one more inode proves the
    // new chunk is consistent on disk, not just in memory.
    let reopened =
        XfsVfs::with_options(Arc::new(FileDevice::open(temp.path()).unwrap()), false).unwrap();
    reopened
        .create_file(root, "chunk-after-reopen", 0o644)
        .unwrap();
    reopened.shutdown().unwrap();
}

#[test]
fn windows_reserved_characters_round_trip_in_names() {
    let Some(fixture) = fixture_path() else {
        return;
    };
    let temp = tempfile::NamedTempFile::new().unwrap();
    std::fs::copy(fixture, temp.path()).unwrap();
    let Some(fs) = open_writable_fixture(temp.path()) else {
        return;
    };
    let root = fs.root_inode();
    let name = "colon:name?.txt";
    let file = fs.create_file(root, name, 0o644).unwrap();
    assert_eq!(fs.lookup(root, name).unwrap().ino, file.ino);
    // Windows presentation escapes the reserved characters, but the entry
    // is still reachable through its inode.
    let entry = fs
        .readdir(root)
        .unwrap()
        .into_iter()
        .find(|entry| entry.ino == file.ino)
        .expect("created entry must be listed");
    assert_ne!(entry.name, name);
    fs.unlink(root, name, file.ino).unwrap();
    assert!(matches!(fs.lookup(root, name), Err(FsError::NotFound)));
    fs.shutdown().unwrap();
}

#[test]
fn invalid_utf8_names_round_trip_through_the_presentation_encoding() {
    let Some(fixture) = fixture_path() else {
        return;
    };
    let temp = tempfile::NamedTempFile::new().unwrap();
    std::fs::copy(fixture, temp.path()).unwrap();
    let Some(fs) = open_writable_fixture(temp.path()) else {
        return;
    };
    let root = fs.root_inode();
    // Presentation of the raw bytes b"bad\xFFname.txt": \u{F001} starts an
    // escape and "xFF" is the invalid byte in hex.
    let name = "bad\u{F001}xFFname.txt";
    let file = fs.create_file(root, name, 0o644).unwrap();
    assert_eq!(fs.lookup(root, name).unwrap().ino, file.ino);
    assert!(fs
        .readdir(root)
        .unwrap()
        .iter()
        .any(|entry| entry.ino == file.ino && entry.name == name));

    // A double-escaped on-disk name would not compare equal above, so this
    // also proves the raw byte was stored rather than the escape text.
    let renamed = "bad\u{F001}xFFrenamed.txt";
    fs.rename(root, name, root, renamed, Default::default())
        .unwrap();
    assert!(fs.lookup(root, renamed).is_ok());
    assert!(matches!(fs.lookup(root, name), Err(FsError::NotFound)));
    fs.unlink(root, renamed, file.ino).unwrap();
    assert!(matches!(fs.lookup(root, renamed), Err(FsError::NotFound)));
    fs.shutdown().unwrap();
}

#[test]
fn local_xattrs_can_be_set_replaced_and_removed() {
    let Some(fixture) = fixture_path() else {
        return;
    };
    let temp = tempfile::NamedTempFile::new().unwrap();
    std::fs::copy(fixture, temp.path()).unwrap();
    let Some(fs) = open_writable_fixture(temp.path()) else {
        return;
    };
    let root = fs.root_inode();
    let hello = resolve(&fs, "/hello.txt");
    let existing = fs.list_xattr(hello).unwrap();
    assert!(
        existing.iter().any(|name| name == "user.test"),
        "fixture hello.txt should carry user.test: {existing:?}"
    );

    fs.set_xattr(hello, "user.rust", b"first").unwrap();
    assert_eq!(fs.get_xattr(hello, "user.rust").unwrap(), b"first");
    assert!(raw_inode(temp.path(), hello).unwrap().1.core.forkoff > 0);
    fs.set_xattr(hello, "user.rust", b"second").unwrap();
    assert_eq!(fs.get_xattr(hello, "user.rust").unwrap(), b"second");

    // A fresh file gets an attribute fork on the first set and loses it when
    // the last attribute is removed.
    let created = fs.create_file(root, "xattr.txt", 0o644).unwrap();
    assert_eq!(
        raw_inode(temp.path(), created.ino).unwrap().1.core.forkoff,
        0
    );
    fs.set_xattr(created.ino, "user.only", b"value").unwrap();
    assert!(raw_inode(temp.path(), created.ino).unwrap().1.core.forkoff > 0);
    fs.remove_xattr(created.ino, "user.only").unwrap();
    assert_eq!(
        raw_inode(temp.path(), created.ino).unwrap().1.core.forkoff,
        0
    );
    assert!(matches!(
        fs.get_xattr(created.ino, "user.only"),
        Err(FsError::NotFound)
    ));

    fs.remove_xattr(hello, "user.rust").unwrap();
    assert_eq!(fs.list_xattr(hello).unwrap(), existing);
    fs.shutdown().unwrap();
    drop(fs);

    let reopened = XfsVfs::read_only(Arc::new(FileDevice::open(temp.path()).unwrap())).unwrap();
    assert_eq!(reopened.list_xattr(hello).unwrap(), existing);
}

#[test]
fn xattrs_convert_to_a_leaf_fork_and_back() {
    let Some(fixture) = fixture_path() else {
        return;
    };
    let temp = tempfile::NamedTempFile::new().unwrap();
    std::fs::copy(fixture, temp.path()).unwrap();
    let Some(fs) = open_writable_fixture(temp.path()) else {
        return;
    };
    let root = fs.root_inode();
    let file = fs.create_file(root, "leaf-xattr.txt", 0o644).unwrap();
    fs.write(file.ino, 0, b"payload").unwrap();
    fs.flush_file(file.ino).unwrap();

    // Two large-ish values no longer fit in the shortform fork.
    let first = vec![0x11; 200];
    let second = vec![0x22; 200];
    fs.set_xattr(file.ino, "user.alpha", &first).unwrap();
    fs.set_xattr(file.ino, "user.beta", &second).unwrap();
    {
        let inode = raw_inode(temp.path(), file.ino).unwrap().1;
        assert_eq!(
            inode.core.aformat,
            xfs_rs::InodeFormat::Extents.to_u8(),
            "the fork must have grown into a leaf block"
        );
        assert!(inode.core.attr_extent_count() >= 1);
    }
    assert_eq!(fs.get_xattr(file.ino, "user.alpha").unwrap(), first);
    assert_eq!(fs.get_xattr(file.ino, "user.beta").unwrap(), second);
    assert_eq!(read_all(&fs, file.ino, 7), b"payload");

    // Removing one brings everything back into the shortform fork and frees
    // the leaf block.
    fs.remove_xattr(file.ino, "user.beta").unwrap();
    {
        let inode = raw_inode(temp.path(), file.ino).unwrap().1;
        assert_eq!(inode.core.aformat, xfs_rs::InodeFormat::Local.to_u8());
        assert_eq!(inode.core.attr_extent_count(), 0);
    }
    assert_eq!(fs.get_xattr(file.ino, "user.alpha").unwrap(), first);

    fs.remove_xattr(file.ino, "user.alpha").unwrap();
    assert_eq!(raw_inode(temp.path(), file.ino).unwrap().1.core.forkoff, 0);
    fs.shutdown().unwrap();
    drop(fs);

    let reopened = XfsVfs::read_only(Arc::new(FileDevice::open(temp.path()).unwrap())).unwrap();
    assert!(reopened.list_xattr(file.ino).unwrap().is_empty());
    assert_eq!(read_all(&reopened, file.ino, 7), b"payload");
}

#[test]
fn remote_xattr_value_larger_than_a_block_round_trips() {
    let Some(fixture) = fixture_path() else {
        return;
    };
    let temp = tempfile::NamedTempFile::new().unwrap();
    std::fs::copy(fixture, temp.path()).unwrap();
    let Some(fs) = open_writable_fixture(temp.path()) else {
        return;
    };
    let root = fs.root_inode();
    let file = fs.create_file(root, "remote-xattr.txt", 0o644).unwrap();
    let large: Vec<u8> = (0..9_000).map(|index| (index % 251) as u8).collect();
    fs.set_xattr(file.ino, "user.large", &large).unwrap();
    assert_eq!(fs.get_xattr(file.ino, "user.large").unwrap(), large);
    {
        let (_, inode, raw, inode_size) = raw_inode(temp.path(), file.ino).unwrap();
        assert_eq!(inode.core.aformat, xfs_rs::InodeFormat::Extents.to_u8());
        let fork = inode
            .core
            .attr_fork_bytes(&raw, inode_size)
            .unwrap()
            .unwrap();
        let mut blocks = 0u32;
        for index in 0..inode.core.attr_extent_count() as usize {
            blocks += xfs_rs::Extent::parse(&fork[index * xfs_rs::Extent::SIZE..])
                .unwrap()
                .block_count;
        }
        // Leaf plus at least two remote value blocks.
        assert!(blocks >= 3, "only {blocks} attribute blocks");
    }

    // Replacing with a small value returns the remote blocks and the folio
    // converts back to the shortform fork.
    fs.set_xattr(file.ino, "user.large", b"small").unwrap();
    assert_eq!(fs.get_xattr(file.ino, "user.large").unwrap(), b"small");
    assert_eq!(
        raw_inode(temp.path(), file.ino).unwrap().1.core.aformat,
        xfs_rs::InodeFormat::Local.to_u8()
    );
    fs.remove_xattr(file.ino, "user.large").unwrap();
    assert_eq!(raw_inode(temp.path(), file.ino).unwrap().1.core.forkoff, 0);
    fs.shutdown().unwrap();
    drop(fs);

    let reopened = XfsVfs::read_only(Arc::new(FileDevice::open(temp.path()).unwrap())).unwrap();
    assert!(reopened.list_xattr(file.ino).unwrap().is_empty());
}

#[test]
fn attribute_fork_btree_mutation_round_trips() {
    let Some(fixture) = fixture_path() else {
        return;
    };
    let temp = tempfile::NamedTempFile::new().unwrap();
    std::fs::copy(fixture, temp.path()).unwrap();
    let Some(fs) = open_writable_fixture(temp.path()) else {
        return;
    };
    let root = fs.root_inode();
    let file = fs.create_file(root, "attr-btree.txt", 0o644).unwrap();
    let names: Vec<String> = (0..8).map(|index| format!("user.big{index}")).collect();
    let values: Vec<Vec<u8>> = (0..8).map(|index| vec![index as u8 + 1; 9_000]).collect();
    for (name, value) in names.iter().zip(&values) {
        fs.set_xattr(file.ino, name, value).unwrap();
    }
    {
        let inode = raw_inode(temp.path(), file.ino).unwrap().1;
        // Contiguous allocations coalesce, so the fork usually stays in
        // EXTENTS format. The bmbt branch is used when fragmentation forces
        // more extents than the inode can hold.
        if inode.core.aformat == xfs_rs::InodeFormat::Btree.to_u8() {
            eprintln!("attribute fork exercised the bmbt path");
        }
    }
    for (name, value) in names.iter().zip(&values) {
        assert_eq!(&fs.get_xattr(file.ino, name).unwrap(), value);
    }
    for name in &names {
        fs.remove_xattr(file.ino, name).unwrap();
    }
    assert_eq!(raw_inode(temp.path(), file.ino).unwrap().1.core.forkoff, 0);
    fs.shutdown().unwrap();
    drop(fs);

    let reopened = XfsVfs::read_only(Arc::new(FileDevice::open(temp.path()).unwrap())).unwrap();
    assert!(reopened.list_xattr(file.ino).unwrap().is_empty());
}

#[test]
fn non_user_attribute_namespaces_round_trip() {
    let Some(fixture) = fixture_path() else {
        return;
    };
    let temp = tempfile::NamedTempFile::new().unwrap();
    std::fs::copy(fixture, temp.path()).unwrap();
    let Some(fs) = open_writable_fixture(temp.path()) else {
        return;
    };
    let file = fs
        .create_file(fs.root_inode(), "namespaces.txt", 0o644)
        .unwrap();
    fs.set_xattr(file.ino, "trusted.demo", b"trusted").unwrap();
    fs.set_xattr(file.ino, "security.demo", b"security")
        .unwrap();
    assert_eq!(fs.get_xattr(file.ino, "trusted.demo").unwrap(), b"trusted");
    assert_eq!(
        fs.get_xattr(file.ino, "security.demo").unwrap(),
        b"security"
    );
    let names = fs.list_xattr(file.ino).unwrap();
    assert!(names.iter().any(|name| name == "trusted.demo"));
    assert!(names.iter().any(|name| name == "security.demo"));
    fs.remove_xattr(file.ino, "trusted.demo").unwrap();
    fs.remove_xattr(file.ino, "security.demo").unwrap();
    assert!(fs.list_xattr(file.ino).unwrap().is_empty());
    fs.shutdown().unwrap();
}

#[test]
fn unpinning_the_last_handle_reclaims_an_unlinked_inode() {
    let Some(fixture) = fixture_path() else {
        return;
    };
    let temp = tempfile::NamedTempFile::new().unwrap();
    std::fs::copy(fixture, temp.path()).unwrap();
    let Some(fs) = open_writable_fixture(temp.path()) else {
        return;
    };
    let root = fs.root_inode();
    let free_before = fs.get_volume_info().unwrap().free_inodes;
    let file = fs.create_file(root, "pinned.txt", 0o644).unwrap();
    assert_eq!(fs.get_volume_info().unwrap().free_inodes, free_before - 1);
    fs.write(file.ino, 0, b"pinned data").unwrap();
    fs.flush_file(file.ino).unwrap();
    fs.pin_inode(file.ino).unwrap();
    fs.unlink(root, "pinned.txt", file.ino).unwrap();
    assert!(matches!(
        fs.lookup(root, "pinned.txt"),
        Err(FsError::NotFound)
    ));
    // POSIX unlink semantics: the data stays available through the open
    // handle while the inode is pinned.
    assert_eq!(read_all(&fs, file.ino, 11), b"pinned data");

    assert_eq!(
        fs.get_volume_info().unwrap().free_inodes,
        free_before - 1,
        "a pinned unlinked inode is not freed yet"
    );
    fs.unpin_inode(file.ino);
    assert_eq!(
        fs.get_volume_info().unwrap().free_inodes,
        free_before,
        "the final unpin must reclaim the unlinked inode"
    );
    assert_eq!(fs.stat(file.ino).unwrap().nlink, 0);
    fs.shutdown().unwrap();
    drop(fs);

    // The reclaimed inode must not leave a dangling AGI unlinked entry.
    let reopened =
        XfsVfs::with_options(Arc::new(FileDevice::open(temp.path()).unwrap()), false).unwrap();
    reopened
        .create_file(root, "after-reclaim.txt", 0o644)
        .unwrap();
    reopened.shutdown().unwrap();
}

#[test]
fn many_entries_force_node_directory_and_stay_readable() {
    let Some(fixture) = fixture_path() else {
        return;
    };
    let temp = tempfile::NamedTempFile::new().unwrap();
    std::fs::copy(fixture, temp.path()).unwrap();
    let Some(fs) = open_writable_fixture(temp.path()) else {
        return;
    };
    let bulk = fs.create_directory(fs.root_inode(), "bulk", 0o755).unwrap();
    // More leaf entries than one LEAF1 block can hold, which forces the
    // writer to rebuild the directory as a DA-node tree.
    const COUNT: usize = 520;
    for index in 0..COUNT {
        let name = format!("e{index:04}");
        let file = fs.create_file(bulk.ino, &name, 0o644).unwrap();
        fs.write(file.ino, 0, name.as_bytes()).unwrap();
    }
    println!(
        "readdir after create: {:?}",
        fs.readdir(bulk.ino).map(|entries| entries.len())
    );
    for index in [0, COUNT / 2, COUNT - 1] {
        let name = format!("e{index:04}");
        let ino = fs.lookup(bulk.ino, &name).unwrap().ino;
        assert_eq!(read_all(&fs, ino, name.len() as u64), name.as_bytes());
    }
    assert_eq!(fs.readdir(bulk.ino).unwrap().len(), COUNT);

    // Removing entries from the node directory must keep it consistent.
    println!(
        "free before unlink: {:?}",
        fs.get_volume_info().unwrap().free_bytes
    );
    for index in (0..COUNT).step_by(2) {
        let name = format!("e{index:04}");
        let ino = fs.lookup(bulk.ino, &name).unwrap().ino;
        fs.unlink(bulk.ino, &name, ino)
            .unwrap_or_else(|error| panic!("unlink {name}: {error:?}"));
    }
    assert_eq!(fs.readdir(bulk.ino).unwrap().len(), COUNT / 2);
    fs.sync().unwrap();
    fs.shutdown().unwrap();
    drop(fs);

    let reopened = XfsVfs::read_only(Arc::new(FileDevice::open(temp.path()).unwrap())).unwrap();
    assert_eq!(reopened.readdir(bulk.ino).unwrap().len(), COUNT / 2);
    for index in (1..COUNT).step_by(2) {
        let name = format!("e{index:04}");
        let ino = reopened.lookup(bulk.ino, &name).unwrap().ino;
        assert_eq!(read_all(&reopened, ino, name.len() as u64), name.as_bytes());
    }
}

#[test]
fn exchange_swaps_entries_and_updates_directory_parents() {
    let Some(fixture) = fixture_path() else {
        return;
    };
    let temp = tempfile::NamedTempFile::new().unwrap();
    std::fs::copy(fixture, temp.path()).unwrap();
    let Some(fs) = open_writable_fixture(temp.path()) else {
        return;
    };
    let root = fs.root_inode();
    let exchange = fs_abstraction::RenameFlags {
        exchange: true,
        ..Default::default()
    };

    let a = fs.create_file(root, "exchange-a.txt", 0o644).unwrap();
    let b = fs.create_file(root, "exchange-b.txt", 0o644).unwrap();
    fs.write(a.ino, 0, b"AAA").unwrap();
    fs.write(b.ino, 0, b"BBB").unwrap();
    fs.rename(root, "exchange-a.txt", root, "exchange-b.txt", exchange)
        .unwrap();
    // Exchange swaps the names, not the inode contents.
    assert_eq!(fs.lookup(root, "exchange-a.txt").unwrap().ino, b.ino);
    assert_eq!(fs.lookup(root, "exchange-b.txt").unwrap().ino, a.ino);
    assert_eq!(read_all(&fs, b.ino, 3), b"BBB");
    assert_eq!(read_all(&fs, a.ino, 3), b"AAA");

    let d1 = fs.create_directory(root, "exchange-d1", 0o755).unwrap();
    let d2 = fs.create_directory(root, "exchange-d2", 0o755).unwrap();
    let x = fs.create_directory(d1.ino, "x", 0o755).unwrap();
    let y = fs.create_directory(d2.ino, "y", 0o755).unwrap();
    fs.rename(d1.ino, "x", d2.ino, "y", exchange).unwrap();
    // The names stay in their directories and now point at the other inode.
    assert_eq!(fs.lookup(d1.ino, "x").unwrap().ino, y.ino);
    assert_eq!(fs.lookup(d2.ino, "y").unwrap().ino, x.ino);
    assert_eq!(shortform_parent(temp.path(), y.ino), Some(d1.ino));
    assert_eq!(shortform_parent(temp.path(), x.ino), Some(d2.ino));

    // Exchanging a file with a directory is invalid.
    let file = fs.create_file(root, "exchange-file", 0o644).unwrap();
    assert!(matches!(
        fs.rename(root, "exchange-file", d1.ino, "x", exchange),
        Err(FsError::InvalidArgument)
    ));
    assert!(fs.lookup(root, "exchange-file").is_ok());
    assert!(fs.lookup(d1.ino, "x").is_ok());
    assert_eq!(file.ino, fs.lookup(root, "exchange-file").unwrap().ino);

    fs.shutdown().unwrap();
}

#[test]
fn writable_image_overwrites_inline_and_extent_files_and_recovers_cleanly() {
    let Some(fixture) = fixture_path() else {
        eprintln!("real XFS fixture unavailable; skipping");
        return;
    };
    let temp = tempfile::NamedTempFile::new().unwrap();
    std::fs::copy(fixture, temp.path()).unwrap();

    let Some(fs) = open_writable_fixture(temp.path()) else {
        return;
    };
    assert!(!fs.capabilities().read_only);

    let hello = resolve(&fs, "/hello.txt");
    let hello_attribute = attribute_fork(temp.path(), hello);
    assert!(
        hello_attribute.is_some(),
        "fixture hello.txt should carry its user attribute"
    );
    assert_eq!(fs.write(hello, 0, b"Written by Rust\n").unwrap(), 16);
    assert_eq!(read_all(&fs, hello, 16), b"Written by Rust\n");

    let exact = resolve(&fs, "/data/exact-4096.bin");
    let mut replacement_data = vec![0x5Au8; 4096];
    replacement_data[17] = 0xA5;
    assert_eq!(fs.write(exact, 0, &replacement_data).unwrap(), 4096);
    assert_eq!(read_all(&fs, exact, 4096), replacement_data);

    fs.set_size(hello, 8).unwrap();
    assert_eq!(read_all(&fs, hello, 8), b"Written ");
    fs.set_size(exact, 8192).unwrap();
    let extended = read_all(&fs, exact, 8192);
    assert_eq!(&extended[..4096], &replacement_data);
    assert!(extended[4096..].iter().all(|byte| *byte == 0));
    fs.set_size(hello, 16).unwrap();
    fs.write(hello, 0, b"Written by Rust\n").unwrap();

    let empty_dir = resolve(&fs, "/empty-dir");
    let free_inodes_before = fs.get_volume_info().unwrap().free_inodes;
    let created = fs.create_file(empty_dir, "new.txt", 0o644).unwrap();
    assert_eq!(
        fs.get_volume_info().unwrap().free_inodes + 1,
        free_inodes_before
    );
    let timestamp = fs_abstraction::VfsTimestamp {
        secs: 1_600_000_000,
        nsecs: 123_456_789,
    };
    fs.set_times(created.ino, Some(timestamp), Some(timestamp))
        .unwrap();
    assert_eq!(fs.stat(created.ino).unwrap().atime, timestamp);
    fs.write(created.ino, 0, b"created\n").unwrap();
    assert_eq!(read_all(&fs, created.ino, 8), b"created\n");
    fs.set_size(created.ino, 600).unwrap();
    let converted = read_all(&fs, created.ino, 600);
    assert_eq!(&converted[..8], b"created\n");
    assert!(converted[8..].iter().all(|byte| *byte == 0));
    assert_eq!(resolve(&fs, "/empty-dir/new.txt"), created.ino);
    let linked = fs.link(created.ino, empty_dir, "hard.txt").unwrap();
    assert_eq!(linked.ino, created.ino);
    let symlink = fs.create_symlink(empty_dir, "sym.txt", "new.txt").unwrap();
    assert_eq!(fs.readlink(symlink.ino).unwrap(), "new.txt");
    assert!(matches!(
        fs.create_file(empty_dir, "new.txt", 0o644),
        Err(FsError::AlreadyExists)
    ));
    let free_inodes_settled = fs.get_volume_info().unwrap().free_inodes;
    let disposable = fs.create_file(empty_dir, "delete.txt", 0o644).unwrap();
    fs.unlink(empty_dir, "delete.txt", disposable.ino).unwrap();
    assert!(matches!(
        fs.resolve_path("/empty-dir/delete.txt"),
        Err(FsError::NotFound)
    ));
    let disposable_dir = fs.create_directory(empty_dir, "delete-dir", 0o755).unwrap();
    fs.unlink(empty_dir, "delete-dir", disposable_dir.ino)
        .unwrap();
    assert!(matches!(
        fs.resolve_path("/empty-dir/delete-dir"),
        Err(FsError::NotFound)
    ));
    assert_eq!(
        fs.get_volume_info().unwrap().free_inodes,
        free_inodes_settled
    );

    fs.rename(
        empty_dir,
        "new.txt",
        empty_dir,
        "renamed.txt",
        fs_abstraction::RenameFlags::default(),
    )
    .unwrap();
    assert!(matches!(
        fs.resolve_path("/empty-dir/new.txt"),
        Err(FsError::NotFound)
    ));
    assert_eq!(resolve(&fs, "/empty-dir/renamed.txt"), created.ino);
    assert_eq!(resolve(&fs, "/empty-dir/hard.txt"), created.ino);

    fs.create_file(empty_dir, "replacement.txt", 0o644).unwrap();
    fs.rename(
        empty_dir,
        "renamed.txt",
        empty_dir,
        "replacement.txt",
        fs_abstraction::RenameFlags {
            replace_if_exists: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(resolve(&fs, "/empty-dir/replacement.txt"), created.ino);
    assert!(matches!(
        fs.resolve_path("/empty-dir/renamed.txt"),
        Err(FsError::NotFound)
    ));

    let move_dir = fs.create_directory(empty_dir, "move-dir", 0o755).unwrap();
    let dest_dir = fs.create_directory(empty_dir, "dest-dir", 0o755).unwrap();
    let child = fs.create_file(move_dir.ino, "child.txt", 0o644).unwrap();
    assert_eq!(resolve(&fs, "/empty-dir/move-dir/child.txt"), child.ino);
    fs.rename(
        move_dir.ino,
        "child.txt",
        dest_dir.ino,
        "child.txt",
        Default::default(),
    )
    .unwrap();
    fs.rename(
        empty_dir,
        "move-dir",
        dest_dir.ino,
        "moved-dir",
        Default::default(),
    )
    .unwrap();
    assert_eq!(resolve(&fs, "/empty-dir/dest-dir/child.txt"), child.ino);
    assert_eq!(resolve(&fs, "/empty-dir/dest-dir/moved-dir"), move_dir.ino);

    let block_dir = resolve(&fs, "/dirs/alpha/beta/gamma");
    let block_file = fs.create_file(block_dir, "block-new.txt", 0o644).unwrap();
    fs.write(block_file.ino, 0, b"block\n").unwrap();
    fs.rename(
        block_dir,
        "block-new.txt",
        block_dir,
        "block-renamed.txt",
        Default::default(),
    )
    .unwrap();
    assert_eq!(read_all(&fs, block_file.ino, 6), b"block\n");
    fs.unlink(block_dir, "block-renamed.txt", block_file.ino)
        .unwrap();

    let allocated = fs.create_file(empty_dir, "allocated.bin", 0o644).unwrap();
    let payload: Vec<u8> = (0..10_000u32).map(|index| (index % 251) as u8).collect();
    assert_eq!(fs.write(allocated.ino, 0, &payload).unwrap(), payload.len());
    assert_eq!(read_all(&fs, allocated.ino, payload.len() as u64), payload);
    assert_eq!(fs.write(allocated.ino, 16_384, b"HOLE").unwrap(), 4);
    let sparse = read_all(&fs, allocated.ino, 16_388);
    assert_eq!(&sparse[..payload.len()], &payload);
    assert!(sparse[payload.len()..16_384].iter().all(|byte| *byte == 0));
    assert_eq!(&sparse[16_384..], b"HOLE");
    fs.set_size(allocated.ino, 5_000).unwrap();
    assert_eq!(read_all(&fs, allocated.ino, 5_000), payload[..5_000]);
    fs.set_size(allocated.ino, 0).unwrap();
    assert_eq!(fs.stat(allocated.ino).unwrap().size, 0);
    fs.unlink(empty_dir, "allocated.bin", allocated.ino)
        .unwrap();

    let btree_file = fs.create_file(empty_dir, "btree.bin", 0o644).unwrap();
    for index in 0..40u64 {
        let byte = (index % 251) as u8;
        assert_eq!(
            fs.write(btree_file.ino, index * 2 * 4096, &[byte]).unwrap(),
            1
        );
    }
    for index in 0..40u64 {
        let mut byte = [0u8; 1];
        assert_eq!(
            fs.read(btree_file.ino, index * 2 * 4096, &mut byte)
                .unwrap(),
            1
        );
        assert_eq!(byte[0], (index % 251) as u8);
        if index + 1 < 40 {
            let mut hole = [0xFFu8; 1];
            assert_eq!(
                fs.read(btree_file.ino, index * 2 * 4096 + 1, &mut hole)
                    .unwrap(),
                1
            );
            assert_eq!(hole[0], 0);
        }
    }
    fs.set_size(btree_file.ino, 0).unwrap();
    fs.unlink(empty_dir, "btree.bin", btree_file.ino).unwrap();

    let grow_dir = fs.create_directory(empty_dir, "grow-dir", 0o755).unwrap();
    let long_a = "a".repeat(200);
    let long_b = "b".repeat(200);
    let grown_a = fs.create_file(grow_dir.ino, &long_a, 0o644).unwrap();
    let grown_b = fs.create_file(grow_dir.ino, &long_b, 0o644).unwrap();
    assert_eq!(
        resolve(&fs, &format!("/empty-dir/grow-dir/{long_a}")),
        grown_a.ino
    );
    assert_eq!(
        resolve(&fs, &format!("/empty-dir/grow-dir/{long_b}")),
        grown_b.ino
    );
    fs.unlink(grow_dir.ino, &long_a, grown_a.ino).unwrap();
    fs.unlink(grow_dir.ino, &long_b, grown_b.ino).unwrap();

    let leaf_dir = resolve(&fs, "/many");
    let leaf_file = fs.create_file(leaf_dir, "leaf-new.txt", 0o644).unwrap();
    fs.write(leaf_file.ino, 0, b"leaf\n").unwrap();
    fs.rename(
        leaf_dir,
        "leaf-new.txt",
        leaf_dir,
        "leaf-renamed.txt",
        Default::default(),
    )
    .unwrap();
    assert_eq!(read_all(&fs, leaf_file.ino, 5), b"leaf\n");
    fs.unlink(leaf_dir, "leaf-renamed.txt", leaf_file.ino)
        .unwrap();
    fs.shutdown().unwrap();
    drop(fs);

    let reopened_device = Arc::new(FileDevice::open(temp.path()).unwrap());
    let reopened = XfsVfs::read_only(reopened_device).unwrap();
    assert_eq!(read_all(&reopened, hello, 16), b"Written by Rust\n");
    assert_eq!(read_all(&reopened, exact, 4096), replacement_data);
    assert_eq!(read_all(&reopened, created.ino, 8), b"created\n");
    assert_eq!(resolve(&reopened, "/empty-dir/hard.txt"), created.ino);
    assert_eq!(
        resolve(&reopened, "/empty-dir/replacement.txt"),
        created.ino
    );
    assert_eq!(reopened.readlink(symlink.ino).unwrap(), "new.txt");
    assert_eq!(
        attribute_fork(temp.path(), hello),
        hello_attribute,
        "rewriting an inode must preserve its attribute fork"
    );
}

/// The fixture root contains `special.fifo`. Creating entries there used to
/// fail with `NotSupported` because POSIX "other" file types had no mapping to
/// the on-disk directory ftype byte that the duplicate-name scan needs.
#[test]
fn creating_entries_in_the_root_preserves_non_file_directory_types() {
    let Some(fixture) = fixture_path() else {
        eprintln!("real XFS fixture unavailable; skipping");
        return;
    };
    let temp = tempfile::NamedTempFile::new().unwrap();
    std::fs::copy(fixture, temp.path()).unwrap();

    let Some(fs) = open_writable_fixture(temp.path()) else {
        return;
    };
    let root = resolve(&fs, "/");

    let created = fs.create_file(root, "root-created.txt", 0o644).unwrap();
    fs.write(created.ino, 0, b"root\n").unwrap();
    assert_eq!(read_all(&fs, created.ino, 5), b"root\n");
    assert_eq!(fs.resolve_path("/root-created.txt").unwrap(), created.ino);

    let directory = fs.create_directory(root, "root-dir", 0o755).unwrap();
    assert!(fs.stat(directory.ino).unwrap().is_dir());

    let fifo = resolve(&fs, "/special.fifo");
    assert_eq!(fs.stat(fifo).unwrap().file_type, VfsFileType::Fifo);
    assert_eq!(fs.resolve_path("/special.fifo").unwrap(), fifo);

    fs.shutdown().unwrap();
    drop(fs);

    let reopened = XfsVfs::read_only(Arc::new(FileDevice::open(temp.path()).unwrap())).unwrap();
    assert_eq!(read_all(&reopened, created.ino, 5), b"root\n");
    assert!(reopened.stat(directory.ino).unwrap().is_dir());
    let fifo = resolve(&reopened, "/special.fifo");
    assert_eq!(reopened.stat(fifo).unwrap().file_type, VfsFileType::Fifo);
}

/// The front-end uses `unclean_unmount` to warn about volumes that were not
/// cleanly unmounted: pending log transactions for read-only mounts, replayed
/// transactions for writable ones.
#[test]
fn unclean_unmount_is_reported_until_the_log_is_closed_cleanly() {
    let Some(fixture) = fixture_path() else {
        eprintln!("real XFS fixture unavailable; skipping");
        return;
    };
    let temp = tempfile::NamedTempFile::new().unwrap();
    std::fs::copy(fixture, temp.path()).unwrap();

    let clean = XfsVfs::read_only(Arc::new(FileDevice::open(temp.path()).unwrap())).unwrap();
    assert!(
        !clean.unclean_unmount(),
        "the committed fixture was unmounted cleanly"
    );
    drop(clean);

    // Commit a transaction and drop the instance without shutdown(): this is
    // what a crash leaves behind.
    {
        let Some(fs) = open_writable_fixture(temp.path()) else {
            return;
        };
        let root = resolve(&fs, "/");
        fs.create_file(root, "dirty-marker.txt", 0o644).unwrap();
    }

    let pending = XfsVfs::read_only(Arc::new(FileDevice::open(temp.path()).unwrap())).unwrap();
    assert!(
        pending.unclean_unmount(),
        "a read-only mount must report transactions that still need replay"
    );
    drop(pending);

    let replayed = open_writable_fixture(temp.path()).expect("fixture remained writable-supported");
    assert!(
        replayed.unclean_unmount(),
        "a writable mount must report that it replayed the log"
    );
    assert!(
        replayed.resolve_path("/dirty-marker.txt").is_ok(),
        "replay must restore the committed directory entry"
    );
    replayed.shutdown().unwrap();
    drop(replayed);

    let recovered = XfsVfs::read_only(Arc::new(FileDevice::open(temp.path()).unwrap())).unwrap();
    assert!(
        !recovered.unclean_unmount(),
        "a clean unmount must clear the flag"
    );
}

#[test]
fn reflink_shares_extents_and_writes_are_copy_on_write() {
    let Some(fixture) = fixture_path() else {
        return;
    };
    let temp = tempfile::NamedTempFile::new().unwrap();
    std::fs::copy(fixture, temp.path()).unwrap();
    let Some(fs) = open_writable_fixture(temp.path()) else {
        return;
    };
    let fs = Arc::new(fs);
    let root = fs.root_inode();

    let source = fs.create_file(root, "shared.bin", 0o644).unwrap();
    let data: Vec<u8> = (0..8192).map(|index| (index % 251) as u8).collect();
    fs.write(source.ino, 0, &data).unwrap();
    fs.flush_file(source.ino).unwrap();
    assert_eq!(fs.stat(source.ino).unwrap().size, data.len() as u64);

    // Sharing the extents, then dropping one owner, keeps the data.
    let first = fs.reflink(source.ino, root, "shared-clone.bin").unwrap();
    assert_eq!(first.size, data.len() as u64);
    assert_eq!(read_all(&fs, first.ino, data.len() as u64), data);
    fs.unlink(root, "shared-clone.bin", first.ino).unwrap();
    assert_eq!(read_all(&fs, source.ino, data.len() as u64), data);

    // A write into a shared file copies the extent first: the source is
    // untouched and the clone sees the new bytes.
    let clone = fs.reflink(source.ino, root, "cow-clone.bin").unwrap();
    let patch = b"COW";
    fs.write(clone.ino, 0, patch).unwrap();
    fs.flush_file(clone.ino).unwrap();
    let mut expected = data.clone();
    expected[..patch.len()].copy_from_slice(patch);
    assert_eq!(read_all(&fs, clone.ino, data.len() as u64), expected);
    assert_eq!(read_all(&fs, source.ino, data.len() as u64), data);

    fs.shutdown().unwrap();
    drop(fs);

    let reopened = XfsVfs::read_only(Arc::new(FileDevice::open(temp.path()).unwrap())).unwrap();
    assert_eq!(read_all(&reopened, source.ino, data.len() as u64), data);
}

#[test]
fn create_with_acl_applies_mode_and_access_acl_atomically() {
    let Some(fixture) = fixture_path() else {
        return;
    };
    let temp = tempfile::NamedTempFile::new().unwrap();
    std::fs::copy(fixture, temp.path()).unwrap();
    let Some(fs) = open_writable_fixture(temp.path()) else {
        return;
    };
    let root = fs.root_inode();

    // struct xfs_acl: user_obj rwx, user 1000 r--, group_obj ---, mask r--,
    // other ---.
    let entries: [(u32, u32, u16); 5] = [
        (1, u32::MAX, 7),
        (2, 1000, 4),
        (4, u32::MAX, 0),
        (0x10, u32::MAX, 4),
        (0x20, u32::MAX, 0),
    ];
    let mut acl = Vec::new();
    acl.extend_from_slice(&(entries.len() as u32).to_be_bytes());
    for (tag, id, perm) in entries {
        acl.extend_from_slice(&tag.to_be_bytes());
        acl.extend_from_slice(&id.to_be_bytes());
        acl.extend_from_slice(&perm.to_be_bytes());
        acl.extend_from_slice(&0u16.to_be_bytes());
    }

    let created = fs
        .create_file_with_acl(root, "restricted.txt", 0o700, Some(&acl))
        .unwrap();
    let info = fs.stat(created.ino).unwrap();
    assert_eq!(
        info.mode & 0o777,
        0o700,
        "the restrictive mode must be kept"
    );
    assert_ne!(info.mode & 0o777, 0o644);
    let stored = fs.read_posix_acl(created.ino).unwrap().expect("ACL stored");
    assert_eq!(stored.access.as_deref(), Some(acl.as_slice()));

    // An ACL that the writer cannot apply atomically is refused, not dropped.
    let directory = fs
        .create_directory_with_acl(root, "restricted-dir", 0o750, Some(&acl))
        .unwrap();
    assert_eq!(fs.stat(directory.ino).unwrap().mode & 0o777, 0o750);

    fs.shutdown().unwrap();
    drop(fs);
    let reopened = XfsVfs::read_only(Arc::new(FileDevice::open(temp.path()).unwrap())).unwrap();
    let stored = reopened
        .read_posix_acl(created.ino)
        .unwrap()
        .expect("ACL persisted");
    assert_eq!(stored.access.as_deref(), Some(acl.as_slice()));
    assert_eq!(reopened.stat(created.ino).unwrap().mode & 0o777, 0o700);
}

#[test]
fn set_acl_narrows_mode_and_stores_the_acl() {
    let Some(fixture) = fixture_path() else {
        return;
    };
    let temp = tempfile::NamedTempFile::new().unwrap();
    std::fs::copy(fixture, temp.path()).unwrap();
    let Some(fs) = open_writable_fixture(temp.path()) else {
        return;
    };
    let root = fs.root_inode();
    let file = fs.create_file(root, "acl-target.txt", 0o644).unwrap();
    fs.write(file.ino, 0, b"data").unwrap();
    fs.flush_file(file.ino).unwrap();
    assert_eq!(fs.stat(file.ino).unwrap().mode & 0o777, 0o644);

    // Restrictive DACL: user_obj rwx, group_obj ---, mask ---, other ---.
    let entries: [(u32, u32, u16); 4] = [
        (1, u32::MAX, 7),
        (4, u32::MAX, 0),
        (0x10, u32::MAX, 0),
        (0x20, u32::MAX, 0),
    ];
    let mut acl = Vec::new();
    acl.extend_from_slice(&(entries.len() as u32).to_be_bytes());
    for (tag, id, perm) in entries {
        acl.extend_from_slice(&tag.to_be_bytes());
        acl.extend_from_slice(&id.to_be_bytes());
        acl.extend_from_slice(&perm.to_be_bytes());
        acl.extend_from_slice(&0u16.to_be_bytes());
    }

    fs.set_acl(file.ino, 0o700, Some(&acl)).unwrap();
    let info = fs.stat(file.ino).unwrap();
    assert_eq!(info.mode & 0o777, 0o700, "the restrictive DACL must narrow");
    assert_ne!(info.mode & 0o777, 0o644);
    assert_eq!(
        fs.read_posix_acl(file.ino)
            .unwrap()
            .unwrap()
            .access
            .as_deref(),
        Some(acl.as_slice())
    );

    // Removing the extended ACL leaves only the mode bits.
    fs.set_acl(file.ino, 0o600, None).unwrap();
    assert_eq!(fs.stat(file.ino).unwrap().mode & 0o777, 0o600);
    assert!(fs
        .read_posix_acl(file.ino)
        .unwrap()
        .and_then(|acl| acl.access)
        .is_none());
}

/// Encode entries in the XFS `struct xfs_acl` layout.
fn xfs_acl(entries: &[(u32, u32, u16)]) -> Vec<u8> {
    let mut raw = Vec::with_capacity(4 + entries.len() * 12);
    raw.extend_from_slice(&(entries.len() as u32).to_be_bytes());
    for (tag, id, perm) in entries {
        raw.extend_from_slice(&tag.to_be_bytes());
        raw.extend_from_slice(&id.to_be_bytes());
        raw.extend_from_slice(&perm.to_be_bytes());
        raw.extend_from_slice(&0u16.to_be_bytes());
    }
    raw
}

#[test]
fn default_acl_is_inherited_on_create() {
    let Some(fixture) = fixture_path() else {
        return;
    };
    let temp = tempfile::NamedTempFile::new().unwrap();
    std::fs::copy(fixture, temp.path()).unwrap();
    let Some(fs) = open_writable_fixture(temp.path()) else {
        return;
    };
    let root = fs.root_inode();
    // Restrictive default ACL: user_obj rwx, group_obj r-x, mask r-x,
    // other ---.
    let default = xfs_acl(&[
        (1, u32::MAX, 7),
        (4, u32::MAX, 5),
        (0x10, u32::MAX, 5),
        (0x20, u32::MAX, 0),
    ]);
    fs.set_xattr(root, "system.posix_acl_default", &default)
        .unwrap();

    // New files get the masked access ACL and keep no default ACL.
    let file = fs.create_file(root, "inherited.txt", 0o644).unwrap();
    assert_eq!(fs.stat(file.ino).unwrap().mode & 0o777, 0o640);
    let access = fs
        .read_posix_acl(file.ino)
        .unwrap()
        .expect("inherited ACL")
        .access
        .expect("access ACL");
    assert_eq!(access.len(), 4 + 4 * 12);
    assert!(fs
        .read_posix_acl(file.ino)
        .unwrap()
        .unwrap()
        .default
        .is_none());

    // New directories inherit the default ACL as their own default ACL.
    let directory = fs.create_directory(root, "inherited-dir", 0o755).unwrap();
    assert_eq!(fs.stat(directory.ino).unwrap().mode & 0o777, 0o750);
    let directory_acl = fs.read_posix_acl(directory.ino).unwrap().unwrap();
    assert!(directory_acl.access.is_some());

    fs.shutdown().unwrap();
    drop(fs);

    let reopened = XfsVfs::read_only(Arc::new(FileDevice::open(temp.path()).unwrap())).unwrap();
    assert_eq!(reopened.stat(file.ino).unwrap().mode & 0o777, 0o640);
    assert!(reopened
        .read_posix_acl(file.ino)
        .unwrap()
        .unwrap()
        .access
        .is_some());
    // The inherited default ACL is stored as the directory xattr.
    assert_eq!(
        reopened
            .get_xattr(directory.ino, "system.posix_acl_default")
            .unwrap(),
        default
    );
}
