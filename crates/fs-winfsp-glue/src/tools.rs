//! Offline inspection and mutation helpers used by the CLI.
//!
//! These functions operate on an already opened [`XfsVfs`]: the CLI decides
//! whether the image is opened read-only (`check`, `cat`) or read-write
//! (`create`, `mkdir`, `write`, ...). Nothing here knows about WinFsp.

use std::{
    collections::{BTreeSet, VecDeque},
    io::Write,
    path::Path,
};

use fs_abstraction::{
    types::VfsPosixAcl,
    FsError,
    FsResult,
    RenameFlags,
    VfsFileSystem,
    VfsFileType,
};
use xfs_vfs::XfsVfs;

use crate::{mount::MountSource, source::open_source};

/// Summary of the read-only tree walk performed by `check`.
#[derive(Debug, Default)]
pub struct CheckReport {
    pub directories: u64,
    pub files: u64,
    pub symlinks: u64,
    pub special: u64,
    pub bytes_read: u64,
    /// Human-readable problems, capped to keep a corrupted image printable.
    pub errors: Vec<String>,
    /// Further problems that were not recorded.
    pub skipped_errors: u64,
}

impl CheckReport {
    pub fn is_clean(&self) -> bool {
        self.errors.is_empty()
    }
}

/// Maximum number of errors recorded before only counting them.
const MAX_ERRORS: usize = 100;
/// Bytes read from each regular file to force extent parsing.
const PROBE_BYTES: u64 = 64 * 1024;

fn record_error(report: &mut CheckReport, message: String) {
    if report.errors.len() < MAX_ERRORS {
        report.errors.push(message);
    } else {
        report.skipped_errors += 1;
    }
}

/// Walk every directory from the root, stat every entry, read a bounded prefix
/// of every file and resolve every symlink.
///
/// This exercises the inode parser, directory codecs, extent maps, and data I/O
/// without modifying the image.
pub fn check_tree(fs: &XfsVfs, verbose: bool) -> FsResult<CheckReport> {
    let mut report = CheckReport::default();
    let root = fs.root_inode();
    if let Err(error) = fs.stat(root) {
        record_error(
            &mut report,
            format!("/: root inode is unreadable: {error:?}"),
        );
        return Ok(report);
    }

    let mut queue = VecDeque::from([(root, String::from("/"))]);
    let mut visited = BTreeSet::from([root]);
    while let Some((ino, path)) = queue.pop_front() {
        report.directories += 1;
        let entries = match fs.readdir(ino) {
            Ok(entries) => entries,
            Err(error) => {
                record_error(&mut report, format!("{path}: readdir failed: {error:?}"));
                continue;
            }
        };
        for entry in entries {
            let child = if path == "/" {
                format!("/{}", entry.name)
            } else {
                format!("{path}/{}", entry.name)
            };
            if verbose {
                println!("{:>10} {}", entry.ino, child);
            }
            let info = match fs.stat(entry.ino) {
                Ok(info) => info,
                Err(error) => {
                    record_error(&mut report, format!("{child}: stat failed: {error:?}"));
                    continue;
                }
            };
            match info.file_type {
                VfsFileType::Directory => {
                    if visited.insert(entry.ino) {
                        queue.push_back((entry.ino, child));
                    } else {
                        record_error(
                            &mut report,
                            format!("{child}: directory cycle or duplicate reference"),
                        );
                    }
                }
                VfsFileType::RegularFile => {
                    report.files += 1;
                    let len = usize::try_from(info.size.min(PROBE_BYTES)).unwrap_or(0);
                    let mut buffer = vec![0u8; len];
                    match fs.read(entry.ino, 0, &mut buffer) {
                        Ok(read) => report.bytes_read += read as u64,
                        Err(error) => {
                            record_error(&mut report, format!("{child}: read failed: {error:?}"))
                        }
                    }
                }
                VfsFileType::Symlink => {
                    report.symlinks += 1;
                    if let Err(error) = fs.readlink(entry.ino) {
                        record_error(
                            &mut report,
                            format!("{child}: symlink target is unreadable: {error:?}"),
                        );
                    }
                }
                _ => report.special += 1,
            }
        }
    }
    Ok(report)
}

/// Verify that every allocation group starts with a readable superblock copy
/// whose geometry and identity match the primary.
///
/// The copies are not required to be byte-identical: XFS only updates the
/// primary after mount and `xfs_repair` deliberately rewrites fields in the
/// secondaries, so only stable fields are compared.
pub fn check_superblock_copies(
    device: &dyn fs_abstraction::BlockDevice,
    superblock: &xfs_rs::Superblock,
) -> FsResult<Vec<String>> {
    let mut problems = Vec::new();
    let mut raw = vec![0u8; 512];
    for ag in 0..superblock.ag_count {
        let offset = superblock.ag_offset(ag)?;
        match device.read_at(offset, &mut raw) {
            Ok(read) if read == raw.len() => {}
            Ok(_) => {
                problems.push(format!("AG {ag}: superblock copy is truncated"));
                continue;
            }
            Err(error) => {
                problems.push(format!("AG {ag}: superblock copy is unreadable: {error:?}"));
                continue;
            }
        }
        match xfs_rs::Superblock::parse(&raw) {
            Ok(copy) => {
                if copy.block_size != superblock.block_size
                    || copy.ag_blocks != superblock.ag_blocks
                    || copy.ag_count != superblock.ag_count
                    || copy.uuid != superblock.uuid
                {
                    problems.push(format!(
                        "AG {ag}: superblock copy does not match the primary geometry"
                    ));
                }
            }
            Err(error) => {
                problems.push(format!("AG {ag}: superblock copy is invalid: {error:?}"));
            }
        }
    }
    Ok(problems)
}

/// Block reader over a mounted block device, used by the btree walkers.
struct DeviceReader<'a> {
    device: &'a dyn fs_abstraction::BlockDevice,
    superblock: &'a xfs_rs::Superblock,
}

impl xfs_rs::btree::BlockReader for DeviceReader<'_> {
    fn read_block(&self, block_num: u64) -> FsResult<Vec<u8>> {
        if block_num >= self.superblock.total_blocks {
            return Err(FsError::InvalidBlockAddress);
        }
        let offset = self.superblock.block_to_byte_offset(block_num)?;
        let mut raw = vec![0u8; self.superblock.block_size as usize];
        let read = self.device.read_at(offset, &mut raw)?;
        if read != raw.len() {
            return Err(FsError::DiskError);
        }
        Ok(raw)
    }
}

/// Length of one allocation group (the last one may be shorter).
fn ag_length(superblock: &xfs_rs::Superblock, ag: u32) -> u32 {
    if ag + 1 == superblock.ag_count {
        u32::try_from(superblock.total_blocks - u64::from(ag) * u64::from(superblock.ag_blocks))
            .unwrap_or(superblock.ag_blocks)
    } else {
        superblock.ag_blocks
    }
}

fn read_sector(
    device: &dyn fs_abstraction::BlockDevice,
    offset: u64,
    size: usize,
) -> FsResult<Vec<u8>> {
    let mut raw = vec![0u8; size];
    let read = device.read_at(offset, &mut raw)?;
    if read != size {
        return Err(FsError::DiskError);
    }
    Ok(raw)
}

/// Whether two half-open block ranges overlap.
fn ranges_overlap(a_start: u32, a_count: u32, b_start: u32, b_count: u32) -> bool {
    u64::from(a_start) < u64::from(b_start) + u64::from(b_count)
        && u64::from(b_start) < u64::from(a_start) + u64::from(a_count)
}

/// Structural validation of every allocation group and of the superblock
/// counters that must add up across them.
///
/// Read-only: it parses the AGF/AGI/AGFL headers, walks the free-space, inode
/// and reverse-map btrees, and cross-checks the header counters, the tree
/// contents and the superblock totals. Problems are returned as text so a
/// corrupt image can be reported without aborting.
pub fn check_allocation_groups(
    device: &dyn fs_abstraction::BlockDevice,
    superblock: &xfs_rs::Superblock,
) -> FsResult<Vec<String>> {
    use xfs_rs::{
        short_btree::{collect_short_btree_checked, ShortBtreeKind},
        AgFreeHeader,
        AgFreeList,
        AgInodeHeader,
        AllocRec,
        InodeBtreeRec,
        SparseInodeBtreeRec,
    };

    let mut problems = Vec::new();
    let block_size = superblock.block_size as usize;
    let sector = usize::from(superblock.sector_size);
    let uuid = superblock.is_v5().then(|| superblock.metadata_uuid());
    let reader = DeviceReader { device, superblock };
    let mut total_free = 0u64;
    let mut total_inodes = 0u64;
    let mut total_free_inodes = 0u64;
    let mut total_blocks = 0u64;
    let has_finobt = superblock.features_ro_compat & xfs_rs::XFS_SB_FEAT_RO_COMPAT_FINOBT != 0;
    let sparse = superblock.has_sparse_inodes();

    for ag in 0..superblock.ag_count {
        let length = ag_length(superblock, ag);
        total_blocks += u64::from(length);
        let base = superblock.ag_offset(ag)?;

        // ---- AGF and the free-space trees
        let agf = match read_sector(device, base + sector as u64, sector)
            .and_then(|raw| AgFreeHeader::parse_checked(&raw, superblock.is_v5(), ag, uuid))
        {
            Ok(agf) => agf,
            Err(error) => {
                problems.push(format!("AG {ag}: AGF is invalid: {error:?}"));
                continue;
            }
        };
        if agf.length != length {
            problems.push(format!("AG {ag}: AGF length {} != {length}", agf.length));
        }
        let walk = |kind, root: u32, level: u32| {
            let btree_level = u16::try_from(level.checked_sub(1).ok_or(FsError::Corrupted)?)
                .map_err(|_| FsError::Corrupted)?;
            collect_short_btree_checked(
                kind,
                root,
                btree_level,
                block_size,
                superblock.is_v5(),
                ag,
                superblock.ag_blocks,
                u32::from(superblock.sector_size),
                &reader,
                uuid,
            )
        };
        let bno = match walk(ShortBtreeKind::AllocBno, agf.bno_root, agf.bno_level) {
            Ok(snapshot) => snapshot,
            Err(error) => {
                problems.push(format!("AG {ag}: BNO tree is unreadable: {error:?}"));
                continue;
            }
        };
        let cnt = match walk(ShortBtreeKind::AllocCnt, agf.cnt_root, agf.cnt_level) {
            Ok(snapshot) => snapshot,
            Err(error) => {
                problems.push(format!("AG {ag}: CNT tree is unreadable: {error:?}"));
                continue;
            }
        };
        let mut free: Vec<(u32, u32)> = Vec::with_capacity(bno.records.len());
        for raw in &bno.records {
            match AllocRec::parse(raw) {
                Ok(record)
                    if record.block_count != 0
                        && u64::from(record.start_block) + u64::from(record.block_count)
                            <= u64::from(length) =>
                {
                    free.push((record.start_block, record.block_count));
                }
                Ok(_) => problems.push(format!("AG {ag}: BNO extent outside the AG")),
                Err(error) => problems.push(format!("AG {ag}: BNO record is invalid: {error:?}")),
            }
        }
        for pair in free.windows(2) {
            if u64::from(pair[0].0) + u64::from(pair[0].1) > u64::from(pair[1].0) {
                problems.push(format!("AG {ag}: BNO extents overlap or are unsorted"));
                break;
            }
        }
        let free_sum: u64 = free.iter().map(|(_, count)| u64::from(*count)).sum();
        let longest = free.iter().map(|(_, count)| *count).max().unwrap_or(0);
        // sb_fdblocks includes the AGFL reserve, agf_freeblks does not.
        total_free += free_sum + u64::from(agf.free_list_count);
        if free_sum != u64::from(agf.free_blocks) {
            problems.push(format!(
                "AG {ag}: AGF free blocks {} != {free_sum}",
                agf.free_blocks
            ));
        }
        if longest != agf.longest_extent {
            problems.push(format!(
                "AG {ag}: AGF longest {} != {longest}",
                agf.longest_extent
            ));
        }
        let mut by_count: Vec<(u32, u32)> = free.clone();
        by_count.sort_unstable_by_key(|(start, count)| (*count, *start));
        let mut cnt_records = Vec::with_capacity(cnt.records.len());
        for raw in &cnt.records {
            match AllocRec::parse(raw) {
                Ok(record) => cnt_records.push((record.start_block, record.block_count)),
                Err(error) => problems.push(format!("AG {ag}: CNT record is invalid: {error:?}")),
            }
        }
        let mut expected = by_count.clone();
        cnt_records.sort_unstable_by_key(|(start, count)| (*count, *start));
        expected.dedup();
        if cnt_records != expected {
            problems.push(format!("AG {ag}: CNT tree does not match BNO tree"));
        }

        // ---- reverse map: records must stay inside the AG and never cover
        // free space.
        if agf.rmap_root != 0 || agf.rmap_blocks != 0 {
            match xfs_rs::rmap::RmapTree::parse(
                &reader,
                ag,
                agf.rmap_root,
                u16::try_from(agf.rmap_level.saturating_sub(1)).map_err(|_| FsError::Corrupted)?,
                superblock.ag_blocks,
                block_size,
                sector,
                superblock.metadata_uuid(),
            ) {
                Ok(tree) => {
                    if tree.block_count() != agf.rmap_blocks as usize {
                        problems.push(format!(
                            "AG {ag}: AGF rmap blocks {} != {}",
                            agf.rmap_blocks,
                            tree.block_count()
                        ));
                    }
                    let mut rmap: Vec<(u32, u32)> = tree
                        .records
                        .iter()
                        .map(|record| (record.start_block, record.block_count))
                        .collect();
                    rmap.sort_unstable();
                    for pair in rmap.windows(2) {
                        if u64::from(pair[0].0) + u64::from(pair[0].1) > u64::from(pair[1].0) {
                            problems.push(format!("AG {ag}: rmap records overlap"));
                            break;
                        }
                    }
                    for (start, count) in &rmap {
                        if u64::from(*start) + u64::from(*count) > u64::from(length) {
                            problems.push(format!("AG {ag}: rmap record outside the AG"));
                            break;
                        }
                    }
                    for (rmap_start, rmap_count) in &rmap {
                        if let Some((start, count)) = free.iter().find(|(start, count)| {
                            ranges_overlap(*rmap_start, *rmap_count, *start, *count)
                        }) {
                            problems.push(format!(
                                "AG {ag}: rmap record ({rmap_start},{rmap_count}) overlaps free \
                                 extent ({start},{count})"
                            ));
                        }
                    }
                }
                Err(error) => problems.push(format!("AG {ag}: RMAP tree is unreadable: {error:?}")),
            }
        }

        // ---- AGI and the inode trees
        let agi = match read_sector(device, base + 2 * sector as u64, sector)
            .and_then(|raw| AgInodeHeader::parse_checked(&raw, superblock.is_v5(), ag, uuid))
        {
            Ok(agi) => agi,
            Err(error) => {
                problems.push(format!("AG {ag}: AGI is invalid: {error:?}"));
                continue;
            }
        };
        if agi.length != length {
            problems.push(format!("AG {ag}: AGI length {} != {length}", agi.length));
        }
        let ibt = match walk(ShortBtreeKind::Inode, agi.inode_root, agi.inode_level) {
            Ok(snapshot) => snapshot,
            Err(error) => {
                problems.push(format!("AG {ag}: INOBT is unreadable: {error:?}"));
                continue;
            }
        };
        let mut physical = 0u64;
        let mut free_inodes = 0u64;
        for raw in &ibt.records {
            let parsed = if sparse {
                SparseInodeBtreeRec::parse(raw)
                    .map(|record| (u64::from(record.inode_count), u64::from(record.free_count)))
            } else {
                InodeBtreeRec::parse(raw).map(|record| {
                    (
                        u64::from(xfs_rs::inode_alloc::XFS_INODES_PER_CHUNK),
                        u64::from(record.free_count),
                    )
                })
            };
            match parsed {
                Ok((count, free_count)) => {
                    physical += count;
                    free_inodes += free_count;
                }
                Err(error) => problems.push(format!("AG {ag}: INOBT record is invalid: {error:?}")),
            }
        }
        total_inodes += physical;
        total_free_inodes += free_inodes;
        if physical != u64::from(agi.inode_count) || free_inodes != u64::from(agi.free_inode_count)
        {
            problems.push(format!(
                "AG {ag}: AGI counters {} / {} != INOBT {physical} / {free_inodes}",
                agi.inode_count, agi.free_inode_count
            ));
        }
        if has_finobt {
            match walk(
                ShortBtreeKind::FreeInode,
                agi.free_inode_root,
                agi.free_inode_level,
            ) {
                Ok(fibt) => {
                    let fibt_free: u64 = fibt
                        .records
                        .iter()
                        .filter_map(|raw| {
                            if sparse {
                                SparseInodeBtreeRec::parse(raw)
                                    .ok()
                                    .map(|record| u64::from(record.free_count))
                            } else {
                                InodeBtreeRec::parse(raw)
                                    .ok()
                                    .map(|record| u64::from(record.free_count))
                            }
                        })
                        .sum();
                    if fibt_free != u64::from(agi.free_inode_count) {
                        problems.push(format!(
                            "AG {ag}: FIBT free {fibt_free} != AGI {}",
                            agi.free_inode_count
                        ));
                    }
                }
                Err(error) => problems.push(format!("AG {ag}: FINOBT is unreadable: {error:?}")),
            }
        }

        // ---- AGFL
        match read_sector(device, base + 3 * sector as u64, sector)
            .and_then(|raw| AgFreeList::parse_checked(&raw, superblock.is_v5(), ag, uuid))
        {
            Ok(agfl) => {
                let capacity = agfl.entries.len();
                let count = usize::try_from(agf.free_list_count).unwrap_or(usize::MAX);
                if capacity == 0 || count > capacity {
                    problems.push(format!(
                        "AG {ag}: AGF freelist count {count} exceeds the AGFL sector"
                    ));
                } else {
                    // The AGFL is a ring buffer starting at flfirst.
                    let first = usize::try_from(agf.free_list_first).unwrap_or(0) % capacity;
                    let expected_last = (first + count + capacity - 1) % capacity;
                    if count != 0
                        && usize::try_from(agf.free_list_last).unwrap_or(0) % capacity
                            != expected_last
                    {
                        problems.push(format!("AG {ag}: AGF freelist first/last/count disagree"));
                    }
                    for index in 0..count {
                        let block = agfl.entries[(first + index) % capacity];
                        if block >= length {
                            problems.push(format!("AG {ag}: AGFL block {block} outside the AG"));
                            continue;
                        }
                        if free.iter().any(|(start, extent)| {
                            block >= *start
                                && u64::from(block) < u64::from(*start) + u64::from(*extent)
                        }) {
                            problems
                                .push(format!("AG {ag}: AGFL block {block} is also in free space"));
                        }
                    }
                }
            }
            Err(error) => problems.push(format!("AG {ag}: AGFL is invalid: {error:?}")),
        }
    }

    // ---- superblock counters
    if total_blocks != superblock.total_blocks {
        problems.push(format!(
            "superblock blocks {} != AG coverage {total_blocks}",
            superblock.total_blocks
        ));
    }
    if total_free != superblock.free_blocks {
        problems.push(format!(
            "superblock free blocks {} != AG total {total_free}",
            superblock.free_blocks
        ));
    }
    if total_inodes != superblock.inode_count || total_free_inodes != superblock.free_inodes {
        problems.push(format!(
            "superblock inodes {}/{} != AG total {total_inodes}/{total_free_inodes}",
            superblock.inode_count, superblock.free_inodes
        ));
    }
    Ok(problems)
}

/// Split a user path into its parent path and final component.
///
/// Both `/` and `\` are accepted as separators because the CLI runs on
/// Windows. A bare name is relative to the filesystem root.
pub fn split_path(path: &str) -> FsResult<(String, String)> {
    let normalized = path.replace('\\', "/");
    let trimmed = normalized.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(FsError::InvalidArgument);
    }
    match trimmed.rfind('/') {
        Some(index) => {
            let parent = &trimmed[..index];
            let name = &trimmed[index + 1..];
            if name.is_empty() {
                return Err(FsError::InvalidArgument);
            }
            Ok((
                if parent.is_empty() {
                    "/".to_string()
                } else {
                    parent.to_string()
                },
                name.to_string(),
            ))
        }
        None => Ok(("/".to_string(), trimmed.trim_start_matches('/').to_string())),
    }
}

fn resolve_parent(fs: &XfsVfs, path: &str) -> FsResult<(u64, String)> {
    let (parent, name) = split_path(path)?;
    Ok((fs.resolve_path(&parent)?, name))
}

/// Create a regular file and return its inode number.
pub fn create_file(fs: &XfsVfs, path: &str, mode: u32) -> FsResult<u64> {
    let (parent, name) = resolve_parent(fs, path)?;
    Ok(fs.create_file(parent, &name, mode)?.ino)
}

/// Create a directory and return its inode number.
pub fn create_directory(fs: &XfsVfs, path: &str, mode: u32) -> FsResult<u64> {
    let (parent, name) = resolve_parent(fs, path)?;
    Ok(fs.create_directory(parent, &name, mode)?.ino)
}

/// Write `data` at `offset` in an existing file.
pub fn write_file(fs: &XfsVfs, path: &str, offset: u64, data: &[u8]) -> FsResult<usize> {
    let ino = fs.resolve_path(path)?;
    fs.write(ino, offset, data)
}

/// Stream `[offset, offset + length)` of a file to `out` and return the bytes
/// written. A missing length reads to EOF.
pub fn cat_file(
    fs: &XfsVfs,
    path: &str,
    offset: u64,
    length: Option<u64>,
    out: &mut impl Write,
) -> FsResult<u64> {
    let ino = fs.resolve_path(path)?;
    let info = fs.stat(ino)?;
    let mut remaining = info
        .size
        .saturating_sub(offset)
        .min(length.unwrap_or(u64::MAX));
    let mut position = offset;
    let mut total = 0u64;
    let mut buffer = vec![0u8; 64 * 1024];
    while remaining != 0 {
        let want = usize::try_from(remaining.min(buffer.len() as u64))
            .map_err(|_| FsError::ArithmeticOverflow)?;
        let read = fs.read(ino, position, &mut buffer[..want])?;
        if read == 0 {
            break;
        }
        out.write_all(&buffer[..read])
            .map_err(|_| FsError::DiskError)?;
        position = position
            .checked_add(read as u64)
            .ok_or(FsError::ArithmeticOverflow)?;
        remaining -= read as u64;
        total += read as u64;
    }
    Ok(total)
}

/// Rename an entry. With `replace`, an existing destination is replaced.
pub fn rename(fs: &XfsVfs, from: &str, to: &str, replace: bool) -> FsResult<()> {
    let (old_parent, old_name) = resolve_parent(fs, from)?;
    let (new_parent, new_name) = resolve_parent(fs, to)?;
    fs.rename(
        old_parent,
        &old_name,
        new_parent,
        &new_name,
        RenameFlags {
            replace_if_exists: replace,
            ..RenameFlags::default()
        },
    )
}

/// Create a hard link.
pub fn link(fs: &XfsVfs, target: &str, link_path: &str) -> FsResult<u64> {
    let target_ino = fs.resolve_path(target)?;
    let (parent, name) = resolve_parent(fs, link_path)?;
    Ok(fs.link(target_ino, parent, &name)?.ino)
}

/// Create a copy-on-write clone of a file.
pub fn reflink(fs: &XfsVfs, source: &str, target: &str) -> FsResult<u64> {
    let source_ino = fs.resolve_path(source)?;
    let (parent, name) = resolve_parent(fs, target)?;
    Ok(fs.reflink(source_ino, parent, &name)?.ino)
}

/// Remove one directory entry.
pub fn unlink(fs: &XfsVfs, path: &str) -> FsResult<()> {
    let (parent, name) = resolve_parent(fs, path)?;
    let target = fs.lookup(parent, &name)?.ino;
    fs.unlink(parent, &name, target)
}

/// Names of the extended attributes of an inode.
pub fn list_xattr(fs: &XfsVfs, path: &str) -> FsResult<Vec<String>> {
    fs.list_xattr(fs.resolve_path(path)?)
}

/// Raw value of one extended attribute.
pub fn get_xattr(fs: &XfsVfs, path: &str, name: &str) -> FsResult<Vec<u8>> {
    fs.get_xattr(fs.resolve_path(path)?, name)
}

/// Create or replace one extended attribute.
pub fn set_xattr(fs: &XfsVfs, path: &str, name: &str, value: &[u8]) -> FsResult<()> {
    fs.set_xattr(fs.resolve_path(path)?, name, value)
}

/// Remove one extended attribute.
pub fn remove_xattr(fs: &XfsVfs, path: &str, name: &str) -> FsResult<()> {
    fs.remove_xattr(fs.resolve_path(path)?, name)
}

/// POSIX ACLs attached to an inode, if any.
pub fn posix_acl(fs: &XfsVfs, path: &str) -> FsResult<Option<VfsPosixAcl>> {
    fs.read_posix_acl(fs.resolve_path(path)?)
}

/// Open an image read-only for inspection.
pub fn open_read_only(path: &Path) -> crate::Result<XfsVfs> {
    let source = MountSource::ImageFile(path.to_path_buf());
    let device = open_source(&source, true)?;
    Ok(XfsVfs::with_options(device, true)?)
}

/// Open an image read-write for mutation. The caller must shut it down to
/// flush metadata and append a clean unmount record.
pub fn open_read_write(path: &Path) -> crate::Result<XfsVfs> {
    let source = MountSource::ImageFile(path.to_path_buf());
    let device = open_source(&source, false)?;
    Ok(XfsVfs::with_options(device, false)?)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    #[test]
    fn paths_split_into_parent_and_name() {
        assert_eq!(
            split_path("/dir/file").unwrap(),
            ("/dir".to_string(), "file".to_string())
        );
        assert_eq!(
            split_path("dir/file").unwrap(),
            ("dir".to_string(), "file".to_string())
        );
        assert_eq!(
            split_path("/file").unwrap(),
            ("/".to_string(), "file".to_string())
        );
        assert_eq!(
            split_path("file").unwrap(),
            ("/".to_string(), "file".to_string())
        );
        assert_eq!(
            split_path(r"\dir\file").unwrap(),
            ("/dir".to_string(), "file".to_string())
        );
        assert_eq!(
            split_path("/dir/file/").unwrap(),
            ("/dir".to_string(), "file".to_string())
        );
    }

    #[test]
    fn empty_or_root_only_paths_are_rejected() {
        for path in ["", "/", "\\", "//"] {
            assert!(matches!(split_path(path), Err(FsError::InvalidArgument)));
        }
    }

    struct FileDevice {
        file: std::sync::Mutex<std::fs::File>,
        size: u64,
    }

    impl FileDevice {
        fn open(path: &std::path::Path) -> std::io::Result<Self> {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)?;
            let size = file.metadata()?.len();
            Ok(Self {
                file: std::sync::Mutex::new(file),
                size,
            })
        }
    }

    impl fs_abstraction::BlockDevice for FileDevice {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> fs_abstraction::FsResult<usize> {
            use std::io::{Read, Seek, SeekFrom};

            let mut file = self.file.lock().unwrap();
            file.seek(SeekFrom::Start(offset))
                .map_err(|_| fs_abstraction::FsError::DiskError)?;
            file.read(buf)
                .map_err(|_| fs_abstraction::FsError::DiskError)
        }

        fn write_at(&self, offset: u64, data: &[u8]) -> fs_abstraction::FsResult<usize> {
            use std::io::{Seek, SeekFrom, Write};

            let mut file = self.file.lock().unwrap();
            file.seek(SeekFrom::Start(offset))
                .map_err(|_| fs_abstraction::FsError::DiskError)?;
            file.write(data)
                .map_err(|_| fs_abstraction::FsError::DiskError)
        }

        fn size(&self) -> u64 {
            self.size
        }

        fn supports_write(&self) -> bool {
            true
        }

        fn flush(&self) -> fs_abstraction::FsResult<()> {
            self.file
                .lock()
                .unwrap()
                .sync_all()
                .map_err(|_| fs_abstraction::FsError::DiskError)
        }
    }

    /// Format a fresh 64 MiB image and return its path and device.
    fn formatted() -> (tempfile::NamedTempFile, Arc<FileDevice>) {
        formatted_with(|_| {})
    }

    /// Format a fresh 64 MiB image with a formatter profile.
    fn formatted_with(
        profile: impl FnOnce(&mut xfs_vfs::format::FormatOptions),
    ) -> (tempfile::NamedTempFile, Arc<FileDevice>) {
        let temp = tempfile::NamedTempFile::new().unwrap();
        let size = 64 * 1024 * 1024u64;
        temp.as_file().set_len(size).unwrap();
        let device = Arc::new(FileDevice::open(temp.path()).unwrap());
        let mut options = xfs_vfs::format::FormatOptions::default();
        profile(&mut options);
        xfs_vfs::format::format_device(device.clone(), size, &options).unwrap();
        (temp, device)
    }

    #[test]
    fn rmapbt_profile_has_consistent_allocation_groups() {
        // AG 0 owns the inode chunk; other AGs must not claim it.
        let (_temp, device) = formatted_with(|options| options.rmapbt = true);
        let superblock = superblock_of(&device);
        let problems = check_allocation_groups(device.as_ref(), &superblock).unwrap();
        assert!(problems.is_empty(), "{problems:?}");
    }

    #[test]
    fn every_formatter_profile_has_consistent_allocation_groups() {
        let (_temp, device) = formatted_with(|options| {
            options.bigtime = true;
            options.finobt = true;
            options.rmapbt = true;
            options.sparse = true;
            options.nrext64 = true;
            options.parent_pointers = true;
        });
        let superblock = superblock_of(&device);
        let problems = check_allocation_groups(device.as_ref(), &superblock).unwrap();
        assert!(problems.is_empty(), "{problems:?}");
    }

    fn superblock_of(device: &FileDevice) -> xfs_rs::Superblock {
        let mut sector = [0u8; 512];
        fs_abstraction::BlockDevice::read_at(device, 0, &mut sector).unwrap();
        xfs_rs::Superblock::parse(&sector).unwrap()
    }

    #[test]
    fn formatted_image_has_consistent_allocation_groups() {
        let (_temp, device) = formatted();
        let superblock = superblock_of(&device);
        let problems = check_allocation_groups(device.as_ref(), &superblock).unwrap();
        assert!(problems.is_empty(), "{problems:?}");
        assert!(check_superblock_copies(device.as_ref(), &superblock)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn a_wrong_agf_counter_is_reported() {
        let (_temp, device) = formatted();
        let superblock = superblock_of(&device);
        // Bump agf_freeblks while keeping a valid CRC: only the counter
        // cross-check can catch this.
        let mut sector = vec![0u8; 512];
        fs_abstraction::BlockDevice::read_at(device.as_ref(), 512, &mut sector).unwrap();
        let mut agf = xfs_rs::AgFreeHeader::parse(&sector).unwrap();
        agf.free_blocks += 1;
        let raw = agf.apply_to_sector(&sector, true).unwrap();
        fs_abstraction::BlockDevice::write_at(device.as_ref(), 512, &raw).unwrap();

        let problems = check_allocation_groups(device.as_ref(), &superblock).unwrap();
        assert!(
            problems
                .iter()
                .any(|problem| problem.contains("AGF free blocks")),
            "{problems:?}"
        );
    }
}
