//! Minimal native XFS v5 formatter.
//!
//! Produces a single-data-device, CRC-enabled filesystem with an internal log,
//! one allocation group per [`DEFAULT_AG_BLOCKS`] blocks, an empty root
//! directory, and one fully populated inode chunk in AG 0. The feature profile
//! is deliberately minimal (`ftype` only): no finobt, rmapbt, reflink, sparse
//! inodes, bigtime or NREXT64, so every structure has a single, simple shape.
//!
//! Layout of AG 0 (all block numbers AG-relative):
//!
//! ```text
//! 0        superblock / AGF / AGI / AGFL (one sector each)
//! 1        BNO free-space btree root (leaf)
//! 2        CNT free-space btree root (leaf)
//! 3        INOBT root (leaf)
//! 16..24   inode chunk (64 inodes, 512-byte inodes)
//! 24..     internal log
//! ...      free space to the end of the AG
//! ```
//!
//! Every other AG only has the four headers and the three btree roots, with
//! the rest of the AG free.

use std::sync::Arc;

use fs_abstraction::{BlockDevice, FsError, FsResult};
use xfs_rs::{
    dir_write::{add_shortform_entry, NewDirEntry},
    directory::DirFileType,
    inode_alloc::{
        create_empty_inode_core_at,
        init_free_inode,
        InodeBtreeBlock,
        InodeBtreeRec,
        SparseInodeBtreeRec,
    },
    short_btree::{plan_short_btree, ShortBtreeKind},
    AgFreeHeader,
    AgFreeList,
    AgInodeHeader,
    DataFork,
    Inode,
    InodeFormat,
    Superblock,
};

use crate::inode_write::serialize_inode;

/// Allocation-group size used for images larger than one AG.
pub const DEFAULT_AG_BLOCKS: u32 = 4096;
/// Inode number of the root directory: first inode of the AG 0 chunk.
pub const ROOT_INODE: u64 = 128;
/// First block of the AG 0 inode chunk (16 * 8 = 128).
const INODE_CHUNK_BLOCK: u32 = 16;
/// Inodes in one XFS inode chunk.
const INODES_PER_CHUNK: u32 = 64;
/// AG-relative block of the three short-btree roots.
const BNO_ROOT_BLOCK: u32 = 1;
const CNT_ROOT_BLOCK: u32 = 2;
const INOBT_ROOT_BLOCK: u32 = 3;
/// AG-relative block of the free-inode btree root (finobt profile).
const FINOBT_ROOT_BLOCK: u32 = 4;
/// AG-relative block of the reverse-map btree root (rmapbt profile).
const RMAP_ROOT_BLOCK: u32 = 5;
/// Holemask of the sparse profile: the last four inodes of the chunk.
const SPARSE_HOLEMASK: u16 = 1 << 15;
/// `holemask` expanded to the 64 inode slots it covers (LSB-first).
const SPARSE_HOLES: u64 = 0xF << 60;
/// Physically present inodes of the sparse profile.
const SPARSE_PHYSICAL_INODES: u32 = INODES_PER_CHUNK - 4;
/// First block of the internal log (right after the AG 0 inode chunk).
const LOG_START_BLOCK: u32 = INODE_CHUNK_BLOCK + 8;
/// Smallest filesystem this formatter accepts (4 MiB with 4 KiB blocks).
const MIN_BLOCKS: u64 = 1024;
/// Sentinel for an unset AG-relative inode number.
const NULL_AGINO: u32 = u32::MAX;

/// Knobs for [`format_device`].
#[derive(Debug, Clone)]
pub struct FormatOptions {
    /// Filesystem block size. Must be 4096 for the current profile.
    pub block_size: u32,
    /// Inode size. Must be 512 for the current profile.
    pub inode_size: u16,
    /// Volume label, at most 12 bytes.
    pub label: String,
    /// Filesystem UUID.
    pub uuid: [u8; 16],
    /// Enable parent-pointer attributes (`XFS_SB_FEAT_INCOMPAT_PARENT`).
    pub parent_pointers: bool,
    /// Enable big timestamps (`XFS_SB_FEAT_INCOMPAT_BIGTIME`).
    pub bigtime: bool,
    /// Build free-inode btrees (`XFS_SB_FEAT_RO_COMPAT_FINOBT`).
    pub finobt: bool,
    /// Build reverse-mapping btrees (`XFS_SB_FEAT_RO_COMPAT_RMAPBT`).
    pub rmapbt: bool,
    /// Use sparse inode chunks (`XFS_SB_FEAT_INCOMPAT_SPINODES`): the AG 0
    /// chunk has four absent inodes.
    pub sparse: bool,
    /// Use 64-bit extent counters (`XFS_SB_FEAT_INCOMPAT_NREXT64`).
    pub nrext64: bool,
}

impl Default for FormatOptions {
    fn default() -> Self {
        Self {
            block_size: 4096,
            inode_size: 512,
            label: String::new(),
            uuid: generated_uuid(),
            parent_pointers: false,
            bigtime: false,
            finobt: false,
            rmapbt: false,
            sparse: false,
            nrext64: false,
        }
    }
}

/// What [`format_device`] wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormatReport {
    pub total_blocks: u64,
    pub ag_count: u32,
    pub ag_blocks: u32,
    pub log_start: u64,
    pub log_blocks: u32,
    pub root_inode: u64,
    pub inode_count: u64,
    pub free_blocks: u64,
}

/// A pseudo-random v4 UUID from the clock, the process id, and an address.
fn generated_uuid() -> [u8; 16] {
    use std::{
        collections::hash_map::DefaultHasher,
        hash::{Hash, Hasher},
        time::{SystemTime, UNIX_EPOCH},
    };

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let mut hasher = DefaultHasher::new();
    nanos.hash(&mut hasher);
    std::process::id().hash(&mut hasher);
    (&nanos as *const _ as usize).hash(&mut hasher);
    let mut uuid = [0u8; 16];
    uuid[..8].copy_from_slice(&hasher.finish().to_be_bytes());
    let mut hasher = DefaultHasher::new();
    (!nanos).hash(&mut hasher);
    std::thread::current().id().hash(&mut hasher);
    uuid[8..].copy_from_slice(&hasher.finish().to_be_bytes());
    // Version 4, RFC 4122 variant.
    uuid[6] = (uuid[6] & 0x0F) | 0x40;
    uuid[8] = (uuid[8] & 0x3F) | 0x80;
    uuid
}

fn write_exact(device: &dyn BlockDevice, offset: u64, data: &[u8]) -> FsResult<()> {
    let written = device.write_at(offset, data)?;
    if written != data.len() {
        return Err(FsError::DiskError);
    }
    Ok(())
}

fn ceil_log2(value: u32) -> u8 {
    debug_assert!(value > 0);
    u8::try_from(32 - (value - 1).leading_zeros()).unwrap_or(32)
}

fn ag_length(superblock_ag_blocks: u32, ag_count: u32, ag: u32, total_blocks: u64) -> u32 {
    if ag + 1 == ag_count {
        u32::try_from(total_blocks - u64::from(ag) * u64::from(superblock_ag_blocks))
            .unwrap_or(superblock_ag_blocks)
    } else {
        superblock_ag_blocks
    }
}

/// Format `device` (whose size is `size_bytes`) as a minimal XFS v5 filesystem.
///
/// The whole device is expected to be dedicated to this filesystem; existing
/// data is overwritten.
pub fn format_device(
    device: Arc<dyn BlockDevice>,
    size_bytes: u64,
    options: &FormatOptions,
) -> FsResult<FormatReport> {
    if options.block_size != 4096 || options.inode_size != 512 {
        return Err(FsError::NotSupported);
    }
    if size_bytes == 0 || !size_bytes.is_multiple_of(u64::from(options.block_size)) {
        return Err(FsError::InvalidArgument);
    }
    if options.label.len() > 12 {
        return Err(FsError::InvalidArgument);
    }
    let block_size = u64::from(options.block_size);
    let total_blocks = size_bytes / block_size;
    if total_blocks < MIN_BLOCKS {
        return Err(FsError::InvalidArgument);
    }
    let inodes_per_block = options.block_size / u32::from(options.inode_size);
    let inode_per_block_log = inodes_per_block.trailing_zeros() as u8;
    let ag_blocks = u32::try_from(total_blocks.min(u64::from(DEFAULT_AG_BLOCKS)))
        .map_err(|_| FsError::ArithmeticOverflow)?;
    let ag_count = u32::try_from(total_blocks.div_ceil(u64::from(ag_blocks)))
        .map_err(|_| FsError::ArithmeticOverflow)?;
    let ag_block_log = ceil_log2(ag_blocks);
    let block_log = options.block_size.trailing_zeros() as u8;
    let ag0_length = ag_length(ag_blocks, ag_count, 0, total_blocks);

    // Log size: an eighth of the filesystem, clamped, and never more than
    // half of AG 0 after the fixed metadata.
    let max_log = u64::from(ag0_length)
        .saturating_sub(u64::from(LOG_START_BLOCK) + 64)
        .min(u64::from(ag0_length / 2));
    let log_blocks = (total_blocks / 8).clamp(64, 4096).min(max_log);
    if log_blocks < 16 {
        return Err(FsError::InvalidArgument);
    }
    let log_blocks = u32::try_from(log_blocks).map_err(|_| FsError::ArithmeticOverflow)?;

    let uuid = options.uuid;
    let mut free_blocks = 0u64;
    let mut per_ag_extents = Vec::with_capacity(ag_count as usize);
    let mut per_ag_free = Vec::with_capacity(ag_count as usize);
    for ag in 0..ag_count {
        let length = ag_length(ag_blocks, ag_count, ag, total_blocks);
        // Blocks 0..3 are the AG headers and the BNO/CNT/INOBT roots;
        // optional FINOBT and RMAP roots follow.
        let first_free = if options.rmapbt {
            RMAP_ROOT_BLOCK + 1
        } else if options.finobt {
            FINOBT_ROOT_BLOCK + 1
        } else {
            4
        };
        let extents = if ag == 0 {
            // The gap between the btree roots and the inode chunk.
            vec![
                xfs_rs::freespace::AllocRec {
                    start_block: first_free,
                    block_count: INODE_CHUNK_BLOCK - first_free,
                },
                xfs_rs::freespace::AllocRec {
                    start_block: LOG_START_BLOCK + log_blocks,
                    block_count: length - (LOG_START_BLOCK + log_blocks),
                },
            ]
        } else {
            vec![xfs_rs::freespace::AllocRec {
                start_block: first_free,
                block_count: length - first_free,
            }]
        };
        let free: u64 = extents
            .iter()
            .map(|record| u64::from(record.block_count))
            .sum();
        per_ag_free.push(free);
        per_ag_extents.push(extents);
        free_blocks += free;
    }
    let inode_count = if options.sparse {
        u64::from(SPARSE_PHYSICAL_INODES)
    } else {
        u64::from(INODES_PER_CHUNK)
    };
    let free_inodes = inode_count - 1;

    let geometry = Geometry {
        block_size,
        inode_size: u64::from(options.inode_size),
        inodes_per_block,
        ag_blocks,
        ag_count,
        ag_block_log,
        block_log,
        inode_per_block_log,
        total_blocks,
        log_blocks,
        uuid,
        label: options.label.clone(),
        free_blocks,
        inode_count,
        free_inodes,
        per_ag_extents,
        per_ag_free,
        parent_pointers: options.parent_pointers,
        bigtime: options.bigtime,
        finobt: options.finobt,
        rmapbt: options.rmapbt,
        sparse: options.sparse,
        nrext64: options.nrext64,
    };

    // AG metadata and btrees first; the superblock is written last so a
    // failure never leaves a device that claims to be formatted.
    for ag in 0..ag_count {
        write_ag_headers(device.as_ref(), &geometry, ag)?;
        write_ag_btrees(device.as_ref(), &geometry, ag)?;
    }
    write_inode_chunk(device.as_ref(), &geometry)?;
    zero_log(device.as_ref(), &geometry)?;
    write_superblock(device.as_ref(), &geometry)?;
    device.flush()?;

    Ok(FormatReport {
        total_blocks,
        ag_count,
        ag_blocks,
        log_start: u64::from(LOG_START_BLOCK),
        log_blocks,
        root_inode: ROOT_INODE,
        inode_count,
        free_blocks,
    })
}

/// Derived geometry shared by every writer helper.
struct Geometry {
    block_size: u64,
    inode_size: u64,
    inodes_per_block: u32,
    ag_blocks: u32,
    ag_count: u32,
    ag_block_log: u8,
    block_log: u8,
    inode_per_block_log: u8,
    total_blocks: u64,
    log_blocks: u32,
    uuid: [u8; 16],
    label: String,
    free_blocks: u64,
    inode_count: u64,
    free_inodes: u64,
    per_ag_extents: Vec<Vec<xfs_rs::freespace::AllocRec>>,
    per_ag_free: Vec<u64>,
    parent_pointers: bool,
    bigtime: bool,
    finobt: bool,
    rmapbt: bool,
    sparse: bool,
    nrext64: bool,
}

impl Geometry {
    fn inode_shift(&self) -> u32 {
        u32::from(self.ag_block_log) + u32::from(self.inode_per_block_log)
    }

    fn absolute_inode(&self, ag: u32, agino: u32) -> u64 {
        (u64::from(ag) << self.inode_shift()) | u64::from(agino)
    }

    fn ag_length(&self, ag: u32) -> u32 {
        ag_length(self.ag_blocks, self.ag_count, ag, self.total_blocks)
    }

    fn ag_byte_offset(&self, ag: u32, block: u32) -> u64 {
        (u64::from(ag) * u64::from(self.ag_blocks) + u64::from(block)) * self.block_size
    }
}

fn write_ag_headers(device: &dyn BlockDevice, geometry: &Geometry, ag: u32) -> FsResult<()> {
    let length = geometry.ag_length(ag);
    let free = geometry.per_ag_free[ag as usize];
    let base = geometry.ag_byte_offset(ag, 0);
    let sector = 512u64;

    let agf = AgFreeHeader {
        magic: xfs_rs::XFS_AGF_MAGIC,
        version: 1,
        seq_number: ag,
        length,
        bno_root: BNO_ROOT_BLOCK,
        cnt_root: CNT_ROOT_BLOCK,
        rmap_root: if geometry.rmapbt { RMAP_ROOT_BLOCK } else { 0 },
        bno_level: 1,
        cnt_level: 1,
        rmap_level: u32::from(geometry.rmapbt),
        free_list_first: 0,
        free_list_last: 0,
        free_list_count: 0,
        free_blocks: u32::try_from(free).map_err(|_| FsError::ArithmeticOverflow)?,
        longest_extent: geometry.per_ag_extents[ag as usize]
            .iter()
            .map(|record| record.block_count)
            .max()
            .unwrap_or(0),
        // Root blocks are not counted, matching mkfs.xfs.
        btree_blocks: 0,
        uuid: geometry.uuid,
        rmap_blocks: u32::from(geometry.rmapbt),
        refcount_blocks: 0,
        refcount_root: 0,
        refcount_level: 0,
        lsn: 0,
        crc: 0,
    };
    let agf_raw = agf.apply_to_sector(&vec![0u8; sector as usize], true)?;
    write_exact(device, base + sector, &agf_raw)?;

    let (inode_count, free_inode_count, recent) = if ag == 0 {
        let count = if geometry.sparse {
            SPARSE_PHYSICAL_INODES
        } else {
            INODES_PER_CHUNK
        };
        (count, count - 1, u32::try_from(ROOT_INODE).unwrap_or(0))
    } else {
        (0, 0, NULL_AGINO)
    };
    let agi = AgInodeHeader {
        magic: xfs_rs::XFS_AGI_MAGIC,
        version: 1,
        seq_number: ag,
        length,
        inode_count,
        inode_root: INOBT_ROOT_BLOCK,
        inode_level: 1,
        free_inode_count,
        recent_inode: recent,
        dir_inode: NULL_AGINO,
        unlinked: [NULL_AGINO; 64],
        crc: 0,
        lsn: 0,
        uuid: geometry.uuid,
        free_inode_root: if geometry.finobt {
            FINOBT_ROOT_BLOCK
        } else {
            NULL_AGINO
        },
        free_inode_level: u32::from(geometry.finobt),
        inode_btree_blocks: 0,
        free_inode_btree_blocks: 0,
    };
    let agi_raw = agi.apply_to_sector(&vec![0u8; sector as usize], true)?;
    write_exact(device, base + 2 * sector, &agi_raw)?;

    let agfl = AgFreeList {
        magic: xfs_rs::XFS_AGFL_MAGIC,
        seq_number: ag,
        uuid: geometry.uuid,
        lsn: 0,
        crc: 0,
        entries: Vec::new(),
    };
    let agfl_raw = agfl.to_bytes(sector as usize, true)?;
    write_exact(device, base + 3 * sector, &agfl_raw)?;
    Ok(())
}

fn write_ag_btrees(device: &dyn BlockDevice, geometry: &Geometry, ag: u32) -> FsResult<()> {
    let extents = &geometry.per_ag_extents[ag as usize];
    // BNO records are ordered by start block, CNT records by (count, start).
    let bno_records: Vec<Vec<u8>> = extents
        .iter()
        .map(|record| record.to_bytes().to_vec())
        .collect();
    let mut by_count = extents.clone();
    by_count.sort_by_key(|record| (record.block_count, record.start_block));
    let cnt_records: Vec<Vec<u8>> = by_count
        .iter()
        .map(|record| record.to_bytes().to_vec())
        .collect();

    for (kind, root, records) in [
        (ShortBtreeKind::AllocBno, BNO_ROOT_BLOCK, &bno_records),
        (ShortBtreeKind::AllocCnt, CNT_ROOT_BLOCK, &cnt_records),
    ] {
        let plan = plan_short_btree(
            kind,
            records,
            &[],
            &[],
            root,
            ag,
            geometry.ag_blocks,
            geometry.uuid,
            geometry.block_size as usize,
            512,
            true,
            0,
        )?;
        for (block, buffer) in plan.blocks.iter().copied().zip(&plan.buffers) {
            write_exact(device, geometry.ag_byte_offset(ag, block), buffer)?;
        }
    }

    // INOBT root: a leaf with the AG 0 chunk, empty elsewhere.
    let mut block = vec![0u8; geometry.block_size as usize];
    block[0..4].copy_from_slice(&xfs_rs::XFS_IBT_CRC_MAGIC.to_be_bytes());
    block[4..6].copy_from_slice(&0u16.to_be_bytes()); // level
    block[6..8].copy_from_slice(&0u16.to_be_bytes()); // numrecs
    block[8..12].copy_from_slice(&u32::MAX.to_be_bytes()); // left sibling
    block[12..16].copy_from_slice(&u32::MAX.to_be_bytes()); // right sibling
    let block_number = u64::from(ag) * u64::from(geometry.ag_blocks) + u64::from(INOBT_ROOT_BLOCK);
    let block_size =
        usize::try_from(geometry.block_size).map_err(|_| FsError::ArithmeticOverflow)?;
    let disk_address = xfs_rs::address::fs_block_to_daddr(block_number, block_size)?;
    block[16..24].copy_from_slice(&disk_address.to_be_bytes());
    block[24..32].copy_from_slice(&0u64.to_be_bytes()); // lsn
    block[32..48].copy_from_slice(&geometry.uuid);
    block[48..52].copy_from_slice(&ag.to_be_bytes());
    let header = InodeBtreeBlock::parse(&block, true)?;
    let records = inode_btree_records(geometry, ag)?;
    write_inode_records(&mut block, &header, &records)?;
    write_exact(
        device,
        geometry.ag_byte_offset(ag, INOBT_ROOT_BLOCK),
        &block,
    )?;

    if geometry.rmapbt {
        // Reverse mappings for every fixed metadata block of this AG. Free
        // space is deliberately absent: the rmap only tracks owners.
        let mut records = vec![
            xfs_rs::rmap::RmapRec {
                start_block: 0,
                block_count: 1,
                owner: xfs_rs::XFS_RMAP_OWN_FS,
                offset: 0,
            },
            xfs_rs::rmap::RmapRec {
                start_block: BNO_ROOT_BLOCK,
                block_count: 3,
                owner: xfs_rs::XFS_RMAP_OWN_AG,
                offset: 0,
            },
        ];
        records.push(xfs_rs::rmap::RmapRec {
            start_block: RMAP_ROOT_BLOCK,
            block_count: 1,
            owner: xfs_rs::XFS_RMAP_OWN_AG,
            offset: 0,
        });
        if geometry.finobt {
            records.push(xfs_rs::rmap::RmapRec {
                start_block: FINOBT_ROOT_BLOCK,
                block_count: 1,
                owner: xfs_rs::XFS_RMAP_OWN_INOBT,
                offset: 0,
            });
        }
        if ag == 0 {
            // Only AG 0 holds the inode chunk.
            records.push(xfs_rs::rmap::RmapRec {
                start_block: INODE_CHUNK_BLOCK,
                block_count: 8,
                owner: xfs_rs::XFS_RMAP_OWN_INODES,
                offset: 0,
            });
        }
        if ag == 0 {
            records.push(xfs_rs::rmap::RmapRec {
                start_block: LOG_START_BLOCK,
                block_count: geometry.log_blocks,
                owner: xfs_rs::XFS_RMAP_OWN_LOG,
                offset: 0,
            });
        }
        records.sort_by_key(|record| (record.start_block, record.owner, record.offset));
        let tree = xfs_rs::rmap::RmapTree::new(records, vec![vec![RMAP_ROOT_BLOCK]])?;
        let plan = tree.build(
            ag,
            geometry.ag_blocks,
            geometry.block_size as usize,
            512,
            geometry.uuid,
        )?;
        for (block, buffer) in plan {
            write_exact(device, geometry.ag_byte_offset(ag, block), &buffer)?;
        }
    }

    if geometry.finobt {
        // Free-inode btree: the same records as the INOBT (only chunks with
        // free inodes), under the FIBT magic.
        let mut block = vec![0u8; geometry.block_size as usize];
        block[0..4].copy_from_slice(&xfs_rs::XFS_FIBT_CRC_MAGIC.to_be_bytes());
        block[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
        block[12..16].copy_from_slice(&u32::MAX.to_be_bytes());
        let block_number =
            u64::from(ag) * u64::from(geometry.ag_blocks) + u64::from(FINOBT_ROOT_BLOCK);
        let block_size =
            usize::try_from(geometry.block_size).map_err(|_| FsError::ArithmeticOverflow)?;
        let disk_address = xfs_rs::address::fs_block_to_daddr(block_number, block_size)?;
        block[16..24].copy_from_slice(&disk_address.to_be_bytes());
        block[32..48].copy_from_slice(&geometry.uuid);
        block[48..52].copy_from_slice(&ag.to_be_bytes());
        let header = InodeBtreeBlock::parse(&block, true)?;
        write_inode_records(&mut block, &header, &records)?;
        write_exact(
            device,
            geometry.ag_byte_offset(ag, FINOBT_ROOT_BLOCK),
            &block,
        )?;
    }
    Ok(())
}

/// Raw 16-byte INOBT/FIBT records for one AG.
fn inode_btree_records(geometry: &Geometry, ag: u32) -> FsResult<Vec<[u8; 16]>> {
    if ag != 0 {
        return Ok(Vec::new());
    }
    let start_ino = u32::try_from(ROOT_INODE).map_err(|_| FsError::ArithmeticOverflow)?;
    if geometry.sparse {
        let holes = SPARSE_HOLES;
        // LSB-first: the root inode (index 0) is allocated. Hole slots stay
        // marked free on disk, as Linux stores them.
        let free_bitmap = !1u64;
        let free_count = u8::try_from((free_bitmap & !holes).count_ones())
            .map_err(|_| FsError::ArithmeticOverflow)?;
        let inode_count =
            u8::try_from((!holes).count_ones()).map_err(|_| FsError::ArithmeticOverflow)?;
        Ok(vec![SparseInodeBtreeRec {
            start_ino,
            holemask: SPARSE_HOLEMASK,
            inode_count,
            free_count,
            free_bitmap,
        }
        .to_bytes()])
    } else {
        Ok(vec![InodeBtreeRec {
            start_ino,
            free_count: INODES_PER_CHUNK - 1,
            free_bitmap: !1u64,
        }
        .to_bytes()])
    }
}

/// Write raw inode-btree records into an already initialized block and stamp
/// its record count and CRC.
fn write_inode_records(
    block: &mut [u8],
    _header: &InodeBtreeBlock,
    records: &[[u8; 16]],
) -> FsResult<()> {
    let end = InodeBtreeBlock::V5_SIZE
        .checked_add(records.len() * 16)
        .ok_or(FsError::ArithmeticOverflow)?;
    if records.len() > u16::MAX as usize || end > block.len() {
        return Err(FsError::NoSpace);
    }
    block[6..8].copy_from_slice(&(records.len() as u16).to_be_bytes());
    for (index, record) in records.iter().enumerate() {
        let offset = InodeBtreeBlock::V5_SIZE + index * 16;
        block[offset..offset + 16].copy_from_slice(record);
    }
    xfs_rs::crc::recalculate_crc_le(block, InodeBtreeBlock::CRC_OFFSET_V5)
        .ok_or(FsError::BufferTooSmall)?;
    Ok(())
}

fn write_inode_chunk(device: &dyn BlockDevice, geometry: &Geometry) -> FsResult<()> {
    let chunk_blocks =
        u32::try_from(u64::from(INODES_PER_CHUNK) * geometry.inode_size / geometry.block_size)
            .map_err(|_| FsError::ArithmeticOverflow)?;
    let mut raw = vec![0u8; chunk_blocks as usize * geometry.block_size as usize];
    let inode_size = geometry.inode_size as usize;

    let root = root_inode(geometry)?;
    let root_raw = serialize_inode(&root, inode_size)?;
    let root_slot = usize::try_from(ROOT_INODE % u64::from(geometry.inodes_per_block))
        .map_err(|_| FsError::ArithmeticOverflow)?
        * inode_size;
    raw[root_slot..root_slot + inode_size].copy_from_slice(&root_raw);

    let holes = if geometry.sparse { SPARSE_HOLES } else { 0 };
    for index in 0..INODES_PER_CHUNK {
        if u64::from(index) == ROOT_INODE % u64::from(INODES_PER_CHUNK) {
            continue;
        }
        if holes & (1u64 << index) != 0 {
            // Sparse hole: no inode exists at this slot.
            continue;
        }
        let agino = INODE_CHUNK_BLOCK * geometry.inodes_per_block + index;
        let ino = geometry.absolute_inode(0, agino);
        let slot = index as usize * inode_size;
        init_free_inode(&mut raw[slot..slot + inode_size], true, ino, geometry.uuid)?;
    }

    write_exact(device, geometry.ag_byte_offset(0, INODE_CHUNK_BLOCK), &raw)
}

/// Build the root directory inode: a shortform directory containing only
/// `.` and `..`, both pointing at itself.
fn root_inode(geometry: &Geometry) -> FsResult<Inode> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0);
    let mut core = create_empty_inode_core_at(
        0o040755,
        0,
        0,
        3,
        ROOT_INODE,
        &geometry.uuid,
        geometry.bigtime,
        now,
        0,
    )?;
    core.nlink = 2;
    core.aformat = InodeFormat::Extents as u8;
    if geometry.nrext64 {
        // XFS_DIFLAG2_NREXT64 plus the wide extent counters (both zero).
        core.flags2 |= 1 << 4;
        core.nrext64_nextents = Some(0);
        core.nrext64_anextents = Some(0);
    }

    let fork_capacity = geometry.inode_size as usize - core.data_fork_offset();
    let mut data = Vec::new();
    for name in [&b"."[..], &b".."[..]] {
        data = add_shortform_entry(
            &data,
            &NewDirEntry::new(name, ROOT_INODE, DirFileType::Directory),
            ROOT_INODE,
            true,
            true,
            fork_capacity,
        )?;
    }
    if data.len() > fork_capacity {
        return Err(FsError::NoSpace);
    }
    core.size = data.len() as u64;
    Ok(Inode {
        core,
        data_fork: DataFork::Local(data),
    })
}

fn zero_log(device: &dyn BlockDevice, geometry: &Geometry) -> FsResult<()> {
    let zero = vec![0u8; geometry.block_size as usize];
    let offset = geometry.ag_byte_offset(0, LOG_START_BLOCK);
    for index in 0..geometry.log_blocks {
        write_exact(
            device,
            offset + u64::from(index) * geometry.block_size,
            &zero,
        )?;
    }
    Ok(())
}

fn write_superblock(device: &dyn BlockDevice, geometry: &Geometry) -> FsResult<()> {
    let mut raw = vec![0u8; 512];
    let put_u32 = |raw: &mut [u8], offset: usize, value: u32| {
        raw[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    };
    let put_u64 = |raw: &mut [u8], offset: usize, value: u64| {
        raw[offset..offset + 8].copy_from_slice(&value.to_be_bytes());
    };
    put_u32(&mut raw, 0x00, xfs_rs::XFS_SB_MAGIC);
    put_u32(&mut raw, 0x04, geometry.block_size as u32);
    put_u64(&mut raw, 0x08, geometry.total_blocks);
    raw[0x20..0x30].copy_from_slice(&geometry.uuid);
    put_u64(&mut raw, 0x30, u64::from(LOG_START_BLOCK));
    put_u64(&mut raw, 0x38, ROOT_INODE);
    // No realtime device: the realtime inodes are unused sentinels.
    put_u64(&mut raw, 0x40, u64::MAX);
    put_u64(&mut raw, 0x48, u64::MAX);
    put_u32(&mut raw, 0x50, 1); // rextsize
    put_u32(&mut raw, 0x54, geometry.ag_blocks);
    put_u32(&mut raw, 0x58, geometry.ag_count);
    put_u32(&mut raw, 0x60, geometry.log_blocks);
    raw[0x64..0x66].copy_from_slice(&0xB4B5u16.to_be_bytes());
    raw[0x66..0x68].copy_from_slice(&512u16.to_be_bytes());
    raw[0x68..0x6A].copy_from_slice(&(geometry.inode_size as u16).to_be_bytes());
    raw[0x6A..0x6C].copy_from_slice(&(geometry.inodes_per_block as u16).to_be_bytes());
    let label = geometry.label.as_bytes();
    raw[0x6C..0x6C + label.len()].copy_from_slice(label);
    raw[0x78] = geometry.block_log;
    raw[0x79] = 9; // sector log for 512
    raw[0x7A] = geometry.inode_size.trailing_zeros() as u8;
    raw[0x7B] = geometry.inode_per_block_log;
    raw[0x7C] = geometry.ag_block_log;
    raw[0x7E] = 0; // not in progress
    raw[0x7F] = 25; // imax_pct
    put_u64(&mut raw, 0x80, geometry.inode_count);
    put_u64(&mut raw, 0x88, geometry.free_inodes);
    put_u64(&mut raw, 0x90, geometry.free_blocks);
    put_u64(&mut raw, 0xA0, u64::MAX);
    put_u64(&mut raw, 0xA8, u64::MAX);
    put_u32(&mut raw, 0xB4, 8); // inoalignmt
    put_u32(&mut raw, 0xC8, 1); // features2, as written by mkfs
    put_u32(&mut raw, 0xCC, 0x18A); // bad_features2, as written by mkfs
    let mut incompat = xfs_rs::XFS_SB_FEAT_INCOMPAT_FTYPE;
    if geometry.parent_pointers {
        incompat |= xfs_rs::XFS_SB_FEAT_INCOMPAT_PARENT;
    }
    if geometry.bigtime {
        incompat |= xfs_rs::XFS_SB_FEAT_INCOMPAT_BIGTIME;
    }
    if geometry.nrext64 {
        incompat |= xfs_rs::XFS_SB_FEAT_INCOMPAT_NREXT64;
    }
    if geometry.sparse {
        incompat |= xfs_rs::XFS_SB_FEAT_INCOMPAT_SPINODES;
        // Sparse inode chunks are aligned to four inodes.
        put_u32(&mut raw, 0xE4, 4);
    }
    put_u32(&mut raw, 0xD8, incompat);
    let mut ro_compat = 0;
    if geometry.finobt {
        ro_compat |= xfs_rs::XFS_SB_FEAT_RO_COMPAT_FINOBT;
    }
    if geometry.rmapbt {
        ro_compat |= xfs_rs::XFS_SB_FEAT_RO_COMPAT_RMAPBT;
    }
    put_u32(&mut raw, 0xD4, ro_compat);
    put_u64(&mut raw, 0xE8, u64::MAX);

    // Self-check through the production parser before stamping the CRC.
    let superblock = Superblock::parse(&raw)?;
    superblock.validate_feature_support(true)?;
    xfs_rs::crc::recalculate_crc_le(&mut raw, 0xE0).ok_or(FsError::BufferTooSmall)?;
    let written = Superblock::parse(&raw)?;
    written.verify_crc(&raw)?;
    // Every allocation group starts with a copy of the primary superblock.
    // Only the primary is updated after mount (as on Linux), but a fresh
    // filesystem must not have stale or unreadable copies.
    for ag in 0..geometry.ag_count {
        write_exact(device, geometry.ag_byte_offset(ag, 0), &raw)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::RwLock;

    use super::*;

    /// Growable in-memory block device.
    struct MemoryDevice {
        data: RwLock<Vec<u8>>,
    }

    impl MemoryDevice {
        fn new(size: usize) -> Self {
            Self {
                data: RwLock::new(vec![0u8; size]),
            }
        }
    }

    impl BlockDevice for MemoryDevice {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> FsResult<usize> {
            let data = self.data.read().unwrap();
            let offset = usize::try_from(offset).map_err(|_| FsError::InvalidArgument)?;
            if offset >= data.len() {
                return Ok(0);
            }
            let len = buf.len().min(data.len() - offset);
            buf[..len].copy_from_slice(&data[offset..offset + len]);
            Ok(len)
        }

        fn write_at(&self, offset: u64, input: &[u8]) -> FsResult<usize> {
            let mut data = self.data.write().unwrap();
            let offset = usize::try_from(offset).map_err(|_| FsError::InvalidArgument)?;
            let end = offset
                .checked_add(input.len())
                .ok_or(FsError::ArithmeticOverflow)?;
            if end > data.len() {
                return Err(FsError::InvalidBlockAddress);
            }
            data[offset..end].copy_from_slice(input);
            Ok(input.len())
        }

        fn size(&self) -> u64 {
            self.data.read().unwrap().len() as u64
        }

        fn supports_write(&self) -> bool {
            true
        }

        fn flush(&self) -> FsResult<()> {
            Ok(())
        }
    }

    fn formatted_device(size: u64, profile: impl FnOnce(&mut FormatOptions)) -> Arc<MemoryDevice> {
        let device = Arc::new(MemoryDevice::new(size as usize));
        let mut options = FormatOptions::default();
        profile(&mut options);
        format_device(device.clone(), size, &options).unwrap();
        device
    }

    #[test]
    fn bigtime_profile_round_trips() {
        use fs_abstraction::VfsFileSystem;

        let size = 64 * 1024 * 1024;
        let device = formatted_device(size, |options| options.bigtime = true);
        let fs = crate::XfsVfs::read_only(device.clone()).unwrap();
        assert!(fs.superblock().has_bigtime());
        let root = fs.stat(fs.root_inode()).unwrap();
        assert_eq!(root.file_type, fs_abstraction::VfsFileType::Directory);
        drop(fs);

        let fs = crate::XfsVfs::with_options(device, false).unwrap();
        let created = fs
            .create_file(fs.root_inode(), "bigtime.txt", 0o644)
            .unwrap();
        fs.write(created.ino, 0, b"big").unwrap();
        fs.flush_file(created.ino).unwrap();
        fs.shutdown().unwrap();
    }

    #[test]
    fn finobt_profile_round_trips() {
        use fs_abstraction::VfsFileSystem;

        let size = 64 * 1024 * 1024;
        let device = formatted_device(size, |options| options.finobt = true);
        let fs = crate::XfsVfs::read_only(device.clone()).unwrap();
        assert!(fs.superblock().features_ro_compat & xfs_rs::XFS_SB_FEAT_RO_COMPAT_FINOBT != 0);
        assert!(fs.readdir(fs.root_inode()).unwrap().is_empty());
        drop(fs);

        let fs = crate::XfsVfs::with_options(device, false).unwrap();
        for index in 0..4 {
            let created = fs
                .create_file(fs.root_inode(), &format!("finobt-{index}.txt"), 0o644)
                .unwrap();
            fs.write(created.ino, 0, b"x").unwrap();
            fs.flush_file(created.ino).unwrap();
        }
        fs.shutdown().unwrap();
    }

    /// Read AG 0's reverse-map records straight from the formatted device.
    fn rmap_records(device: &MemoryDevice, superblock: &Superblock) -> Vec<xfs_rs::rmap::RmapRec> {
        use crate::io::ClosureBlockReader;

        let data = device.data.read().unwrap();
        let sector = usize::from(superblock.sector_size);
        let agf = AgFreeHeader::parse(&data[sector..sector * 2]).unwrap();
        assert_eq!(agf.rmap_level, 1);
        assert_eq!(agf.rmap_blocks, 1);
        let read_block = |block: u64| {
            let offset = usize::try_from(block).unwrap() * 4096;
            Ok(data[offset..offset + 4096].to_vec())
        };
        let reader = ClosureBlockReader::new(&read_block);
        xfs_rs::rmap::RmapTree::parse(
            &reader,
            0,
            agf.rmap_root,
            0,
            superblock.ag_blocks,
            4096,
            sector,
            superblock.metadata_uuid(),
        )
        .unwrap()
        .records
    }

    #[test]
    fn nrext64_profile_round_trips_and_writes_extents() {
        use fs_abstraction::VfsFileSystem;

        let size = 64 * 1024 * 1024;
        let device = formatted_device(size, |options| options.nrext64 = true);
        {
            // The root inode carries di_flags2 NREXT64 and the wide counters.
            let data = device.data.read().unwrap();
            let inode = &data[INODE_CHUNK_BLOCK as usize * 4096..][..512];
            let flags2 = u64::from_be_bytes(inode[0x78..0x80].try_into().unwrap());
            assert_eq!(flags2 & (1 << 4), 1 << 4);
            assert_eq!(&inode[0x18..0x20], &0u64.to_be_bytes());
            assert_eq!(&inode[0x4C..0x50], &0u32.to_be_bytes());
        }
        let fs = crate::XfsVfs::read_only(device.clone()).unwrap();
        assert!(fs.superblock().features_incompat & xfs_rs::XFS_SB_FEAT_INCOMPAT_NREXT64 != 0);
        let root = fs.stat(fs.root_inode()).unwrap();
        assert_eq!(root.file_type, fs_abstraction::VfsFileType::Directory);
        drop(fs);

        let fs = crate::XfsVfs::with_options(device, false).unwrap();
        let root = fs.root_inode();
        let file = fs.create_file(root, "wide.bin", 0o644).unwrap();
        let data = vec![0x5Au8; 16 * 1024];
        fs.write(file.ino, 0, &data).unwrap();
        fs.flush_file(file.ino).unwrap();
        assert_eq!(fs.stat(file.ino).unwrap().size, data.len() as u64);
        fs.shutdown().unwrap();
    }

    #[test]
    fn sparse_profile_round_trips_and_allocates_inodes() {
        use std::collections::BTreeSet;

        use fs_abstraction::VfsFileSystem;

        let size = 64 * 1024 * 1024;
        let device = formatted_device(size, |options| options.sparse = true);
        let fs = crate::XfsVfs::read_only(device.clone()).unwrap();
        assert!(fs.superblock().has_sparse_inodes());
        assert!(fs.readdir(fs.root_inode()).unwrap().is_empty());
        drop(fs);

        let fs = crate::XfsVfs::with_options(device, false).unwrap();
        let root = fs.root_inode();
        let mut inodes = BTreeSet::new();
        for index in 0..5 {
            let file = fs
                .create_file(root, &format!("sparse-{index}.txt"), 0o644)
                .unwrap();
            assert!(inodes.insert(file.ino), "duplicate inode {}", file.ino);
            fs.write(file.ino, 0, b"x").unwrap();
            fs.flush_file(file.ino).unwrap();
        }
        // The sparse hole (chunk indices 60..63) is never handed out.
        let hole_start = ROOT_INODE + 60;
        for ino in &inodes {
            assert!(
                !(hole_start..hole_start + 4).contains(ino),
                "{ino} is inside the sparse hole"
            );
        }
        fs.shutdown().unwrap();
    }

    #[test]
    fn rmapbt_profile_tracks_allocate_and_free() {
        use fs_abstraction::VfsFileSystem;

        let size = 64 * 1024 * 1024;
        let device = formatted_device(size, |options| options.rmapbt = true);
        let fs = crate::XfsVfs::read_only(device.clone()).unwrap();
        let superblock = fs.superblock().clone();
        assert!(superblock.features_ro_compat & xfs_rs::XFS_SB_FEAT_RO_COMPAT_RMAPBT != 0);
        let initial = rmap_records(&device, &superblock);

        // Metadata is owned, free space is not, and no two records overlap.
        assert!(initial
            .iter()
            .any(|record| record.owner == xfs_rs::XFS_RMAP_OWN_FS));
        assert!(initial
            .iter()
            .any(|record| record.owner == xfs_rs::XFS_RMAP_OWN_INODES));
        assert!(initial
            .iter()
            .any(|record| record.owner == xfs_rs::XFS_RMAP_OWN_LOG));
        let mut sorted = initial.clone();
        sorted.sort_by_key(|record| record.start_block);
        for pair in sorted.windows(2) {
            assert!(pair[0].start_block + pair[0].block_count <= pair[1].start_block);
        }
        drop(fs);

        // Allocate and free blocks through the writer.
        let fs = crate::XfsVfs::with_options(device.clone(), false).unwrap();
        let root = fs.root_inode();
        let file = fs.create_file(root, "rmap.bin", 0o644).unwrap();
        fs.write(file.ino, 0, &[7u8; 8192]).unwrap();
        fs.flush_file(file.ino).unwrap();
        fs.unlink(root, "rmap.bin", file.ino).unwrap();
        fs.shutdown().unwrap();
        drop(fs);

        // Allocation then release restores the metadata records exactly.
        let fs = crate::XfsVfs::read_only(device.clone()).unwrap();
        assert!(fs.readdir(fs.root_inode()).unwrap().is_empty());
        let after = rmap_records(&device, &superblock);
        assert_eq!(after, initial, "after={after:?} initial={initial:?}");
    }

    #[test]
    fn combined_profile_keeps_the_parent_audit_clean() {
        use fs_abstraction::VfsFileSystem;

        let size = 64 * 1024 * 1024;
        let device = formatted_device(size, |options| {
            options.bigtime = true;
            options.finobt = true;
            options.parent_pointers = true;
        });
        let fs = crate::XfsVfs::with_options(device, false).unwrap();
        let root = fs.root_inode();
        let directory = fs.create_directory(root, "dir", 0o755).unwrap();
        let file = fs.create_file(directory.ino, "file.txt", 0o644).unwrap();
        fs.write(file.ino, 0, b"hello").unwrap();
        fs.flush_file(file.ino).unwrap();
        let audit = fs.audit_parent_pointers().unwrap();
        assert!(audit.is_clean(), "{:?}", audit.problems);
        assert_eq!(audit.records_checked, 2);
        fs.shutdown().unwrap();
    }

    #[test]
    fn formats_and_reopens_in_memory() {
        let size = 64 * 1024 * 1024;
        let device = Arc::new(MemoryDevice::new(size));
        let options = FormatOptions::default();
        let report = format_device(device.clone(), size as u64, &options).unwrap();
        assert_eq!(report.ag_count, 4);
        assert_eq!(report.ag_blocks, 4096);
        assert_eq!(report.root_inode, ROOT_INODE);

        // Every AG starts with a copy of the primary superblock.
        let data = device.data.read().unwrap();
        let primary = data[..512].to_vec();
        for ag in 0..report.ag_count {
            let offset = ag as usize * report.ag_blocks as usize * 4096;
            assert_eq!(&data[offset..offset + 512], primary.as_slice(), "AG {ag}");
        }
        drop(data);

        use fs_abstraction::VfsFileSystem;

        let fs = crate::XfsVfs::read_only(device).unwrap();
        let root = fs.stat(fs.root_inode()).unwrap();
        assert_eq!(root.file_type, fs_abstraction::VfsFileType::Directory);
        assert_eq!(root.mode & 0o777, 0o755);
        assert!(fs.readdir(fs.root_inode()).unwrap().is_empty());
    }
}
