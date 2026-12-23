//! Transactional XFS inode allocation using existing INOBT/FINOBT chunks.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use fs_abstraction::{BlockDevice, FsError, FsResult};
use xfs_rs::{
    inode_alloc::{init_free_inode, InodeBtreeRec, SparseInodeBtreeRec, XFS_INODES_PER_CHUNK},
    short_btree::{
        collect_short_btree_checked,
        plan_short_btree,
        required_block_count,
        ShortBtreeKind,
        ShortBtreeSnapshot,
    },
    AgInodeHeader,
    Inode,
    Superblock,
};

use crate::{
    allocator::{BlockAllocator, ExtentOwner, FreeExtent},
    io::{read_exact_at, write_exact_at, ClosureBlockReader},
    transaction::{MetadataKind, WriteBatch},
};

const XFS_SB_FEAT_RO_COMPAT_FINOBT: u32 = 1 << 0;
const NULLAGINO: u32 = u32::MAX;

#[derive(Debug, Clone)]
enum InodeRecord {
    Full(InodeBtreeRec),
    Sparse(SparseInodeBtreeRec),
}

impl InodeRecord {
    fn start_ino(&self) -> u32 {
        match self {
            Self::Full(record) => record.start_ino,
            Self::Sparse(record) => record.start_ino,
        }
    }

    fn free_count(&self) -> u32 {
        match self {
            Self::Full(record) => record.free_count,
            Self::Sparse(record) => u32::from(record.free_count),
        }
    }

    fn physical_inodes(&self) -> u32 {
        match self {
            Self::Full(_) => XFS_INODES_PER_CHUNK,
            Self::Sparse(record) => u32::from(record.inode_count),
        }
    }

    fn first_free_inode(&self) -> Option<u32> {
        match self {
            Self::Full(record) => record.first_free_inode(),
            Self::Sparse(record) => record.first_free_inode(),
        }
    }

    fn allocate(&mut self, index: u32) -> bool {
        match self {
            Self::Full(record) => record.allocate_inode(index),
            Self::Sparse(record) => record.allocate_inode(index),
        }
    }

    fn free(&mut self, index: u32) -> bool {
        match self {
            Self::Full(record) => record.free_inode(index),
            Self::Sparse(record) => record.free_inode(index),
        }
    }

    fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::Full(record) => record.to_bytes().to_vec(),
            Self::Sparse(record) => record.to_bytes().to_vec(),
        }
    }
}

#[derive(Debug)]
struct AgState {
    agi: AgInodeHeader,
    ibt: ShortBtreeSnapshot,
    ibt_records: Vec<InodeRecord>,
    fibt: Option<ShortBtreeSnapshot>,
    fibt_records: Vec<InodeRecord>,
    /// Blocks allocated in this transaction to grow INOBT.
    ibt_extra: Vec<u32>,
    /// Blocks allocated in this transaction to grow FINOBT.
    fibt_extra: Vec<u32>,
    /// Chunk blocks released by chunk removal, returned to free space at
    /// staging time.
    pending_chunk_free: Vec<u32>,
    dirty: bool,
}

/// Allocates and frees inodes, creating inode chunks when the existing ones
/// are full.
pub struct InodeAllocator {
    device: Arc<dyn BlockDevice>,
    sb: Superblock,
    filesystem_size: u64,
    states: BTreeMap<u32, AgState>,
    free_inode_delta: i128,
    inode_count_delta: i128,
    /// `di_next_unlinked` values changed earlier in the same transaction.
    unlinked_next: BTreeMap<(u32, u32), u32>,
}

impl InodeAllocator {
    pub fn new(device: Arc<dyn BlockDevice>, sb: Superblock) -> FsResult<Self> {
        Ok(Self {
            device,
            filesystem_size: sb.size_bytes()?,
            sb,
            states: BTreeMap::new(),
            free_inode_delta: 0,
            inode_count_delta: 0,
            unlinked_next: BTreeMap::new(),
        })
    }

    pub fn free_inode_delta(&self) -> i128 {
        self.free_inode_delta
    }

    pub fn inode_count_delta(&self) -> i128 {
        self.inode_count_delta
    }

    /// Forget transaction-local accounting after the caller has successfully
    /// committed the staged superblock. The unlinked-pointer overlay is also
    /// transaction-local: retaining it would make later AGI walks observe
    /// links that are no longer pending. On failure the owner rebuilds the
    /// allocator from disk instead of calling this method.
    pub fn finish_transaction(&mut self) {
        self.free_inode_delta = 0;
        self.inode_count_delta = 0;
        self.unlinked_next.clear();
    }

    /// Allocate one inode, first reusing a free inode in an existing chunk and
    /// otherwise adding a new inode chunk to the allocation group.
    pub fn allocate_inode(
        &mut self,
        allocator: &mut BlockAllocator,
        is_directory: bool,
    ) -> FsResult<u64> {
        if self.any_free_inode()? {
            return self.allocate_from_existing_chunk(is_directory);
        }
        self.allocate_new_chunk(allocator)?;
        self.allocate_from_existing_chunk(is_directory)
    }

    fn any_free_inode(&mut self) -> FsResult<bool> {
        for ag in 0..self.sb.ag_count {
            let state = self.load_ag(ag)?;
            if state
                .ibt_records
                .iter()
                .any(|record| record.free_count() != 0)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Allocate one inode from an existing chunk.
    fn allocate_from_existing_chunk(&mut self, is_directory: bool) -> FsResult<u64> {
        let ag_inode_count = u64::from(self.sb.ag_blocks) << u32::from(self.sb.inode_per_block_log);
        for ag in 0..self.sb.ag_count {
            let state = self.load_ag(ag)?;
            let source = if state.fibt.is_some() { "fibt" } else { "ibt" };
            let index = if state.fibt.is_some() {
                state
                    .fibt_records
                    .iter()
                    .position(|record| record.free_count() != 0)
            } else {
                state
                    .ibt_records
                    .iter()
                    .position(|record| record.free_count() != 0)
            };
            let Some(index) = index else {
                continue;
            };
            let selected_start = if source == "fibt" {
                state.fibt_records[index].start_ino()
            } else {
                state.ibt_records[index].start_ino()
            };
            let ag_ino = if source == "fibt" {
                state.fibt_records[index].first_free_inode()
            } else {
                state.ibt_records[index].first_free_inode()
            }
            .ok_or(FsError::Corrupted)?;
            // A crafted IBT/FIBT record must not alias an inode number outside
            // the allocation group's inode space.
            if u64::from(selected_start) >= ag_inode_count || u64::from(ag_ino) >= ag_inode_count {
                return Err(FsError::Corrupted);
            }
            let ibt_index = state
                .ibt_records
                .iter()
                .position(|record| record.start_ino() == selected_start)
                .ok_or(FsError::Corrupted)?;
            let in_chunk = ag_ino
                .checked_sub(selected_start)
                .ok_or(FsError::Corrupted)?;
            if !state.ibt_records[ibt_index].allocate(in_chunk) {
                return Err(FsError::Corrupted);
            }
            if let Some(fibt_index) = state
                .fibt_records
                .iter()
                .position(|record| record.start_ino() == selected_start)
            {
                if !state.fibt_records[fibt_index].allocate(in_chunk) {
                    return Err(FsError::Corrupted);
                }
                if state.fibt_records[fibt_index].free_count() == 0 {
                    state.fibt_records.remove(fibt_index);
                }
            }
            // AGI `count` is the number of inodes in inode chunks, not the
            // number in use: allocating from an existing chunk only moves one
            // inode from free to used.
            state.agi.free_inode_count = state
                .agi
                .free_inode_count
                .checked_sub(1)
                .ok_or(FsError::Corrupted)?;
            state.agi.recent_inode = ag_ino;
            if is_directory {
                state.agi.dir_inode = ag_ino;
            }
            state.dirty = true;
            self.free_inode_delta -= 1;
            let shift = u32::from(self.sb.ag_block_log) + u32::from(self.sb.inode_per_block_log);
            return Ok((u64::from(ag) << shift) | u64::from(ag_ino));
        }
        Err(FsError::NoSpace)
    }

    /// Number of inodes stored in one filesystem block.
    fn inodes_per_block(&self) -> FsResult<u32> {
        1u32.checked_shl(u32::from(self.sb.inode_per_block_log))
            .filter(|value| *value != 0)
            .ok_or(FsError::Corrupted)
    }

    /// Number of filesystem blocks covered by one 64-inode chunk.
    fn blocks_per_chunk(&self) -> FsResult<u32> {
        let inodes_per_block = self.inodes_per_block()?;
        if !XFS_INODES_PER_CHUNK.is_multiple_of(inodes_per_block) {
            return Err(FsError::NotSupported);
        }
        Ok(XFS_INODES_PER_CHUNK / inodes_per_block)
    }

    /// Alignment required for a new chunk: at least one chunk, and the
    /// filesystem's inode-cluster alignment when it is larger.
    fn chunk_alignment(&self) -> FsResult<u32> {
        Ok(self.blocks_per_chunk()?.max(self.sb.inode_align))
    }

    /// Add one 64-inode chunk to the first allocation group that has free
    /// space, growing its inode B+trees when the new record does not fit in
    /// the existing leaf.
    fn allocate_new_chunk(&mut self, allocator: &mut BlockAllocator) -> FsResult<()> {
        let blocks = self.blocks_per_chunk()?;
        let alignment = self.chunk_alignment()?;
        let block_size = self.sb.block_size as usize;
        let is_v5 = self.sb.is_v5();
        let sparse = self.sb.has_sparse_inodes();
        for ag in 0..self.sb.ag_count {
            let (ibt_needed, fibt_needed) = {
                let state = self.load_ag(ag)?;
                // An empty tree has no root to grow from.
                if state.ibt.blocks.is_empty() {
                    continue;
                }
                let ibt_required = required_block_count(
                    ShortBtreeKind::Inode,
                    state.ibt_records.len() + 1,
                    block_size,
                    is_v5,
                )?;
                let ibt_needed = ibt_required.saturating_sub(state.ibt.blocks.len());
                let fibt_needed = match &state.fibt {
                    None => 0,
                    Some(snapshot) => {
                        if snapshot.blocks.is_empty() {
                            continue;
                        }
                        let fibt_required = required_block_count(
                            ShortBtreeKind::FreeInode,
                            state.fibt_records.len() + 1,
                            block_size,
                            is_v5,
                        )?;
                        fibt_required.saturating_sub(snapshot.blocks.len())
                    }
                };
                (ibt_needed, fibt_needed)
            };
            let chunk_owner = ExtentOwner::metadata(xfs_rs::XFS_RMAP_OWN_INODES);
            let allocation =
                match allocator.allocate_blocks_aligned_in_ag(ag, blocks, alignment, chunk_owner) {
                    Ok(allocation) => allocation,
                    Err(FsError::NoSpace) => continue,
                    Err(error) => return Err(error),
                };
            let ibt_extra = match Self::allocate_extra_blocks(allocator, ag, ibt_needed) {
                Ok(extra) => extra,
                Err(FsError::NoSpace) => {
                    let _ = allocator.free_blocks(allocation, chunk_owner);
                    continue;
                }
                Err(error) => {
                    let _ = allocator.free_blocks(allocation, chunk_owner);
                    return Err(error);
                }
            };
            let fibt_extra = match Self::allocate_extra_blocks(allocator, ag, fibt_needed) {
                Ok(extra) => extra,
                Err(error) => {
                    Self::release_blocks(allocator, allocation, &ibt_extra);
                    if matches!(error, FsError::NoSpace) {
                        continue;
                    }
                    return Err(error);
                }
            };
            let start_block = allocation.ag_block;
            self.initialize_inode_chunk(ag, start_block)?;
            let ag_ino = start_block
                .checked_shl(u32::from(self.sb.inode_per_block_log))
                .ok_or(FsError::ArithmeticOverflow)?;
            self.register_new_chunk(ag, ag_ino, sparse, ibt_extra, fibt_extra)?;
            return Ok(());
        }
        Err(FsError::NoSpace)
    }

    /// Allocate `count` single blocks for a B+tree in one AG, releasing the
    /// partial allocation if one fails.
    fn allocate_extra_blocks(
        allocator: &mut BlockAllocator,
        ag: u32,
        count: usize,
    ) -> FsResult<Vec<u32>> {
        let mut blocks = Vec::with_capacity(count);
        let owner = ExtentOwner::metadata(xfs_rs::XFS_RMAP_OWN_INOBT);
        for _ in 0..count {
            match allocator.allocate_blocks_aligned_in_ag(ag, 1, 1, owner) {
                Ok(extent) => blocks.push(extent.ag_block),
                Err(error) => {
                    for block in blocks.drain(..) {
                        let _ = allocator.free_blocks(
                            FreeExtent {
                                ag_num: ag,
                                ag_block: block,
                                block_count: 1,
                            },
                            owner,
                        );
                    }
                    return Err(error);
                }
            }
        }
        Ok(blocks)
    }

    fn release_blocks(allocator: &mut BlockAllocator, chunk: FreeExtent, extras: &[u32]) {
        for &block in extras {
            let _ = allocator.free_blocks(
                FreeExtent {
                    ag_num: chunk.ag_num,
                    ag_block: block,
                    block_count: 1,
                },
                ExtentOwner::metadata(xfs_rs::XFS_RMAP_OWN_INOBT),
            );
        }
        let _ = allocator.free_blocks(chunk, ExtentOwner::metadata(xfs_rs::XFS_RMAP_OWN_INODES));
    }

    /// Link an already-initialized chunk into the AGI and the inode B+trees.
    fn register_new_chunk(
        &mut self,
        ag: u32,
        ag_ino: u32,
        sparse: bool,
        ibt_extra: Vec<u32>,
        fibt_extra: Vec<u32>,
    ) -> FsResult<()> {
        let state = self.load_ag(ag)?;
        state.ibt_extra.extend(ibt_extra);
        state.fibt_extra.extend(fibt_extra);
        let record = Self::new_chunk_record(ag_ino, sparse)?;
        let position = state
            .ibt_records
            .partition_point(|record| record.start_ino() < ag_ino);
        state.ibt_records.insert(position, record.clone());
        if state.fibt.is_some() {
            let position = state
                .fibt_records
                .partition_point(|record| record.start_ino() < ag_ino);
            state.fibt_records.insert(position, record);
        }
        state.agi.inode_count = state
            .agi
            .inode_count
            .checked_add(XFS_INODES_PER_CHUNK)
            .ok_or(FsError::ArithmeticOverflow)?;
        state.agi.free_inode_count = state
            .agi
            .free_inode_count
            .checked_add(XFS_INODES_PER_CHUNK)
            .ok_or(FsError::ArithmeticOverflow)?;
        state.agi.recent_inode = ag_ino;
        state.dirty = true;
        self.free_inode_delta += i128::from(XFS_INODES_PER_CHUNK);
        self.inode_count_delta += i128::from(XFS_INODES_PER_CHUNK);
        Ok(())
    }

    fn new_chunk_record(ag_ino: u32, sparse: bool) -> FsResult<InodeRecord> {
        if sparse {
            let record = SparseInodeBtreeRec {
                start_ino: ag_ino,
                holemask: 0,
                inode_count: XFS_INODES_PER_CHUNK as u8,
                free_count: XFS_INODES_PER_CHUNK as u8,
                free_bitmap: u64::MAX,
            };
            record.validate()?;
            Ok(InodeRecord::Sparse(record))
        } else {
            Ok(InodeRecord::Full(InodeBtreeRec {
                start_ino: ag_ino,
                free_count: XFS_INODES_PER_CHUNK,
                free_bitmap: u64::MAX,
            }))
        }
    }

    /// Write initialized inode images for one freshly allocated chunk.
    ///
    /// The images are written and flushed before the transaction that links
    /// them into the INOBT commits. Until that commit the blocks are still
    /// free, so a crash can only leave inode bytes in free space (overwritten
    /// later); after the commit the flushed images are already durable. This
    /// keeps a whole chunk out of the 32 KiB log record.
    fn initialize_inode_chunk(&self, ag: u32, start_block: u32) -> FsResult<()> {
        let inodes_per_block = self.inodes_per_block()?;
        let blocks = self.blocks_per_chunk()?;
        let inode_size = self.sb.inode_size as usize;
        let block_size = self.sb.block_size as usize;
        let shift = u32::from(self.sb.ag_block_log) + u32::from(self.sb.inode_per_block_log);
        if shift >= 64 {
            return Err(FsError::Corrupted);
        }
        for block_index in 0..blocks {
            let ag_block = start_block
                .checked_add(block_index)
                .ok_or(FsError::ArithmeticOverflow)?;
            let absolute = u64::from(ag)
                .checked_mul(u64::from(self.sb.ag_blocks))
                .and_then(|value| value.checked_add(u64::from(ag_block)))
                .ok_or(FsError::ArithmeticOverflow)?;
            let offset = absolute
                .checked_mul(u64::from(self.sb.block_size))
                .ok_or(FsError::ArithmeticOverflow)?;
            let mut raw = vec![0u8; block_size];
            for slot in 0..inodes_per_block {
                let ag_ino = ag_block
                    .checked_shl(u32::from(self.sb.inode_per_block_log))
                    .and_then(|value| value.checked_add(slot))
                    .ok_or(FsError::ArithmeticOverflow)?;
                let ino = (u64::from(ag) << shift) | u64::from(ag_ino);
                let start = usize::try_from(slot)
                    .ok()
                    .and_then(|slot| slot.checked_mul(inode_size))
                    .ok_or(FsError::ArithmeticOverflow)?;
                let end = start
                    .checked_add(inode_size)
                    .ok_or(FsError::ArithmeticOverflow)?;
                let target = raw.get_mut(start..end).ok_or(FsError::BufferTooSmall)?;
                init_free_inode(target, self.sb.is_v5(), ino, self.sb.metadata_uuid())?;
            }
            write_exact_at(self.device.as_ref(), offset, &raw, self.filesystem_size)?;
        }
        self.device.flush().map_err(|_| FsError::DiskError)
    }

    /// Mark an inode free in its existing chunk.
    ///
    /// A chunk whose every physical inode is free is removed from
    /// INOBT/FINOBT, its AGI/superblock counters are decremented, and its
    /// blocks are queued for release to the allocator at staging time.
    pub fn free_inode(&mut self, ino: u64) -> FsResult<()> {
        let ag_blocks = self.sb.ag_blocks;
        let inode_per_block_log = self.sb.inode_per_block_log;
        let shift = u32::from(self.sb.ag_block_log) + u32::from(self.sb.inode_per_block_log);
        let ag = (ino >> shift) as u32;
        let ag_ino = (ino & ((1u64 << shift) - 1)) as u32;
        if ag >= self.sb.ag_count {
            return Err(FsError::InodeNotFound);
        }
        let state = self.load_ag(ag)?;
        let index = state
            .ibt_records
            .iter()
            .position(|record| {
                u64::from(ag_ino) >= u64::from(record.start_ino())
                    && u64::from(ag_ino) < u64::from(record.start_ino()) + 64
            })
            .ok_or(FsError::InodeNotFound)?;
        let in_chunk = ag_ino - state.ibt_records[index].start_ino();
        if !state.ibt_records[index].free(in_chunk) {
            return Err(FsError::AlreadyExists);
        }
        if let Some(fibt_index) = state
            .fibt_records
            .iter()
            .position(|record| record.start_ino() == state.ibt_records[index].start_ino())
        {
            if !state.fibt_records[fibt_index].free(in_chunk) {
                return Err(FsError::Corrupted);
            }
        } else if state.fibt.is_some() {
            let mut record = state.ibt_records[index].clone();
            // The IBT record already has the bit set; insert it as-is.
            record.free(in_chunk);
            let insert_at = state
                .fibt_records
                .iter()
                .position(|record| record.start_ino() > ag_ino)
                .unwrap_or(state.fibt_records.len());
            state.fibt_records.insert(insert_at, record);
        }
        state.agi.free_inode_count = state
            .agi
            .free_inode_count
            .checked_add(1)
            .ok_or(FsError::Corrupted)?;
        state.dirty = true;

        let mut released_free = 0i128;
        let mut released_count = 0i128;
        let physical = state.ibt_records[index].physical_inodes();
        if state.ibt_records[index].free_count() == physical {
            let start_ino = state.ibt_records[index].start_ino();
            let holemask = match &state.ibt_records[index] {
                InodeRecord::Full(_) => 0,
                InodeRecord::Sparse(record) => record.holemask,
            };
            let blocks = Self::chunk_blocks(
                ag_blocks,
                inode_per_block_log,
                start_ino,
                physical,
                holemask,
            )?;
            state.ibt_records.remove(index);
            if let Some(fibt_index) = state
                .fibt_records
                .iter()
                .position(|record| record.start_ino() == start_ino)
            {
                state.fibt_records.remove(fibt_index);
            }
            state.agi.inode_count = state
                .agi
                .inode_count
                .checked_sub(physical)
                .ok_or(FsError::Corrupted)?;
            state.agi.free_inode_count = state
                .agi
                .free_inode_count
                .checked_sub(physical)
                .ok_or(FsError::Corrupted)?;
            let chunk_end = start_ino.saturating_add(XFS_INODES_PER_CHUNK);
            if (start_ino..chunk_end).contains(&state.agi.recent_inode) {
                state.agi.recent_inode = NULLAGINO;
            }
            if (start_ino..chunk_end).contains(&state.agi.dir_inode) {
                state.agi.dir_inode = NULLAGINO;
            }
            state.pending_chunk_free.extend(blocks);
            released_free = -i128::from(physical);
            released_count = -i128::from(physical);
        }
        self.free_inode_delta += 1 + released_free;
        self.inode_count_delta += released_count;
        Ok(())
    }

    /// AG-relative blocks that hold at least one physical inode of a chunk.
    ///
    /// A sparse chunk's holes describe absent inodes, so a block is allocated
    /// only when one of its inodes is not a hole.
    fn chunk_blocks(
        ag_blocks: u32,
        inode_per_block_log: u8,
        start_ino: u32,
        physical: u32,
        holemask: u16,
    ) -> FsResult<Vec<u32>> {
        let inodes_per_block = 1u32
            .checked_shl(u32::from(inode_per_block_log))
            .filter(|value| *value != 0)
            .ok_or(FsError::Corrupted)?;
        if !XFS_INODES_PER_CHUNK.is_multiple_of(inodes_per_block) || physical > XFS_INODES_PER_CHUNK
        {
            return Err(FsError::Corrupted);
        }
        let blocks_per_chunk = XFS_INODES_PER_CHUNK / inodes_per_block;
        let start_block = start_ino >> inode_per_block_log;
        if u64::from(start_block) + u64::from(blocks_per_chunk) > u64::from(ag_blocks) {
            return Err(FsError::Corrupted);
        }
        let mut blocks = Vec::new();
        for block_index in 0..blocks_per_chunk {
            let first = block_index * inodes_per_block;
            let present = holemask == 0
                || (0..inodes_per_block).any(|slot| {
                    let inode_index = first + slot;
                    holemask & (1u16 << (inode_index / 4)) == 0
                });
            if present {
                blocks.push(
                    start_block
                        .checked_add(block_index)
                        .ok_or(FsError::ArithmeticOverflow)?,
                );
            }
        }
        Ok(blocks)
    }

    /// Insert an AG-relative inode at the head of its AGI unlinked bucket.
    ///
    /// Returns the previous bucket head, which the caller must store in the
    /// inode's `di_next_unlinked` field. The complete chain is checked for
    /// duplicates, cycles and out-of-range inode numbers before mutation.
    pub fn insert_unlinked_inode(&mut self, ag: u32, ag_ino: u32) -> FsResult<u32> {
        let bucket = self.unlinked_bucket(ag, ag_ino)?;
        let head = self.load_ag(ag)?.agi.unlinked[bucket];
        let chain = self.unlinked_chain(ag, head)?;
        if chain.contains(&ag_ino) {
            return Err(FsError::AlreadyExists);
        }

        let state = self.load_ag(ag)?;
        state.agi.unlinked[bucket] = ag_ino;
        state.dirty = true;
        self.unlinked_next.insert((ag, ag_ino), head);
        Ok(head)
    }

    /// Remove an AG-relative inode from its AGI unlinked bucket.
    ///
    /// Returns `(predecessor, successor)`. If `predecessor` is `Some`, the
    /// caller must update that inode's `di_next_unlinked` to `successor` and
    /// stage it in the same transaction. The removed inode's own next pointer
    /// must be reset to `NULLAGINO` by the caller.
    pub fn remove_unlinked_inode(&mut self, ag: u32, ag_ino: u32) -> FsResult<(Option<u32>, u32)> {
        let bucket = self.unlinked_bucket(ag, ag_ino)?;
        let head = self.load_ag(ag)?.agi.unlinked[bucket];
        let chain = self.unlinked_chain(ag, head)?;
        let position = chain
            .iter()
            .position(|candidate| *candidate == ag_ino)
            .ok_or(FsError::NotFound)?;
        let successor = chain.get(position + 1).copied().unwrap_or(NULLAGINO);
        let predecessor = position.checked_sub(1).map(|index| chain[index]);

        if let Some(predecessor) = predecessor {
            self.unlinked_next.insert((ag, predecessor), successor);
        }
        self.unlinked_next.insert((ag, ag_ino), NULLAGINO);
        let state = self.load_ag(ag)?;
        if predecessor.is_none() {
            state.agi.unlinked[bucket] = successor;
        }
        state.dirty = true;
        Ok((predecessor, successor))
    }

    fn unlinked_bucket(&self, ag: u32, ag_ino: u32) -> FsResult<usize> {
        if ag >= self.sb.ag_count {
            return Err(FsError::InvalidArgument);
        }
        let shift = u32::from(self.sb.ag_block_log) + u32::from(self.sb.inode_per_block_log);
        if shift >= 32 {
            return Err(FsError::Corrupted);
        }
        if ag_ino == NULLAGINO || u64::from(ag_ino) >= (1u64 << shift) {
            return Err(FsError::InvalidArgument);
        }
        // Kernel and xfsprogs both hash the AG-relative inode number itself,
        // not its containing inode block: `agino % XFS_AGI_UNLINKED_BUCKETS`.
        Ok((ag_ino % 64) as usize)
    }

    fn unlinked_chain(&self, ag: u32, head: u32) -> FsResult<Vec<u32>> {
        let shift = u32::from(self.sb.ag_block_log) + u32::from(self.sb.inode_per_block_log);
        if shift >= 32 {
            return Err(FsError::Corrupted);
        }
        let capacity = 1u64 << shift;
        if head == NULLAGINO {
            return Ok(Vec::new());
        }
        let expected_bucket = self.unlinked_bucket(ag, head)?;
        let mut chain = Vec::new();
        let mut seen = BTreeSet::new();
        let mut current = head;
        while current != NULLAGINO {
            if self.unlinked_bucket(ag, current)? != expected_bucket {
                return Err(FsError::Corrupted);
            }
            if !seen.insert(current) || seen.len() as u64 > capacity {
                return Err(FsError::Corrupted);
            }
            chain.push(current);
            current = match self.unlinked_next.get(&(ag, current)) {
                Some(next) => *next,
                None => self.read_unlinked_next(ag, current)?,
            };
        }
        Ok(chain)
    }

    fn read_unlinked_next(&self, ag: u32, ag_ino: u32) -> FsResult<u32> {
        let shift = u32::from(self.sb.ag_block_log) + u32::from(self.sb.inode_per_block_log);
        if shift >= 32 || self.sb.inode_per_block_log >= 32 {
            return Err(FsError::Corrupted);
        }
        let inodes_per_block = 1u64 << self.sb.inode_per_block_log;
        let block_in_ag = u64::from(ag_ino) >> self.sb.inode_per_block_log;
        let inode_in_block = u64::from(ag_ino) & (inodes_per_block - 1);
        let block = (u64::from(ag))
            .checked_mul(u64::from(self.sb.ag_blocks))
            .and_then(|value| value.checked_add(block_in_ag))
            .ok_or(FsError::ArithmeticOverflow)?;
        if block >= self.sb.total_blocks {
            return Err(FsError::InodeNotFound);
        }
        let inode_size = self.sb.inode_size as usize;
        let offset = block
            .checked_mul(u64::from(self.sb.block_size))
            .and_then(|value| {
                inode_in_block
                    .checked_mul(inode_size as u64)
                    .and_then(|inode_offset| value.checked_add(inode_offset))
            })
            .ok_or(FsError::ArithmeticOverflow)?;
        let mut raw = vec![0u8; inode_size];
        read_exact_at(self.device.as_ref(), offset, &mut raw, self.filesystem_size)?;
        let inode = Inode::parse_with_features(&raw, inode_size, self.sb.features_incompat)?;
        if self.sb.is_v5() {
            inode.verify_crc(&raw, inode_size)?;
        }
        Ok(inode.core.next_unlinked)
    }

    /// Stage rebuilt INOBT/FINOBT blocks and AGI sectors.
    ///
    /// Tree blocks that the new shape no longer uses are returned to
    /// `allocator`, so a shrinking inode B+tree does not leak them.
    pub fn stage(
        &mut self,
        batch: &mut WriteBatch,
        allocator: &mut BlockAllocator,
    ) -> FsResult<()> {
        let sb = self.sb.clone();
        let device = self.device.clone();
        let filesystem_size = self.filesystem_size;
        for (&ag, state) in self.states.iter_mut().filter(|(_, state)| state.dirty) {
            // Removed chunks are released before the free-space trees are
            // rebuilt by the block allocator in the same transaction.
            let pending = std::mem::take(&mut state.pending_chunk_free);
            for block in pending {
                allocator.free_blocks(
                    FreeExtent {
                        ag_num: ag,
                        ag_block: block,
                        block_count: 1,
                    },
                    ExtentOwner::metadata(xfs_rs::XFS_RMAP_OWN_INODES),
                )?;
            }
            let ibt_records: Vec<Vec<u8>> = state
                .ibt_records
                .iter()
                .map(InodeRecord::to_bytes)
                .collect();
            let ibt_plan = Self::plan_inode_tree(
                &sb,
                state,
                ShortBtreeKind::Inode,
                &ibt_records,
                state.agi.inode_root,
                ag,
            )?;
            let fibt_records: Vec<Vec<u8>> = state
                .fibt_records
                .iter()
                .map(InodeRecord::to_bytes)
                .collect();
            let fibt_plan = if state.fibt.is_some() {
                Some(Self::plan_inode_tree(
                    &sb,
                    state,
                    ShortBtreeKind::FreeInode,
                    &fibt_records,
                    state.agi.free_inode_root,
                    ag,
                )?)
            } else {
                None
            };

            Self::release_surplus(
                allocator,
                ag,
                &state.ibt.blocks,
                &state.ibt_extra,
                &ibt_plan.blocks,
            )?;
            if let Some(plan) = &fibt_plan {
                Self::release_surplus(
                    allocator,
                    ag,
                    state
                        .fibt
                        .as_ref()
                        .map(|snapshot| snapshot.blocks.as_slice())
                        .unwrap_or(&[]),
                    &state.fibt_extra,
                    &plan.blocks,
                )?;
            }

            // Keep the persistent snapshot in sync with the blocks just
            // planned: otherwise a later transaction replans from the old
            // shape and either reuses or leaks the grown tree blocks.
            state.ibt.records = ibt_records;
            state.ibt.blocks = ibt_plan.blocks.clone();
            state.ibt.root_level = ibt_plan.root_level;
            state.ibt_extra.clear();
            if let (Some(snapshot), Some(plan)) = (&mut state.fibt, &fibt_plan) {
                snapshot.records = fibt_records;
                snapshot.blocks = plan.blocks.clone();
                snapshot.root_level = plan.root_level;
            }
            state.fibt_extra.clear();

            state.agi.inode_level = u32::from(ibt_plan.root_level) + 1;
            if let Some(plan) = &fibt_plan {
                state.agi.free_inode_level = u32::from(plan.root_level) + 1;
            }
            if sb.is_v5() && (sb.features_ro_compat & (1 << 3)) != 0 {
                state.agi.inode_btree_blocks = ibt_plan.blocks.len() as u32;
                state.agi.free_inode_btree_blocks = fibt_plan
                    .as_ref()
                    .map_or(0, |plan| plan.blocks.len() as u32);
            }
            state.dirty = false;

            let offset = Self::ag_header_offset(&sb, ag, 2)?;
            let mut sector = vec![0u8; sb.sector_size as usize];
            read_exact_at(device.as_ref(), offset, &mut sector, filesystem_size)?;
            let raw = state.agi.apply_to_sector(&sector, sb.is_v5())?;
            batch.stage(
                device.as_ref(),
                offset,
                raw,
                MetadataKind::Agi,
                filesystem_size,
            )?;
            for plan in std::iter::once(ibt_plan).chain(fibt_plan) {
                for (block, buffer) in plan.blocks.into_iter().zip(plan.buffers) {
                    let absolute = (ag as u64)
                        .checked_mul(sb.ag_blocks as u64)
                        .and_then(|value| value.checked_add(block as u64))
                        .ok_or(FsError::ArithmeticOverflow)?;
                    let offset = absolute
                        .checked_mul(sb.block_size as u64)
                        .ok_or(FsError::ArithmeticOverflow)?;
                    batch.stage(
                        device.as_ref(),
                        offset,
                        buffer,
                        MetadataKind::Btree,
                        filesystem_size,
                    )?;
                }
            }
        }
        Ok(())
    }

    /// Return tree blocks that were allocated before but are absent from the
    /// new plan to the free-space allocator.
    fn release_surplus(
        allocator: &mut BlockAllocator,
        ag: u32,
        existing: &[u32],
        extra: &[u32],
        planned: &[u32],
    ) -> FsResult<()> {
        for &block in existing.iter().chain(extra) {
            if planned.contains(&block) {
                continue;
            }
            allocator.free_blocks(
                FreeExtent {
                    ag_num: ag,
                    ag_block: block,
                    block_count: 1,
                },
                ExtentOwner::metadata(xfs_rs::XFS_RMAP_OWN_INOBT),
            )?;
        }
        Ok(())
    }

    fn plan_inode_tree(
        sb: &Superblock,
        state: &AgState,
        kind: ShortBtreeKind,
        records: &[Vec<u8>],
        root: u32,
        ag: u32,
    ) -> FsResult<xfs_rs::ShortBtreeBuildPlan> {
        let (existing, extra) = match kind {
            ShortBtreeKind::Inode => (&state.ibt.blocks, &state.ibt_extra),
            ShortBtreeKind::FreeInode => (
                state
                    .fibt
                    .as_ref()
                    .map(|snapshot| &snapshot.blocks)
                    .ok_or(FsError::Corrupted)?,
                &state.fibt_extra,
            ),
            _ => return Err(FsError::InvalidArgument),
        };
        let required =
            required_block_count(kind, records.len(), sb.block_size as usize, sb.is_v5())?;
        if required > existing.len() + extra.len() {
            return Err(FsError::Corrupted);
        }
        plan_short_btree(
            kind,
            records,
            existing,
            extra,
            root,
            ag,
            sb.ag_blocks,
            sb.metadata_uuid(),
            sb.block_size as usize,
            u32::from(sb.sector_size),
            sb.is_v5(),
            0,
        )
    }

    fn load_ag(&mut self, ag: u32) -> FsResult<&mut AgState> {
        if !self.states.contains_key(&ag) {
            let offset = Self::ag_header_offset(&self.sb, ag, 2)?;
            let mut raw = vec![0u8; self.sb.sector_size as usize];
            read_exact_at(self.device.as_ref(), offset, &mut raw, self.filesystem_size)?;
            let agi = AgInodeHeader::parse_checked(
                &raw,
                self.sb.is_v5(),
                ag,
                self.sb.is_v5().then_some(self.sb.metadata_uuid()),
            )?;
            if agi.seq_number != ag {
                return Err(FsError::Corrupted);
            }
            let sparse = self.sb.has_sparse_inodes();
            let read_block = |block| self.read_block(block);
            let reader = ClosureBlockReader::new(&read_block);
            let ibt = collect_short_btree_checked(
                ShortBtreeKind::Inode,
                agi.inode_root,
                agi.inode_level.checked_sub(1).ok_or(FsError::Corrupted)? as u16,
                self.sb.block_size as usize,
                self.sb.is_v5(),
                ag,
                self.sb.ag_blocks,
                u32::from(self.sb.sector_size),
                &reader,
                self.sb.is_v5().then_some(self.sb.metadata_uuid()),
            )?;
            let ibt_records = Self::parse_records(&ibt.records, sparse)?;
            let has_finobt = self.sb.features_ro_compat & XFS_SB_FEAT_RO_COMPAT_FINOBT != 0;
            let (fibt, fibt_records) = if has_finobt {
                if agi.free_inode_root == 0 {
                    return Err(FsError::Corrupted);
                }
                let snapshot = collect_short_btree_checked(
                    ShortBtreeKind::FreeInode,
                    agi.free_inode_root,
                    agi.free_inode_level
                        .checked_sub(1)
                        .ok_or(FsError::Corrupted)? as u16,
                    self.sb.block_size as usize,
                    self.sb.is_v5(),
                    ag,
                    self.sb.ag_blocks,
                    u32::from(self.sb.sector_size),
                    &reader,
                    self.sb.is_v5().then_some(self.sb.metadata_uuid()),
                )?;
                let records = Self::parse_records(&snapshot.records, sparse)?;
                (Some(snapshot), records)
            } else {
                (None, Vec::new())
            };
            // The AGI counters must describe exactly the chunks in the
            // inode B+trees; a mismatch means the metadata is corrupt and
            // mutating it would compound the error.
            let physical: u64 = ibt_records
                .iter()
                .map(|record| u64::from(record.physical_inodes()))
                .sum();
            let free: u64 = ibt_records
                .iter()
                .map(|record| u64::from(record.free_count()))
                .sum();
            if physical != u64::from(agi.inode_count) || free != u64::from(agi.free_inode_count) {
                return Err(FsError::Corrupted);
            }
            if fibt.is_some() {
                let fibt_free: u64 = fibt_records
                    .iter()
                    .map(|record| u64::from(record.free_count()))
                    .sum();
                if fibt_free != u64::from(agi.free_inode_count) {
                    return Err(FsError::Corrupted);
                }
                for record in &fibt_records {
                    let matching = ibt_records
                        .iter()
                        .find(|candidate| candidate.start_ino() == record.start_ino())
                        .ok_or(FsError::Corrupted)?;
                    if matching.free_count() != record.free_count() {
                        return Err(FsError::Corrupted);
                    }
                }
            }
            self.states.insert(
                ag,
                AgState {
                    agi,
                    ibt,
                    ibt_records,
                    fibt,
                    fibt_records,
                    ibt_extra: Vec::new(),
                    fibt_extra: Vec::new(),
                    pending_chunk_free: Vec::new(),
                    dirty: false,
                },
            );
        }
        Ok(self.states.get_mut(&ag).expect("state was inserted"))
    }

    fn parse_records(raw: &[Vec<u8>], sparse: bool) -> FsResult<Vec<InodeRecord>> {
        raw.iter()
            .map(|bytes| {
                if sparse {
                    SparseInodeBtreeRec::parse(bytes).map(InodeRecord::Sparse)
                } else {
                    InodeBtreeRec::parse(bytes).map(InodeRecord::Full)
                }
            })
            .collect()
    }

    fn read_block(&self, block: u64) -> FsResult<Vec<u8>> {
        let offset = block
            .checked_mul(self.sb.block_size as u64)
            .ok_or(FsError::ArithmeticOverflow)?;
        let mut raw = vec![0u8; self.sb.block_size as usize];
        read_exact_at(self.device.as_ref(), offset, &mut raw, self.filesystem_size)?;
        Ok(raw)
    }

    fn ag_header_offset(sb: &Superblock, ag: u32, sector: u64) -> FsResult<u64> {
        let ag_offset = (ag as u64)
            .checked_mul(sb.ag_blocks as u64)
            .and_then(|value| value.checked_mul(sb.block_size as u64))
            .ok_or(FsError::ArithmeticOverflow)?;
        ag_offset
            .checked_add(sector.saturating_mul(sb.sector_size as u64))
            .ok_or(FsError::ArithmeticOverflow)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct NoIoDevice;

    impl BlockDevice for NoIoDevice {
        fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> FsResult<usize> {
            Err(FsError::InvalidBlockAddress)
        }

        fn write_at(&self, _offset: u64, _input: &[u8]) -> FsResult<usize> {
            Err(FsError::ReadOnly)
        }

        fn size(&self) -> u64 {
            0
        }
    }

    struct MemoryDevice {
        data: std::sync::Mutex<Vec<u8>>,
    }

    impl MemoryDevice {
        fn new(size: usize) -> Arc<Self> {
            Arc::new(Self {
                data: std::sync::Mutex::new(vec![0u8; size]),
            })
        }

        fn read(&self, offset: usize, len: usize) -> Vec<u8> {
            self.data.lock().unwrap()[offset..offset + len].to_vec()
        }
    }

    impl BlockDevice for MemoryDevice {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> FsResult<usize> {
            let data = self.data.lock().unwrap();
            let offset = usize::try_from(offset).map_err(|_| FsError::InvalidArgument)?;
            let len = buf.len().min(data.len().saturating_sub(offset));
            buf[..len].copy_from_slice(&data[offset..offset + len]);
            Ok(len)
        }

        fn write_at(&self, offset: u64, input: &[u8]) -> FsResult<usize> {
            let mut data = self.data.lock().unwrap();
            let offset = usize::try_from(offset).map_err(|_| FsError::InvalidArgument)?;
            data[offset..offset + input.len()].copy_from_slice(input);
            Ok(input.len())
        }

        fn size(&self) -> u64 {
            self.data.lock().unwrap().len() as u64
        }
    }

    fn test_superblock() -> Superblock {
        let mut raw = vec![0u8; xfs_rs::XFS_SB_SIZE_V4];
        raw[0..4].copy_from_slice(&xfs_rs::XFS_SB_MAGIC.to_be_bytes());
        raw[4..8].copy_from_slice(&4096u32.to_be_bytes());
        raw[8..16].copy_from_slice(&1024u64.to_be_bytes());
        raw[0x54..0x58].copy_from_slice(&1024u32.to_be_bytes());
        raw[0x58..0x5C].copy_from_slice(&1u32.to_be_bytes());
        raw[0x64..0x66].copy_from_slice(&4u16.to_be_bytes());
        raw[0x66..0x68].copy_from_slice(&512u16.to_be_bytes());
        raw[0x68..0x6A].copy_from_slice(&256u16.to_be_bytes());
        raw[0x6A..0x6C].copy_from_slice(&16u16.to_be_bytes());
        raw[0x78] = 12;
        raw[0x79] = 9;
        raw[0x7A] = 8;
        raw[0x7B] = 4;
        raw[0x7C] = 10;
        Superblock::parse(&raw).unwrap()
    }

    fn test_agi() -> AgInodeHeader {
        let mut raw = vec![0u8; 512];
        raw[0..4].copy_from_slice(&xfs_rs::XFS_AGI_MAGIC.to_be_bytes());
        raw[4..8].copy_from_slice(&1u32.to_be_bytes());
        let mut agi = AgInodeHeader::parse(&raw).unwrap();
        agi.unlinked.fill(NULLAGINO);
        agi
    }

    fn allocator_with_empty_ag() -> InodeAllocator {
        let mut allocator = InodeAllocator::new(Arc::new(NoIoDevice), test_superblock()).unwrap();
        allocator.states.insert(
            0,
            AgState {
                agi: test_agi(),
                ibt: ShortBtreeSnapshot {
                    records: Vec::new(),
                    blocks: Vec::new(),
                    root_level: 0,
                },
                ibt_records: Vec::new(),
                fibt: None,
                fibt_records: Vec::new(),
                ibt_extra: Vec::new(),
                fibt_extra: Vec::new(),
                pending_chunk_free: Vec::new(),
                dirty: false,
            },
        );
        allocator
    }

    #[test]
    fn unlinked_insert_and_remove_preserve_bucket_order() {
        let mut allocator = allocator_with_empty_ag();
        assert_eq!(allocator.insert_unlinked_inode(0, 128).unwrap(), NULLAGINO);
        assert_eq!(allocator.insert_unlinked_inode(0, 192).unwrap(), 128);
        assert!(matches!(
            allocator.insert_unlinked_inode(0, 128),
            Err(FsError::AlreadyExists)
        ));

        assert_eq!(
            allocator.remove_unlinked_inode(0, 128).unwrap(),
            (Some(192), NULLAGINO)
        );
        // Simulate the writer staging the predecessor's updated next pointer.
        allocator.unlinked_next.insert((0, 192), NULLAGINO);
        assert_eq!(
            allocator.remove_unlinked_inode(0, 192).unwrap(),
            (None, NULLAGINO)
        );
        assert_eq!(allocator.states[&0].agi.unlinked[0], NULLAGINO);
    }

    #[test]
    fn allocating_from_an_existing_chunk_only_changes_the_free_counts() {
        let mut allocator = allocator_with_empty_ag();
        {
            let state = allocator.states.get_mut(&0).unwrap();
            state.ibt_records.push(InodeRecord::Full(InodeBtreeRec {
                start_ino: 64,
                free_count: 64,
                free_bitmap: u64::MAX,
            }));
            // AGI count is the number of inodes that exist in chunks, not the
            // number in use.
            state.agi.inode_count = 64;
            state.agi.free_inode_count = 64;
        }

        let mut blocks = BlockAllocator::new(Arc::new(NoIoDevice), test_superblock()).unwrap();
        let ino = allocator.allocate_inode(&mut blocks, false).unwrap();
        assert_eq!(ino, 64);
        {
            let state = &allocator.states[&0];
            assert_eq!(state.agi.inode_count, 64);
            assert_eq!(state.agi.free_inode_count, 63);
        }
        assert_eq!(allocator.free_inode_delta(), -1);
        assert_eq!(allocator.inode_count_delta(), 0);

        allocator.free_inode(ino).unwrap();
        {
            let state = &allocator.states[&0];
            // The chunk had no inode in use any more, so it is removed.
            assert!(state.ibt_records.is_empty());
            assert_eq!(state.agi.inode_count, 0);
            assert_eq!(state.agi.free_inode_count, 0);
            // 64-inode chunk at agino 64: blocks 4..8 of a 16-inode block AG.
            assert_eq!(state.pending_chunk_free, vec![4, 5, 6, 7]);
        }
        assert_eq!(allocator.free_inode_delta(), -64);
        assert_eq!(allocator.inode_count_delta(), -64);
    }

    #[test]
    fn removing_a_chunk_returns_its_blocks_to_free_space() {
        let device = MemoryDevice::new(1 << 20);
        let sb = test_superblock();
        let mut allocator = InodeAllocator::new(device, sb.clone()).unwrap();
        allocator.states.insert(
            0,
            AgState {
                agi: test_agi(),
                ibt: ShortBtreeSnapshot {
                    records: Vec::new(),
                    blocks: vec![8],
                    root_level: 0,
                },
                ibt_records: vec![InodeRecord::Full(InodeBtreeRec {
                    start_ino: 64,
                    free_count: 63,
                    // LSB-first: every inode of the chunk is free except the
                    // first.
                    free_bitmap: !1u64,
                })],
                fibt: None,
                fibt_records: Vec::new(),
                ibt_extra: Vec::new(),
                fibt_extra: Vec::new(),
                pending_chunk_free: Vec::new(),
                dirty: true,
            },
        );
        {
            let state = allocator.states.get_mut(&0).unwrap();
            state.agi.inode_root = 8;
            state.agi.inode_level = 1;
            state.agi.inode_count = 64;
            state.agi.free_inode_count = 63;
        }

        // Free the last allocated inode of the chunk.
        allocator.free_inode(64).unwrap();
        {
            let state = &allocator.states[&0];
            assert!(state.ibt_records.is_empty());
            assert_eq!(state.pending_chunk_free, vec![4, 5, 6, 7]);
        }

        let mut blocks = BlockAllocator::new(Arc::new(NoIoDevice), sb).unwrap();
        blocks.insert_test_ag(
            0,
            vec![xfs_rs::freespace::AllocRec {
                start_block: 200,
                block_count: 10,
            }],
        );
        let mut batch = WriteBatch::new();
        allocator.stage(&mut batch, &mut blocks).unwrap();

        assert_eq!(
            blocks.free_block_delta(),
            4,
            "all four chunk blocks must be returned to free space"
        );
        let state = &allocator.states[&0];
        assert!(state.pending_chunk_free.is_empty());
        assert!(state.ibt_records.is_empty());
        assert_eq!(state.agi.inode_count, 0);
        assert_eq!(state.agi.free_inode_count, 0);
    }

    #[test]
    fn unlinked_lists_reject_cycles_and_out_of_range_inodes() {
        let mut allocator = allocator_with_empty_ag();
        allocator.states.get_mut(&0).unwrap().agi.unlinked[0] = 128;
        allocator.unlinked_next.insert((0, 128), 192);
        allocator.unlinked_next.insert((0, 192), 128);
        assert!(matches!(
            allocator.insert_unlinked_inode(0, 256),
            Err(FsError::Corrupted)
        ));
        assert!(matches!(
            allocator.insert_unlinked_inode(0, 1 << 14),
            Err(FsError::InvalidArgument)
        ));
        assert!(matches!(
            allocator.insert_unlinked_inode(1, 128),
            Err(FsError::InvalidArgument)
        ));

        let mut cross_bucket = allocator_with_empty_ag();
        cross_bucket.states.get_mut(&0).unwrap().agi.unlinked[0] = 128;
        cross_bucket.unlinked_next.insert((0, 128), 129);
        assert!(matches!(
            cross_bucket.insert_unlinked_inode(0, 256),
            Err(FsError::Corrupted)
        ));
    }

    #[test]
    fn inode_btree_grows_when_a_chunk_crosses_leaf_capacity() -> FsResult<()> {
        let block_size = 4096usize;
        // Find the largest record count that still fits in one leaf.
        let mut full_leaf = 1u32;
        while required_block_count(
            ShortBtreeKind::Inode,
            full_leaf as usize + 1,
            block_size,
            false,
        )? <= 1
        {
            full_leaf += 1;
        }

        // A larger AG keeps the synthetic chunk numbers above the filler
        // records and inside the AG's inode space.
        let mut sb = test_superblock();
        sb.ag_blocks = 4096;
        sb.total_blocks = 4096;
        sb.ag_block_log = 12;
        let device = MemoryDevice::new(1 << 24);
        let mut allocator = InodeAllocator::new(device, sb.clone()).unwrap();
        allocator.states.insert(
            0,
            AgState {
                agi: test_agi(),
                ibt: ShortBtreeSnapshot {
                    records: Vec::new(),
                    blocks: vec![8],
                    root_level: 0,
                },
                ibt_records: (0..full_leaf)
                    .map(|index| {
                        InodeRecord::Full(InodeBtreeRec {
                            start_ino: index * 64,
                            free_count: 0,
                            free_bitmap: 0,
                        })
                    })
                    .collect(),
                fibt: None,
                fibt_records: Vec::new(),
                ibt_extra: Vec::new(),
                fibt_extra: Vec::new(),
                pending_chunk_free: Vec::new(),
                dirty: false,
            },
        );
        allocator.states.get_mut(&0).unwrap().agi.inode_root = 8;
        allocator.states.get_mut(&0).unwrap().agi.inode_level = 1;
        allocator.states.get_mut(&0).unwrap().agi.inode_count = full_leaf * 64;
        allocator.states.get_mut(&0).unwrap().agi.free_inode_count = 0;

        let mut blocks = BlockAllocator::new(Arc::new(NoIoDevice), sb).unwrap();
        blocks.insert_test_ag(
            0,
            vec![xfs_rs::freespace::AllocRec {
                start_block: 3500,
                block_count: 64,
            }],
        );
        allocator.allocate_new_chunk(&mut blocks).unwrap();

        {
            let state = &allocator.states[&0];
            // 4-block chunk at 3500, then the two INOBT blocks needed once
            // the record no longer fits in a single leaf (a second leaf and
            // the root that points at both).
            assert_eq!(state.ibt_records.len(), full_leaf as usize + 1);
            assert_eq!(state.ibt_extra, vec![3504, 3505]);
            assert_eq!(state.agi.free_inode_count, XFS_INODES_PER_CHUNK);
        }
        assert_eq!(
            allocator.free_inode_delta(),
            i128::from(XFS_INODES_PER_CHUNK)
        );
        assert_eq!(
            allocator.inode_count_delta(),
            i128::from(XFS_INODES_PER_CHUNK)
        );

        let mut batch = WriteBatch::new();
        allocator.stage(&mut batch, &mut blocks).unwrap();
        let state = &allocator.states[&0];
        // The snapshot now describes the grown tree, so the next transaction
        // plans from it instead of leaking the new block.
        assert_eq!(state.ibt.blocks, vec![8, 3504, 3505]);
        assert_eq!(state.ibt.root_level, 1);
        assert!(state.ibt_extra.is_empty());
        assert_eq!(state.agi.inode_level, 2);

        // The first inode of the new chunk is allocatable.
        let ino = allocator
            .allocate_inode(&mut blocks, false)
            .expect("new chunk provides free inodes");
        assert_eq!(ino, 3500u64 << 4);
        Ok(())
    }

    #[test]
    fn inode_btree_releases_surplus_blocks_when_a_chunk_is_removed() {
        let mut sb = test_superblock();
        sb.ag_blocks = 4096;
        sb.total_blocks = 4096;
        sb.ag_block_log = 12;
        let device = MemoryDevice::new(1 << 20);
        let mut allocator = InodeAllocator::new(device, sb.clone()).unwrap();
        allocator.states.insert(
            0,
            AgState {
                agi: test_agi(),
                // One record now fits in the root leaf, but the AGI still
                // describes a two-level tree with two leaf blocks.
                ibt: ShortBtreeSnapshot {
                    records: Vec::new(),
                    blocks: vec![8, 100, 101],
                    root_level: 1,
                },
                ibt_records: vec![InodeRecord::Full(InodeBtreeRec {
                    start_ino: 64,
                    free_count: 1,
                    free_bitmap: 1,
                })],
                fibt: None,
                fibt_records: Vec::new(),
                ibt_extra: Vec::new(),
                fibt_extra: Vec::new(),
                pending_chunk_free: Vec::new(),
                dirty: true,
            },
        );
        {
            let state = allocator.states.get_mut(&0).unwrap();
            state.agi.inode_root = 8;
            state.agi.inode_level = 2;
            state.agi.inode_count = 64;
            state.agi.free_inode_count = 1;
        }

        let mut blocks = BlockAllocator::new(Arc::new(NoIoDevice), sb).unwrap();
        blocks.insert_test_ag(
            0,
            vec![xfs_rs::freespace::AllocRec {
                start_block: 200,
                block_count: 10,
            }],
        );
        let mut batch = WriteBatch::new();
        allocator.stage(&mut batch, &mut blocks).unwrap();

        let state = &allocator.states[&0];
        assert_eq!(state.ibt.blocks, vec![8]);
        assert_eq!(state.ibt.root_level, 0);
        assert_eq!(state.agi.inode_level, 1);
        assert_eq!(
            blocks.free_block_delta(),
            2,
            "both surplus leaf blocks must be returned to free space"
        );
        assert!(!state.dirty);
    }

    #[test]
    fn chunk_geometry_follows_inode_size() {
        let mut sb = test_superblock();
        // 256-byte inodes, 16 per 4 KiB block: four blocks per 64-inode chunk.
        assert_eq!(sb.inode_size, 256);
        assert_eq!(sb.inodes_per_block, 16);
        {
            let allocator = InodeAllocator::new(Arc::new(NoIoDevice), sb.clone()).unwrap();
            assert_eq!(allocator.blocks_per_chunk().unwrap(), 4);
            assert_eq!(allocator.chunk_alignment().unwrap(), 4);
        }

        // 512-byte inodes, 8 per block: eight blocks per chunk.
        sb.inode_size = 512;
        sb.inodes_per_block = 8;
        sb.inode_log = 9;
        sb.inode_per_block_log = 3;
        let allocator = InodeAllocator::new(Arc::new(NoIoDevice), sb).unwrap();
        assert_eq!(allocator.blocks_per_chunk().unwrap(), 8);
    }

    #[test]
    fn chunk_alignment_respects_the_filesystem_inode_alignment() {
        let mut sb = test_superblock();
        sb.inode_align = 32;
        let allocator = InodeAllocator::new(Arc::new(NoIoDevice), sb).unwrap();
        assert_eq!(allocator.chunk_alignment().unwrap(), 32);
    }

    #[test]
    fn new_chunk_records_are_full_and_valid_for_both_ibt_formats() {
        match InodeAllocator::new_chunk_record(1024, false).unwrap() {
            InodeRecord::Full(record) => {
                assert_eq!(record.start_ino, 1024);
                assert_eq!(record.free_count, XFS_INODES_PER_CHUNK);
                assert_eq!(record.free_bitmap, u64::MAX);
            }
            other => panic!("unexpected record {other:?}"),
        }
        match InodeAllocator::new_chunk_record(1024, true).unwrap() {
            InodeRecord::Sparse(record) => {
                assert_eq!(record.start_ino, 1024);
                assert_eq!(record.holemask, 0);
                assert_eq!(record.inode_count, XFS_INODES_PER_CHUNK as u8);
                assert_eq!(record.free_count, XFS_INODES_PER_CHUNK as u8);
                record.validate().unwrap();
            }
            other => panic!("unexpected record {other:?}"),
        }
    }

    #[test]
    fn initialized_chunk_writes_a_valid_inode_in_every_slot() {
        let device = MemoryDevice::new(1 << 20);
        let allocator = InodeAllocator::new(device.clone(), test_superblock()).unwrap();
        // AG 0, block 64: 16 inodes per block, four blocks per chunk.
        allocator.initialize_inode_chunk(0, 64).unwrap();

        let inode_size = 256;
        for index in 0..XFS_INODES_PER_CHUNK {
            let block = 64 + index / 16;
            let slot = (index % 16) as usize;
            let offset = block as usize * 4096 + slot * inode_size;
            let raw = device.read(offset, inode_size);
            let inode = Inode::parse(&raw, inode_size).unwrap();
            assert_eq!(inode.core.version, 2);
            assert_eq!(inode.core.next_unlinked, 0xFFFF_FFFF);
            assert_eq!(inode.core.mode, 0);
        }
    }

    #[test]
    fn registering_a_new_chunk_makes_its_inodes_allocatable() {
        let mut allocator = allocator_with_empty_ag();
        allocator
            .register_new_chunk(0, 1024, false, Vec::new(), Vec::new())
            .unwrap();
        {
            let state = &allocator.states[&0];
            assert_eq!(state.agi.inode_count, XFS_INODES_PER_CHUNK);
            assert_eq!(state.agi.free_inode_count, XFS_INODES_PER_CHUNK);
            assert_eq!(state.agi.recent_inode, 1024);
            assert_eq!(state.ibt_records.len(), 1);
        }
        assert_eq!(
            allocator.inode_count_delta(),
            i128::from(XFS_INODES_PER_CHUNK)
        );
        assert_eq!(
            allocator.free_inode_delta(),
            i128::from(XFS_INODES_PER_CHUNK)
        );

        let mut blocks = BlockAllocator::new(Arc::new(NoIoDevice), test_superblock()).unwrap();
        let ino = allocator.allocate_inode(&mut blocks, false).unwrap();
        assert_eq!(ino, 1024);
        assert_eq!(allocator.states[&0].agi.free_inode_count, 63);
        assert_eq!(allocator.free_inode_delta(), 63);
        assert_eq!(
            allocator.inode_count_delta(),
            i128::from(XFS_INODES_PER_CHUNK)
        );
    }
}
