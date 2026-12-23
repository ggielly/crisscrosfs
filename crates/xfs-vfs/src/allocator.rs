//! Transactional XFS block allocation.
//!
//! The allocator keeps a per-AG in-memory model of the free extents. BNO and
//! CNT are collected and cross-checked, mutated together, and rebuilt with the
//! canonical short-B+tree codec. AGF and superblock updates are staged in the
//! same journal transaction as the tree blocks.

use std::{collections::BTreeMap, sync::Arc};

use fs_abstraction::{BlockDevice, FsError, FsResult};
use xfs_rs::{
    freespace::AllocRec,
    refcount::RefcountRec,
    rmap::RmapTree,
    short_btree::{
        collect_short_btree_checked,
        plan_short_btree,
        required_block_count,
        ShortBtreeKind,
        ShortBtreeSnapshot,
    },
    AgFreeHeader,
    Superblock,
};

use crate::{
    io::{read_exact_at, ClosureBlockReader},
    transaction::{MetadataKind, WriteBatch},
};

/// A contiguous allocation in one allocation group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FreeExtent {
    pub ag_num: u32,
    pub ag_block: u32,
    pub block_count: u32,
}

impl FreeExtent {
    pub fn to_absolute_block(self, ag_blocks: u32) -> FsResult<u64> {
        (self.ag_num as u64)
            .checked_mul(ag_blocks as u64)
            .and_then(|value| value.checked_add(self.ag_block as u64))
            .ok_or(FsError::ArithmeticOverflow)
    }

    pub fn from_absolute_block(block: u64, count: u32, ag_blocks: u32) -> FsResult<Self> {
        if ag_blocks == 0 || count == 0 {
            return Err(FsError::InvalidArgument);
        }
        let ag_num = block / ag_blocks as u64;
        let ag_block = block % ag_blocks as u64;
        if ag_num > u32::MAX as u64 || ag_block > u32::MAX as u64 {
            return Err(FsError::InvalidBlockAddress);
        }
        let extent = Self {
            ag_num: ag_num as u32,
            ag_block: ag_block as u32,
            block_count: count,
        };
        let end = extent.ag_block as u64 + count as u64;
        if end > ag_blocks as u64 {
            return Err(FsError::InvalidBlockAddress);
        }
        Ok(extent)
    }
}

/// Owner recorded in the reverse-map tree for an allocated extent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtentOwner {
    /// Inode number or `XFS_RMAP_OWN_*` metadata owner.
    pub owner: u64,
    /// Offset inside the owner, including the high flag bits.
    pub offset: u64,
}

impl ExtentOwner {
    pub const fn new(owner: u64, offset: u64) -> Self {
        Self { owner, offset }
    }

    /// Metadata owned by a special owner with offset zero.
    pub const fn metadata(owner: u64) -> Self {
        Self { owner, offset: 0 }
    }
}

#[derive(Debug)]
struct AgState {
    agf: AgFreeHeader,
    bno: ShortBtreeSnapshot,
    cnt: ShortBtreeSnapshot,
    free: Vec<AllocRec>,
    refcount: Option<xfs_rs::refcount::RefcountTree>,
    rmap: Option<RmapTree>,
    /// Blocks allocated in this transaction to grow the rmap tree.
    rmap_extra: Vec<u32>,
    dirty: bool,
}

impl AgState {
    fn rmap_add(&mut self, extent: FreeExtent, owner: ExtentOwner) -> FsResult<()> {
        if let Some(tree) = &mut self.rmap {
            tree.add(
                extent.ag_block,
                extent.block_count,
                owner.owner,
                owner.offset,
            )?;
        }
        Ok(())
    }

    fn rmap_remove(&mut self, extent: FreeExtent, owner: ExtentOwner) -> FsResult<()> {
        if let Some(tree) = &mut self.rmap {
            // Records can be split per block (data writes allocate one block
            // at a time) or cover several blocks with one offset (CoW and
            // metadata allocations), so remove block by block. Data-fork
            // records advance their offset with the file block; metadata
            // owners keep one offset for all their blocks.
            let metadata = owner.owner & (1u64 << 63) != 0;
            for index in 0..extent.block_count {
                let block = extent
                    .ag_block
                    .checked_add(index)
                    .ok_or(FsError::ArithmeticOverflow)?;
                let offset = if metadata {
                    owner.offset
                } else {
                    owner
                        .offset
                        .checked_add(u64::from(index))
                        .ok_or(FsError::ArithmeticOverflow)?
                };
                tree.remove(block, 1, owner.owner, offset)?;
            }
        }
        Ok(())
    }
}

/// Transaction-scoped allocator. One instance may serve several allocations,
/// but [`Self::stage`] must be called exactly once before journal commit.
pub struct BlockAllocator {
    device: Arc<dyn BlockDevice>,
    sb: Superblock,
    filesystem_size: u64,
    states: BTreeMap<u32, AgState>,
    free_block_delta: i128,
}

impl BlockAllocator {
    pub fn new(device: Arc<dyn BlockDevice>, sb: Superblock) -> FsResult<Self> {
        let filesystem_size = sb.size_bytes()?;
        Ok(Self {
            device,
            sb,
            filesystem_size,
            states: BTreeMap::new(),
            free_block_delta: 0,
        })
    }

    /// Allocate one contiguous extent, searching AGs in order.
    pub fn allocate_blocks(&mut self, count: u32, owner: ExtentOwner) -> FsResult<FreeExtent> {
        if count == 0 {
            return Err(FsError::InvalidArgument);
        }
        let ag_blocks = self.sb.ag_blocks;
        for ag in 0..self.sb.ag_count {
            let state = self.load_ag(ag)?;
            if state.free.iter().any(|rec| rec.block_count >= count) {
                let index = state
                    .free
                    .iter()
                    .position(|rec| rec.block_count >= count)
                    .ok_or(FsError::Corrupted)?;
                let selected = state.free[index];
                let start = selected.start_block;
                let end = start
                    .checked_add(selected.block_count)
                    .ok_or(FsError::Corrupted)?;
                let allocated_end = start
                    .checked_add(count)
                    .ok_or(FsError::ArithmeticOverflow)?;
                if let Some(tree) = &state.refcount {
                    tree.ensure_unshared(start, count, ag_blocks)?;
                }
                state.rmap_add(
                    FreeExtent {
                        ag_num: ag,
                        ag_block: start,
                        block_count: count,
                    },
                    owner,
                )?;
                state.free.remove(index);
                if allocated_end < end {
                    state.free.insert(
                        index,
                        AllocRec {
                            start_block: allocated_end,
                            block_count: end - allocated_end,
                        },
                    );
                }
                state.dirty = true;
                canonicalize(&mut state.free)?;
                self.free_block_delta -= i128::from(count);
                return Ok(FreeExtent {
                    ag_num: ag,
                    ag_block: start,
                    block_count: count,
                });
            }
        }
        Err(FsError::NoSpace)
    }

    /// Allocate one contiguous extent from `ag`, aligned to `alignment`
    /// allocation-group blocks.
    ///
    /// Used for inode chunks, which XFS requires to start on an inode-cluster
    /// boundary. A larger free extent is split around the aligned allocation.
    pub fn allocate_blocks_aligned_in_ag(
        &mut self,
        ag: u32,
        count: u32,
        alignment: u32,
        owner: ExtentOwner,
    ) -> FsResult<FreeExtent> {
        if count == 0 || alignment == 0 || !alignment.is_power_of_two() {
            return Err(FsError::InvalidArgument);
        }
        if ag >= self.sb.ag_count {
            return Err(FsError::InvalidArgument);
        }
        let ag_blocks = self.sb.ag_blocks;
        {
            let state = self.load_ag(ag)?;
            let mut selected = None;
            for (index, rec) in state.free.iter().enumerate() {
                let start = align_up(rec.start_block, alignment)?;
                if start
                    .checked_add(count)
                    .is_some_and(|end| end <= rec.end_block())
                {
                    selected = Some((index, start));
                    break;
                }
            }
            let Some((index, start)) = selected else {
                return Err(FsError::NoSpace);
            };
            if let Some(tree) = &state.refcount {
                tree.ensure_unshared(start, count, ag_blocks)?;
            }
            state.rmap_add(
                FreeExtent {
                    ag_num: ag,
                    ag_block: start,
                    block_count: count,
                },
                owner,
            )?;
            let record = state.free.remove(index);
            let allocation_end = start
                .checked_add(count)
                .ok_or(FsError::ArithmeticOverflow)?;
            if record.start_block < start {
                state.free.push(AllocRec {
                    start_block: record.start_block,
                    block_count: start - record.start_block,
                });
            }
            if allocation_end < record.end_block() {
                state.free.push(AllocRec {
                    start_block: allocation_end,
                    block_count: record.end_block() - allocation_end,
                });
            }
            state.dirty = true;
            canonicalize(&mut state.free)?;
            self.free_block_delta -= i128::from(count);
            Ok(FreeExtent {
                ag_num: ag,
                ag_block: start,
                block_count: count,
            })
        }
    }

    /// Return a contiguous extent to the free pool.
    pub fn free_blocks(&mut self, extent: FreeExtent, owner: ExtentOwner) -> FsResult<()> {
        if extent.block_count == 0 || extent.ag_num >= self.sb.ag_count {
            return Err(FsError::InvalidArgument);
        }
        let ag_blocks = self.sb.ag_blocks;
        let ag_length = if extent.ag_num + 1 == self.sb.ag_count {
            self.sb.total_blocks - u64::from(extent.ag_num) * u64::from(ag_blocks)
        } else {
            u64::from(ag_blocks)
        };
        let state = self.load_ag(extent.ag_num)?;
        let start = extent.ag_block;
        let end = start
            .checked_add(extent.block_count)
            .ok_or(FsError::ArithmeticOverflow)?;
        if u64::from(end) > ag_length {
            return Err(FsError::InvalidBlockAddress);
        }
        if state.free.iter().any(|rec| {
            u64::from(rec.start_block) < u64::from(end)
                && u64::from(start) < u64::from(rec.end_block())
        }) {
            return Err(FsError::AlreadyExists);
        }
        if state
            .refcount
            .as_ref()
            .is_some_and(|tree| refcount_overlaps(&tree.records, start, extent.block_count))
        {
            // Blocks still owned by another file only lose this reference;
            // they must not return to the free-space btrees.
            let tree = state.refcount.as_mut().ok_or(FsError::Corrupted)?;
            unshare_exact(&mut tree.records, start, extent.block_count)?;
            state.dirty = true;
            return Ok(());
        }
        state.rmap_remove(extent, owner)?;
        state.free.push(AllocRec {
            start_block: start,
            block_count: extent.block_count,
        });
        canonicalize(&mut state.free)?;
        state.dirty = true;
        self.free_block_delta += i128::from(extent.block_count);
        Ok(())
    }

    /// Reject overwrite or release of an extent tracked as shared or CoW
    /// staged.
    pub fn ensure_extent_unshared(&mut self, start: u64, count: u32) -> FsResult<()> {
        let ag_blocks = self.sb.ag_blocks;
        let extent = FreeExtent::from_absolute_block(start, count, ag_blocks)?;
        let state = self.load_ag(extent.ag_num)?;
        if let Some(tree) = &state.refcount {
            tree.ensure_unshared(extent.ag_block, extent.block_count, ag_blocks)?;
        }
        Ok(())
    }

    /// Number of owners of `[start, start + count)`: 1 when no REFCOUNBT
    /// record tracks the range.
    pub fn extent_refcount(&mut self, start: u64, count: u32) -> FsResult<u32> {
        let ag_blocks = self.sb.ag_blocks;
        let extent = FreeExtent::from_absolute_block(start, count, ag_blocks)?;
        let state = self.load_ag(extent.ag_num)?;
        Ok(state.refcount.as_ref().map_or(1, |tree| {
            refcount_max(&tree.records, extent.ag_block, extent.block_count)
        }))
    }

    /// Whether any block of `[start, start + count)` is shared.
    pub fn is_extent_shared(&mut self, start: u64, count: u32) -> FsResult<bool> {
        Ok(self.extent_refcount(start, count)? > 1)
    }

    /// Add one owner to `[start, start + count)`, creating REFCOUNBT records.
    ///
    /// Restricted profile: the range must not overlap an existing record and
    /// the AG must already have a REFCOUNBT, so records are only ever added to
    /// an existing leaf. Adjacent records with the same count are merged.
    pub fn share_extent(&mut self, start: u64, count: u32) -> FsResult<()> {
        if count == 0 {
            return Err(FsError::InvalidArgument);
        }
        let ag_blocks = self.sb.ag_blocks;
        let extent = FreeExtent::from_absolute_block(start, count, ag_blocks)?;
        let state = self.load_ag(extent.ag_num)?;
        let tree = state.refcount.as_mut().ok_or(FsError::NotSupported)?;
        share_new(&mut tree.records, extent.ag_block, extent.block_count)?;
        state.dirty = true;
        Ok(())
    }

    /// Remove one owner from `[start, start + count)`.
    ///
    /// Restricted profile: the range must be exactly covered by records whose
    /// count is exactly 2; any other sharing shape fails closed so a block can
    /// never be freed while another file still references it.
    pub fn unshare_extent(&mut self, start: u64, count: u32) -> FsResult<()> {
        if count == 0 {
            return Err(FsError::InvalidArgument);
        }
        let ag_blocks = self.sb.ag_blocks;
        let extent = FreeExtent::from_absolute_block(start, count, ag_blocks)?;
        let state = self.load_ag(extent.ag_num)?;
        let tree = state.refcount.as_mut().ok_or(FsError::Corrupted)?;
        unshare_exact(&mut tree.records, extent.ag_block, extent.block_count)?;
        state.dirty = true;
        Ok(())
    }

    /// Net free-block counter delta for this transaction.
    pub fn free_block_delta(&self) -> i128 {
        self.free_block_delta
    }

    /// Forget transaction-local accounting after the caller has successfully
    /// committed the staged superblock. On failure the owner discards and
    /// rebuilds this allocator instead, so stale deltas are never reused.
    pub fn finish_transaction(&mut self) {
        self.free_block_delta = 0;
    }

    /// Stage all modified AG trees and AGF sectors. The caller merges the
    /// counter delta into the shared superblock transaction.
    pub fn stage(&mut self, batch: &mut WriteBatch) -> FsResult<()> {
        let sb = self.sb.clone();
        let device = self.device.clone();
        let filesystem_size = self.filesystem_size;
        let agf_offsets: BTreeMap<u32, u64> = self
            .states
            .keys()
            .copied()
            .map(|ag| Ok((ag, self.ag_header_offset(ag, 1)?)))
            .collect::<FsResult<_>>()?;
        for (&ag_num, state) in self.states.iter_mut().filter(|(_, state)| state.dirty) {
            let block_size = sb.block_size as usize;
            let is_v5 = sb.is_v5();
            let mut free = state.free.clone();
            let rmap_plan = stage_rmap(
                state,
                &mut free,
                &mut self.free_block_delta,
                self.sb.ag_blocks,
                block_size,
                self.sb.sector_size as usize,
                self.sb.metadata_uuid(),
                ag_num,
            )?;
            let mut bno_records: Vec<Vec<u8>> =
                free.iter().map(|rec| rec.to_bytes().to_vec()).collect();
            let mut cnt_records: Vec<AllocRec> = free.clone();
            cnt_records.sort_by_key(|rec| (rec.block_count, rec.start_block));
            let mut cnt_records: Vec<Vec<u8>> = cnt_records
                .iter()
                .map(|rec| rec.to_bytes().to_vec())
                .collect();
            let mut bno_extra = Vec::new();
            let mut cnt_extra = Vec::new();

            // Rebuilding may itself need more node blocks, and freeing surplus
            // nodes creates new free extents. Iterate to a stable shape.
            for _ in 0..32 {
                let bno_required = required_block_count(
                    ShortBtreeKind::AllocBno,
                    bno_records.len(),
                    block_size,
                    is_v5,
                )?;
                let cnt_required = required_block_count(
                    ShortBtreeKind::AllocCnt,
                    cnt_records.len(),
                    block_size,
                    is_v5,
                )?;
                let bno_candidates = state.bno.blocks.len() + bno_extra.len();
                let cnt_candidates = state.cnt.blocks.len() + cnt_extra.len();
                let bno_need = bno_required.saturating_sub(bno_candidates);
                let cnt_need = cnt_required.saturating_sub(cnt_candidates);
                if (bno_need != 0 || cnt_need != 0) && rmap_plan.is_some() {
                    // Growing BNO/CNT would allocate blocks absent from the
                    // already-planned reverse-map tree.
                    return Err(FsError::NotSupported);
                }
                if bno_need != 0 || cnt_need != 0 {
                    let taken =
                        take_free_blocks(&mut free, bno_need, &mut bno_extra, self.sb.ag_blocks)?;
                    let taken_cnt =
                        take_free_blocks(&mut free, cnt_need, &mut cnt_extra, self.sb.ag_blocks)?;
                    if taken != bno_need || taken_cnt != cnt_need {
                        return Err(FsError::NoSpace);
                    }
                    bno_records.clear();
                    bno_records.extend(free.iter().map(|rec| rec.to_bytes().to_vec()));
                    cnt_records.clear();
                    let mut sorted = free.clone();
                    sorted.sort_by_key(|rec| (rec.block_count, rec.start_block));
                    cnt_records.extend(sorted.iter().map(|rec| rec.to_bytes().to_vec()));
                    continue;
                }

                if bno_required < state.bno.blocks.len() + bno_extra.len()
                    || cnt_required < state.cnt.blocks.len() + cnt_extra.len()
                {
                    return Err(FsError::NotSupported);
                }

                break;
            }

            let bno_plan = plan_short_btree(
                ShortBtreeKind::AllocBno,
                &bno_records,
                &state.bno.blocks,
                &bno_extra,
                state.agf.bno_root,
                ag_num,
                self.sb.ag_blocks,
                self.sb.metadata_uuid(),
                block_size,
                u32::from(self.sb.sector_size),
                is_v5,
                0,
            )?;
            let cnt_plan = plan_short_btree(
                ShortBtreeKind::AllocCnt,
                &cnt_records,
                &state.cnt.blocks,
                &cnt_extra,
                state.agf.cnt_root,
                ag_num,
                self.sb.ag_blocks,
                self.sb.metadata_uuid(),
                block_size,
                u32::from(self.sb.sector_size),
                is_v5,
                0,
            )?;

            let extra_blocks = bno_extra
                .len()
                .checked_add(cnt_extra.len())
                .ok_or(FsError::ArithmeticOverflow)?;
            self.free_block_delta -=
                i128::try_from(extra_blocks).map_err(|_| FsError::ArithmeticOverflow)?;
            state.agf.btree_blocks = state
                .agf
                .btree_blocks
                .checked_add(u32::try_from(extra_blocks).map_err(|_| FsError::FileTooLarge)?)
                .ok_or(FsError::ArithmeticOverflow)?;
            state.agf.bno_level = u32::from(bno_plan.root_level) + 1;
            state.agf.cnt_level = u32::from(cnt_plan.root_level) + 1;
            state.agf.free_blocks = free
                .iter()
                .fold(0u32, |sum, rec| sum.saturating_add(rec.block_count));
            state.agf.longest_extent = free.iter().map(|rec| rec.block_count).max().unwrap_or(0);
            state.free = free;
            let refcount_blocks = state
                .refcount
                .as_ref()
                .map(|tree| {
                    tree.build(
                        ag_num,
                        sb.ag_blocks,
                        block_size,
                        sb.sector_size as usize,
                        sb.metadata_uuid(),
                    )
                })
                .transpose()?;
            // Keep the in-memory tree shape in sync with the blocks just
            // written. Without this the next transaction re-plans from the
            // stale shape, allocates duplicate nodes, and leaks the ones
            // created here.
            state.bno.records = bno_records;
            state.bno.blocks = bno_plan.blocks.clone();
            state.bno.root_level = bno_plan.root_level;
            state.cnt.records = cnt_records;
            state.cnt.blocks = cnt_plan.blocks.clone();
            state.cnt.root_level = cnt_plan.root_level;
            state.dirty = false;

            let agf_offset = agf_offsets[&ag_num];
            let mut agf_sector = vec![0u8; sb.sector_size as usize];
            read_exact_at(
                device.as_ref(),
                agf_offset,
                &mut agf_sector,
                filesystem_size,
            )?;
            let agf_raw = state.agf.apply_to_sector(&agf_sector, is_v5)?;
            batch.stage(
                device.as_ref(),
                agf_offset,
                agf_raw,
                MetadataKind::Agf,
                filesystem_size,
            )?;
            if let Some(blocks) = refcount_blocks {
                for (block, raw) in blocks {
                    let absolute = (ag_num as u64)
                        .checked_mul(sb.ag_blocks as u64)
                        .and_then(|value| value.checked_add(u64::from(block)))
                        .ok_or(FsError::ArithmeticOverflow)?;
                    let offset = absolute
                        .checked_mul(sb.block_size as u64)
                        .ok_or(FsError::ArithmeticOverflow)?;
                    batch.stage(
                        device.as_ref(),
                        offset,
                        raw,
                        MetadataKind::Btree,
                        filesystem_size,
                    )?;
                }
            }
            for plan in [bno_plan, cnt_plan] {
                for (block, buffer) in plan.blocks.into_iter().zip(plan.buffers) {
                    let absolute = (ag_num as u64)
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
            if let Some(plan) = rmap_plan {
                for (block, buffer) in plan.blocks {
                    let absolute = (ag_num as u64)
                        .checked_mul(sb.ag_blocks as u64)
                        .and_then(|value| value.checked_add(u64::from(block)))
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

    /// Install an in-memory AG state for unit tests that do not want to build
    /// a complete on-disk allocation group.
    #[cfg(test)]
    pub(crate) fn insert_test_ag(&mut self, ag: u32, free: Vec<AllocRec>) {
        self.insert_test_ag_with_rmap(ag, free, None)
    }

    /// Install an in-memory AG state with an optional reverse-map tree.
    #[cfg(test)]
    pub(crate) fn insert_test_ag_with_rmap(
        &mut self,
        ag: u32,
        free: Vec<AllocRec>,
        rmap: Option<RmapTree>,
    ) {
        let mut raw = vec![0u8; 512];
        raw[0..4].copy_from_slice(&xfs_rs::constants::XFS_AGF_MAGIC.to_be_bytes());
        raw[4..8].copy_from_slice(&1u32.to_be_bytes());
        raw[8..12].copy_from_slice(&ag.to_be_bytes());
        raw[12..16].copy_from_slice(&self.sb.ag_blocks.to_be_bytes());
        raw[16..20].copy_from_slice(&100u32.to_be_bytes());
        raw[20..24].copy_from_slice(&101u32.to_be_bytes());
        raw[28..32].copy_from_slice(&1u32.to_be_bytes());
        raw[32..36].copy_from_slice(&1u32.to_be_bytes());
        let agf = AgFreeHeader::parse(&raw).expect("valid test AGF");
        self.states.insert(
            ag,
            AgState {
                agf,
                bno: ShortBtreeSnapshot {
                    records: Vec::new(),
                    blocks: vec![100],
                    root_level: 0,
                },
                cnt: ShortBtreeSnapshot {
                    records: Vec::new(),
                    blocks: vec![101],
                    root_level: 0,
                },
                free,
                refcount: None,
                rmap,
                rmap_extra: Vec::new(),
                dirty: false,
            },
        );
    }

    fn load_ag(&mut self, ag_num: u32) -> FsResult<&mut AgState> {
        if !self.states.contains_key(&ag_num) {
            let agf_offset = self.ag_header_offset(ag_num, 1)?;
            let mut raw = vec![0u8; self.sb.sector_size as usize];
            read_exact_at(
                self.device.as_ref(),
                agf_offset,
                &mut raw,
                self.filesystem_size,
            )?;
            let agf = AgFreeHeader::parse_checked(
                &raw,
                self.sb.is_v5(),
                ag_num,
                self.sb.is_v5().then_some(self.sb.metadata_uuid()),
            )?;
            let expected_length = if ag_num + 1 == self.sb.ag_count {
                self.sb.total_blocks - u64::from(ag_num) * u64::from(self.sb.ag_blocks)
            } else {
                u64::from(self.sb.ag_blocks)
            };
            if agf.seq_number != ag_num || u64::from(agf.length) != expected_length {
                return Err(FsError::Corrupted);
            }

            let read_block = |block| self.read_block(block);
            let reader = ClosureBlockReader::new(&read_block);
            let bno = collect_short_btree_checked(
                ShortBtreeKind::AllocBno,
                agf.bno_root,
                agf.bno_level.checked_sub(1).ok_or(FsError::Corrupted)? as u16,
                self.sb.block_size as usize,
                self.sb.is_v5(),
                ag_num,
                self.sb.ag_blocks,
                u32::from(self.sb.sector_size),
                &reader,
                self.sb.is_v5().then_some(self.sb.metadata_uuid()),
            )?;
            let cnt = collect_short_btree_checked(
                ShortBtreeKind::AllocCnt,
                agf.cnt_root,
                agf.cnt_level.checked_sub(1).ok_or(FsError::Corrupted)? as u16,
                self.sb.block_size as usize,
                self.sb.is_v5(),
                ag_num,
                self.sb.ag_blocks,
                u32::from(self.sb.sector_size),
                &reader,
                self.sb.is_v5().then_some(self.sb.metadata_uuid()),
            )?;
            let refcount = if agf.refcount_root != 0 || agf.refcount_blocks != 0 {
                if agf.refcount_root == 0 || agf.refcount_level == 0 {
                    return Err(FsError::Corrupted);
                }
                let tree = xfs_rs::refcount::RefcountTree::parse(
                    &reader,
                    ag_num,
                    agf.refcount_root,
                    u16::try_from(agf.refcount_level - 1).map_err(|_| FsError::Corrupted)?,
                    self.sb.ag_blocks,
                    self.sb.block_size as usize,
                    self.sb.sector_size as usize,
                    self.sb.metadata_uuid(),
                )?;
                // The AGF block count must describe the whole tree.
                if tree.block_count() != agf.refcount_blocks as usize {
                    return Err(FsError::Corrupted);
                }
                Some(tree)
            } else if agf.refcount_blocks != 0 || agf.refcount_level != 0 {
                return Err(FsError::Corrupted);
            } else {
                None
            };
            let rmap = if agf.rmap_root != 0 || agf.rmap_blocks != 0 {
                if agf.rmap_root == 0 || agf.rmap_level == 0 {
                    return Err(FsError::Corrupted);
                }
                let tree = RmapTree::parse(
                    &reader,
                    ag_num,
                    agf.rmap_root,
                    u16::try_from(agf.rmap_level - 1).map_err(|_| FsError::Corrupted)?,
                    self.sb.ag_blocks,
                    self.sb.block_size as usize,
                    self.sb.sector_size as usize,
                    self.sb.metadata_uuid(),
                )?;
                if tree.block_count() != agf.rmap_blocks as usize {
                    return Err(FsError::Corrupted);
                }
                Some(tree)
            } else if agf.rmap_blocks != 0 || agf.rmap_level != 0 {
                return Err(FsError::Corrupted);
            } else {
                None
            };
            let ag_length = if ag_num + 1 == self.sb.ag_count {
                self.sb.total_blocks - u64::from(ag_num) * u64::from(self.sb.ag_blocks)
            } else {
                u64::from(self.sb.ag_blocks)
            };
            let mut free = Vec::with_capacity(bno.records.len());
            for raw in &bno.records {
                let record = AllocRec::parse(raw)?;
                // A free extent must stay inside its allocation group. Without
                // this check a crafted record could allocate blocks in the next
                // AG and overwrite its metadata.
                if record.block_count == 0
                    || u64::from(record.start_block) + u64::from(record.block_count) > ag_length
                {
                    return Err(FsError::Corrupted);
                }
                free.push(record);
            }
            canonicalize(&mut free)?;
            let mut cnt_free = Vec::with_capacity(cnt.records.len());
            for raw in &cnt.records {
                let record = AllocRec::parse(raw)?;
                if record.block_count == 0
                    || u64::from(record.start_block) + u64::from(record.block_count) > ag_length
                {
                    return Err(FsError::Corrupted);
                }
                cnt_free.push(record);
            }
            cnt_free.sort_by_key(|rec| (rec.block_count, rec.start_block));
            let mut expected = free.clone();
            expected.sort_by_key(|rec| (rec.block_count, rec.start_block));
            if expected != cnt_free {
                return Err(FsError::Corrupted);
            }
            let sum = free
                .iter()
                .fold(0u32, |sum, rec| sum.saturating_add(rec.block_count));
            if sum != agf.free_blocks
                || free.iter().map(|rec| rec.block_count).max().unwrap_or(0) != agf.longest_extent
            {
                return Err(FsError::Corrupted);
            }
            self.states.insert(
                ag_num,
                AgState {
                    agf,
                    bno,
                    cnt,
                    free,
                    refcount,
                    rmap,
                    rmap_extra: Vec::new(),
                    dirty: false,
                },
            );
        }
        Ok(self.states.get_mut(&ag_num).expect("state was inserted"))
    }

    fn read_block(&self, block: u64) -> FsResult<Vec<u8>> {
        if block >= self.sb.total_blocks {
            return Err(FsError::Corrupted);
        }
        let offset = block
            .checked_mul(self.sb.block_size as u64)
            .ok_or(FsError::ArithmeticOverflow)?;
        let mut raw = vec![0u8; self.sb.block_size as usize];
        read_exact_at(self.device.as_ref(), offset, &mut raw, self.filesystem_size)?;
        Ok(raw)
    }

    fn ag_header_offset(&self, ag_num: u32, sector: u64) -> FsResult<u64> {
        let ag_offset = (ag_num as u64)
            .checked_mul(self.sb.ag_blocks as u64)
            .and_then(|value| value.checked_mul(self.sb.block_size as u64))
            .ok_or(FsError::ArithmeticOverflow)?;
        ag_offset
            .checked_add(sector.saturating_mul(self.sb.sector_size as u64))
            .ok_or(FsError::ArithmeticOverflow)
    }
}

fn align_up(value: u32, alignment: u32) -> FsResult<u32> {
    if alignment == 0 || !alignment.is_power_of_two() {
        return Err(FsError::InvalidArgument);
    }
    value
        .checked_add(alignment - 1)
        .map(|rounded| rounded & !(alignment - 1))
        .ok_or(FsError::ArithmeticOverflow)
}

/// Rebuild the rmap tree from its records, growing or shrinking it as needed.
///
/// The tree's own blocks are recorded in the tree itself, so the shape is
/// iterated to a fixed point. Returns the encoded blocks to stage.
#[allow(clippy::too_many_arguments)]
fn stage_rmap(
    state: &mut AgState,
    free: &mut Vec<AllocRec>,
    free_block_delta: &mut i128,
    ag_blocks: u32,
    block_size: usize,
    sector_size: usize,
    uuid: [u8; 16],
    ag_num: u32,
) -> FsResult<Option<xfs_rs::rmap::RmapBuildPlan>> {
    if state.rmap.is_none() {
        return Ok(None);
    }
    let mut extras = std::mem::take(&mut state.rmap_extra);
    let mut released = Vec::new();
    let plan = {
        let tree = state.rmap.as_mut().ok_or(FsError::Corrupted)?;
        for _ in 0..64 {
            let required = RmapTree::required_block_count(tree.records.len(), block_size)?;
            let current = tree
                .block_count()
                .checked_add(extras.len())
                .ok_or(FsError::ArithmeticOverflow)?;
            if required > current {
                let need = required - current;
                let mut taken = Vec::new();
                take_free_blocks(free, need, &mut taken, ag_blocks)?;
                if taken.len() != need {
                    return Err(FsError::NoSpace);
                }
                *free_block_delta -=
                    i128::try_from(need).map_err(|_| FsError::ArithmeticOverflow)?;
                for block in taken {
                    tree.add(block, 1, xfs_rs::XFS_RMAP_OWN_AG, 0)?;
                    extras.push(block);
                }
                continue;
            }
            if required < current {
                let block = if let Some(block) = extras.pop() {
                    Some(block)
                } else {
                    let mut found = None;
                    for level in (0..tree.level_count()).rev() {
                        if tree.level_blocks(level).len() > 1 {
                            found = tree.take_block(level);
                            break;
                        }
                    }
                    found
                }
                .ok_or(FsError::Corrupted)?;
                tree.remove(block, 1, xfs_rs::XFS_RMAP_OWN_AG, 0)?;
                released.push(block);
                continue;
            }
            break;
        }
        tree.build_plan(&extras, ag_num, ag_blocks, block_size, sector_size, uuid)?
    };

    let root = plan
        .levels
        .last()
        .and_then(|level| level.first())
        .copied()
        .ok_or(FsError::Corrupted)?;
    state
        .rmap
        .as_mut()
        .ok_or(FsError::Corrupted)?
        .set_levels(plan.levels.clone());
    state.rmap_extra.clear();
    state.agf.rmap_root = root;
    state.agf.rmap_level = u32::try_from(plan.levels.len()).map_err(|_| FsError::FileTooLarge)?;
    state.agf.rmap_blocks = u32::try_from(plan.blocks.len()).map_err(|_| FsError::FileTooLarge)?;
    for block in released {
        free.push(AllocRec {
            start_block: block,
            block_count: 1,
        });
        *free_block_delta += 1;
    }
    canonicalize(free)?;
    Ok(Some(plan))
}

fn canonicalize(records: &mut Vec<AllocRec>) -> FsResult<()> {
    records.sort_by_key(|rec| rec.start_block);
    let mut merged: Vec<AllocRec> = Vec::with_capacity(records.len());
    for rec in records.drain(..) {
        if rec.block_count == 0 {
            return Err(FsError::Corrupted);
        }
        if let Some(last) = merged.last_mut() {
            if rec.start_block < last.end_block() {
                return Err(FsError::Corrupted);
            }
            if rec.start_block == last.end_block() {
                last.block_count = last
                    .block_count
                    .checked_add(rec.block_count)
                    .ok_or(FsError::ArithmeticOverflow)?;
                continue;
            }
        }
        merged.push(rec);
    }
    *records = merged;
    Ok(())
}

// ------------------------------------------------- REFCOUNBT maintenance
//
// The writer supports a restricted sharing profile: a range is either
// untracked (one owner) or exactly covered by count-2 records. Anything else
// (counts above two, partial overlap, CoW staging owned by the Cow fork) fails
// closed so a block is never freed while another owner still references it.

/// Whether any REFCOUNBT record overlaps `[start, start + count)`.
fn refcount_overlaps(records: &[RefcountRec], start: u32, count: u32) -> bool {
    let end = u64::from(start) + u64::from(count);
    records.iter().any(|record| {
        u64::from(record.start_block) < end
            && u64::from(start) < u64::from(record.start_block) + u64::from(record.block_count)
    })
}

/// Highest reference count over the range (1 when untracked).
fn refcount_max(records: &[RefcountRec], start: u32, count: u32) -> u32 {
    let end = u64::from(start) + u64::from(count);
    records
        .iter()
        .filter(|record| {
            u64::from(record.start_block) < end
                && u64::from(start) < u64::from(record.start_block) + u64::from(record.block_count)
        })
        .map(|record| record.refcount)
        .max()
        .unwrap_or(1)
}

/// Sort and merge adjacent records with equal counts.
fn coalesce_refcount(records: &mut Vec<RefcountRec>) {
    records.sort_by_key(|record| record.start_block);
    let mut merged: Vec<RefcountRec> = Vec::with_capacity(records.len());
    for record in records.drain(..) {
        if let Some(last) = merged.last_mut() {
            if last.refcount == record.refcount
                && u64::from(last.start_block) + u64::from(last.block_count)
                    == u64::from(record.start_block)
            {
                last.block_count = last.block_count.saturating_add(record.block_count);
                continue;
            }
        }
        merged.push(record);
    }
    *records = merged;
}

/// Add one owner to an untracked range.
fn share_new(records: &mut Vec<RefcountRec>, start: u32, count: u32) -> FsResult<()> {
    if refcount_overlaps(records, start, count) {
        return Err(FsError::NotSupported);
    }
    records.push(RefcountRec {
        start_block: start,
        block_count: count,
        refcount: 2,
    });
    coalesce_refcount(records);
    Ok(())
}

/// Remove one owner from a range covered exactly by count-2 records.
fn unshare_exact(records: &mut Vec<RefcountRec>, start: u32, count: u32) -> FsResult<()> {
    let end = u64::from(start) + u64::from(count);
    let mut covered = 0u64;
    let mut remove = Vec::new();
    for (index, record) in records.iter().enumerate() {
        let record_end = u64::from(record.start_block) + u64::from(record.block_count);
        if u64::from(record.start_block) < end && u64::from(start) < record_end {
            if record.refcount != 2
                || u64::from(record.start_block) < u64::from(start)
                || record_end > end
            {
                return Err(FsError::NotSupported);
            }
            covered += u64::from(record.block_count);
            remove.push(index);
        }
    }
    if covered != u64::from(count) {
        return Err(FsError::NotSupported);
    }
    for index in remove.into_iter().rev() {
        records.remove(index);
    }
    Ok(())
}

fn take_free_blocks(
    free: &mut Vec<AllocRec>,
    count: usize,
    output: &mut Vec<u32>,
    ag_blocks: u32,
) -> FsResult<usize> {
    let mut remaining = count;
    while remaining != 0 {
        let index = free
            .iter()
            .position(|rec| rec.block_count != 0)
            .ok_or(FsError::NoSpace)?;
        let rec = free[index];
        let take = (rec.block_count as usize).min(remaining);
        for offset in 0..take {
            output.push(
                rec.start_block
                    .checked_add(offset as u32)
                    .ok_or(FsError::ArithmeticOverflow)?,
            );
        }
        if take == rec.block_count as usize {
            free.remove(index);
        } else {
            free[index].start_block = rec
                .start_block
                .checked_add(take as u32)
                .ok_or(FsError::ArithmeticOverflow)?;
            free[index].block_count -= take as u32;
        }
        remaining -= take;
    }
    if output.iter().any(|block| *block >= ag_blocks) {
        return Err(FsError::Corrupted);
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalize_merges_adjacent_and_rejects_overlap() {
        let mut records = vec![
            AllocRec {
                start_block: 8,
                block_count: 2,
            },
            AllocRec {
                start_block: 2,
                block_count: 3,
            },
            AllocRec {
                start_block: 5,
                block_count: 3,
            },
        ];
        canonicalize(&mut records).unwrap();
        assert_eq!(
            records,
            vec![AllocRec {
                start_block: 2,
                block_count: 8
            }]
        );

        let mut overlap = vec![
            AllocRec {
                start_block: 2,
                block_count: 3,
            },
            AllocRec {
                start_block: 4,
                block_count: 1,
            },
        ];
        assert!(matches!(
            canonicalize(&mut overlap),
            Err(FsError::Corrupted)
        ));
    }

    #[test]
    fn alignment_rounds_up_and_rejects_invalid_values() {
        assert_eq!(align_up(0, 8).unwrap(), 0);
        assert_eq!(align_up(1, 8).unwrap(), 8);
        assert_eq!(align_up(8, 8).unwrap(), 8);
        assert_eq!(align_up(9, 8).unwrap(), 16);
        assert!(matches!(align_up(1, 0), Err(FsError::InvalidArgument)));
        assert!(matches!(align_up(1, 3), Err(FsError::InvalidArgument)));
        assert!(matches!(
            align_up(u32::MAX, 8),
            Err(FsError::ArithmeticOverflow)
        ));
    }

    #[test]
    fn absolute_extent_round_trip_checks_ag_bounds() {
        let extent = FreeExtent {
            ag_num: 2,
            ag_block: 15,
            block_count: 3,
        };
        let absolute = extent.to_absolute_block(100).unwrap();
        assert_eq!(absolute, 215);
        assert_eq!(
            FreeExtent::from_absolute_block(absolute, 3, 100).unwrap(),
            extent
        );
        assert!(FreeExtent::from_absolute_block(99, 2, 100).is_err());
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

    #[test]
    fn allocation_and_free_update_rmap_records() {
        use xfs_rs::rmap::RmapRec;

        let tree = RmapTree::new(Vec::new(), vec![vec![50]]).unwrap();
        let mut allocator =
            BlockAllocator::new(MemoryDevice::new(1 << 20), test_superblock()).unwrap();
        allocator.insert_test_ag_with_rmap(
            0,
            vec![AllocRec {
                start_block: 100,
                block_count: 10,
            }],
            Some(tree),
        );
        let owner = ExtentOwner::new(42, 7);
        let extent = allocator.allocate_blocks(4, owner).unwrap();
        assert_eq!(extent.ag_block, 100);
        assert_eq!(
            allocator.states[&0].rmap.as_ref().unwrap().records,
            vec![RmapRec {
                start_block: 100,
                block_count: 4,
                owner: 42,
                offset: 7,
            }]
        );

        allocator.free_blocks(extent, owner).unwrap();
        assert!(allocator.states[&0]
            .rmap
            .as_ref()
            .unwrap()
            .records
            .is_empty());
        assert_eq!(
            allocator.states[&0].free,
            vec![AllocRec {
                start_block: 100,
                block_count: 10,
            }]
        );
    }

    #[test]
    fn stage_rebuilds_multi_level_rmap_tree_and_agf_counters() {
        use xfs_rs::rmap::RmapRec;

        let records: Vec<RmapRec> = (0..169u32)
            .map(|index| RmapRec {
                start_block: index * 8,
                block_count: 4,
                owner: 1_000 + u64::from(index),
                offset: u64::from(index),
            })
            .collect();
        // 169 records need two leaves and a root.
        let tree = RmapTree::new(records, vec![vec![60, 61], vec![50]]).unwrap();
        let mut sb = test_superblock();
        sb.ag_blocks = 4096;
        sb.total_blocks = 4096;
        sb.ag_block_log = 12;
        let mut allocator = BlockAllocator::new(MemoryDevice::new(1 << 20), sb).unwrap();
        allocator.insert_test_ag_with_rmap(
            0,
            vec![AllocRec {
                start_block: 200,
                block_count: 10,
            }],
            Some(tree),
        );
        allocator.states.get_mut(&0).unwrap().dirty = true;
        let mut batch = WriteBatch::new();
        allocator.stage(&mut batch).unwrap();

        let state = &allocator.states[&0];
        assert_eq!(state.agf.rmap_root, 50);
        assert_eq!(state.agf.rmap_level, 2);
        assert_eq!(state.agf.rmap_blocks, 3);
        assert!(!state.dirty);
    }

    #[test]
    fn shared_extents_are_refcounted_and_released_without_freeing() {
        use xfs_rs::refcount::{RefcountRec, RefcountTree};

        let device = MemoryDevice::new(1 << 20);
        let sb = test_superblock();
        let mut allocator = BlockAllocator::new(device, sb).unwrap();
        allocator.insert_test_ag(
            0,
            vec![AllocRec {
                start_block: 300,
                block_count: 10,
            }],
        );
        allocator.states.get_mut(&0).unwrap().refcount =
            Some(RefcountTree::new_leaf(5, Vec::new()));

        assert!(!allocator.is_extent_shared(200, 4).unwrap());
        allocator.share_extent(200, 4).unwrap();
        assert!(allocator.is_extent_shared(200, 4).unwrap());
        assert_eq!(allocator.extent_refcount(200, 4).unwrap(), 2);
        assert_eq!(
            allocator.states[&0].refcount.as_ref().unwrap().records,
            vec![RefcountRec {
                start_block: 200,
                block_count: 4,
                refcount: 2,
            }]
        );

        // Adjacent sharing merges; overlapping records are refused.
        allocator.share_extent(204, 2).unwrap();
        assert_eq!(
            allocator.states[&0].refcount.as_ref().unwrap().records,
            vec![RefcountRec {
                start_block: 200,
                block_count: 6,
                refcount: 2,
            }]
        );
        assert!(matches!(
            allocator.share_extent(203, 2),
            Err(FsError::NotSupported)
        ));
        // Partial release is refused: the rest is still shared.
        assert!(matches!(
            allocator.unshare_extent(200, 2),
            Err(FsError::NotSupported)
        ));

        // Freeing a shared extent only drops the reference.
        let free_before = allocator.states[&0].free.clone();
        allocator
            .free_blocks(
                FreeExtent {
                    ag_num: 0,
                    ag_block: 200,
                    block_count: 6,
                },
                crate::allocator::ExtentOwner::new(1, 0),
            )
            .unwrap();
        assert_eq!(allocator.states[&0].free, free_before);
        assert!(!allocator.is_extent_shared(200, 6).unwrap());
        assert!(allocator.states[&0]
            .refcount
            .as_ref()
            .unwrap()
            .records
            .is_empty());

        // Once unshared, freeing returns the blocks normally.
        allocator
            .free_blocks(
                FreeExtent {
                    ag_num: 0,
                    ag_block: 200,
                    block_count: 6,
                },
                crate::allocator::ExtentOwner::new(1, 0),
            )
            .unwrap();
        assert!(allocator.states[&0]
            .free
            .iter()
            .any(|record| record.start_block == 200 && record.block_count == 6));
    }
}
