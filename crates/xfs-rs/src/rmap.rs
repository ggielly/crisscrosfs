//! v5 reverse-mapping B+tree codec.
//!
//! RMAPBT records describe which owner owns each physical extent. Records are
//! keyed by `(startblock, owner, offset)`; internal nodes carry those keys and
//! pointers to their children. The tree is parsed at any depth and can be
//! rebuilt into the same block layout.

extern crate alloc;

use alloc::{collections::BTreeSet, vec, vec::Vec};

use fs_abstraction::{safe_math::CheckedSliceOps, FsError, FsResult};

use crate::{btree::BlockReader, constants::XFS_RMAP_CRC_MAGIC};

const HEADER_SIZE: usize = 56;
const CRC_OFFSET: usize = 52;
const NULLAGBLOCK: u32 = u32::MAX;
const MAX_LEVEL: u16 = 9;
const KEY_SIZE: usize = 20;

/// One reverse-map record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RmapRec {
    /// AG-relative starting filesystem block.
    pub start_block: u32,
    pub block_count: u32,
    /// Owner: an absolute inode number or one of the `XFS_RMAP_OWN_*` values
    /// (stored as a two's-complement u64).
    pub owner: u64,
    /// Offset of the extent inside its owner. The high bits carry flags
    /// (attribute fork, bmbt block, unwritten extent).
    pub offset: u64,
}

impl RmapRec {
    pub const SIZE: usize = 24;

    pub fn parse(buffer: &[u8]) -> FsResult<Self> {
        if buffer.len() < Self::SIZE {
            return Err(FsError::BufferTooSmall);
        }
        Ok(Self {
            start_block: buffer.read_be_u32(0)?,
            block_count: buffer.read_be_u32(4)?,
            owner: buffer.read_be_u64(8)?,
            offset: buffer.read_be_u64(16)?,
        })
    }

    pub fn to_bytes(self) -> [u8; Self::SIZE] {
        let mut buffer = [0u8; Self::SIZE];
        buffer[0..4].copy_from_slice(&self.start_block.to_be_bytes());
        buffer[4..8].copy_from_slice(&self.block_count.to_be_bytes());
        buffer[8..16].copy_from_slice(&self.owner.to_be_bytes());
        buffer[16..24].copy_from_slice(&self.offset.to_be_bytes());
        buffer
    }

    fn key(&self) -> (u32, u64, u64) {
        (self.start_block, self.owner, self.offset)
    }

    fn end(&self) -> Option<u32> {
        self.start_block.checked_add(self.block_count)
    }
}

/// Result of planning an RMAPBT rebuild.
#[derive(Debug, Clone)]
pub struct RmapBuildPlan {
    /// Selected blocks per level (0 = leaves, last = root).
    pub levels: Vec<Vec<u32>>,
    /// Encoded blocks, root first then lower levels.
    pub blocks: Vec<(u32, Vec<u8>)>,
}

/// A parsed RMAPBT: every record plus the block numbers of each level.
#[derive(Debug, Clone)]
pub struct RmapTree {
    pub records: Vec<RmapRec>,
    /// Blocks by btree level: `levels[0]` are leaves, the last level is the
    /// root. Order within a level is left to right.
    levels: Vec<Vec<u32>>,
}

impl RmapTree {
    /// Parse and validate a complete RMAPBT.
    ///
    /// `root_block` is AG-relative and `root_level` is the btree level stored
    /// in the root block (`agf_rmap_level - 1`). The reader is called with
    /// absolute filesystem block numbers.
    #[allow(clippy::too_many_arguments)]
    pub fn parse<R: BlockReader>(
        reader: &R,
        ag_number: u32,
        root_block: u32,
        root_level: u16,
        ag_blocks: u32,
        block_size: usize,
        sector_size: usize,
        uuid: [u8; 16],
    ) -> FsResult<Self> {
        if block_size < HEADER_SIZE || sector_size < 512 || sector_size > block_size {
            return Err(FsError::InvalidArgument);
        }
        if root_level >= MAX_LEVEL {
            return Err(FsError::Corrupted);
        }
        let mut walker = Walker {
            reader,
            ag_number,
            ag_blocks,
            block_size,
            uuid,
            visited: BTreeSet::new(),
            levels: vec![Vec::new(); root_level as usize + 1],
            records: Vec::new(),
            last_key: None,
        };
        walker.walk(root_block, root_level)?;
        Ok(Self {
            records: walker.records,
            levels: walker.levels,
        })
    }

    /// Total number of blocks in the tree.
    pub fn block_count(&self) -> usize {
        self.levels.iter().map(Vec::len).sum()
    }

    /// Build a tree view from records and a level layout.
    ///
    /// Used by callers that plan a rebuild around an existing block layout;
    /// `levels[0]` are leaves and the last level holds exactly the root.
    pub fn new(records: Vec<RmapRec>, levels: Vec<Vec<u32>>) -> FsResult<Self> {
        if levels.is_empty() || levels.last().is_none_or(|level| level.len() != 1) {
            return Err(FsError::InvalidArgument);
        }
        for pair in records.windows(2) {
            if pair[0].key() >= pair[1].key() {
                return Err(FsError::Corrupted);
            }
        }
        Ok(Self { records, levels })
    }

    /// Rebuild every block of the tree from `records`.
    ///
    /// Returns `(AG-relative block, raw image)` pairs ordered root first, then
    /// each lower level. The tree keeps the level layout recorded when it was
    /// parsed; if the records no longer fit that layout `NoSpace` is returned.
    pub fn build(
        &self,
        ag_number: u32,
        ag_blocks: u32,
        block_size: usize,
        sector_size: usize,
        uuid: [u8; 16],
    ) -> FsResult<Vec<(u32, Vec<u8>)>> {
        Ok(self
            .build_plan(&[], ag_number, ag_blocks, block_size, sector_size, uuid)?
            .blocks)
    }

    /// Plan a rebuild, allowing `extra` blocks to extend any level.
    ///
    /// The root block is always reused. Extra blocks are used after the blocks
    /// already recorded at a level, so a caller can grow a tree in place.
    pub fn build_plan(
        &self,
        extra: &[u32],
        ag_number: u32,
        ag_blocks: u32,
        block_size: usize,
        sector_size: usize,
        uuid: [u8; 16],
    ) -> FsResult<RmapBuildPlan> {
        if block_size < HEADER_SIZE || sector_size < 512 || sector_size > block_size {
            return Err(FsError::InvalidArgument);
        }
        let leaf_capacity = leaf_capacity(block_size)?;
        let node_capacity = node_capacity(block_size)?;
        if leaf_capacity == 0 || node_capacity == 0 {
            return Err(FsError::InvalidArgument);
        }
        for pair in self.records.windows(2) {
            if pair[0].key() >= pair[1].key() {
                return Err(FsError::Corrupted);
            }
        }
        for record in &self.records {
            if record.block_count == 0 || record.end().is_none_or(|end| end > ag_blocks) {
                return Err(FsError::Corrupted);
            }
        }

        let mut level_counts = Vec::new();
        let mut current = if self.records.is_empty() {
            1
        } else {
            self.records.len().div_ceil(leaf_capacity)
        };
        loop {
            level_counts.push(current);
            if current == 1 {
                break;
            }
            current = current.div_ceil(node_capacity);
        }
        let root = *self
            .levels
            .last()
            .and_then(|level| level.first())
            .ok_or(FsError::Corrupted)?;
        let mut selected: Vec<Vec<u32>> = Vec::with_capacity(level_counts.len());
        for (level, count) in level_counts.iter().enumerate() {
            if level + 1 == level_counts.len() {
                if *count != 1 {
                    return Err(FsError::Corrupted);
                }
                selected.push(vec![root]);
                continue;
            }
            let mut candidates: Vec<u32> = Vec::new();
            if let Some(existing) = self.levels.get(level) {
                candidates.extend(existing.iter().copied().filter(|block| *block != root));
            }
            candidates.extend(extra.iter().copied().filter(|block| *block != root));
            if candidates.len() < *count {
                return Err(FsError::NoSpace);
            }
            selected.push(candidates[..*count].to_vec());
        }

        let mut output: Vec<(u32, Vec<u8>)> = Vec::new();
        let mut summaries: Vec<((u32, u64, u64), u32)> = Vec::new();
        for (index, chunk) in self.records.chunks(leaf_capacity).enumerate() {
            let block = selected[0][index];
            let first = chunk.first().ok_or(FsError::Corrupted)?.key();
            let raw = encode_block(
                ag_number,
                ag_blocks,
                block,
                0,
                chunk.len(),
                selected[0]
                    .get(index.wrapping_sub(1))
                    .copied()
                    .unwrap_or(NULLAGBLOCK),
                selected[0].get(index + 1).copied().unwrap_or(NULLAGBLOCK),
                block_size,
                uuid,
                |raw| {
                    for (entry, record) in chunk.iter().enumerate() {
                        let offset = HEADER_SIZE + entry * RmapRec::SIZE;
                        raw[offset..offset + RmapRec::SIZE].copy_from_slice(&record.to_bytes());
                    }
                    Ok(())
                },
            )?;
            summaries.push((first, block));
            output.push((block, raw));
        }
        if self.records.is_empty() {
            let block = selected[0][0];
            let raw = encode_block(
                ag_number,
                ag_blocks,
                block,
                0,
                0,
                NULLAGBLOCK,
                NULLAGBLOCK,
                block_size,
                uuid,
                |_| Ok(()),
            )?;
            output.push((block, raw));
        }

        let mut level = 1usize;
        while summaries.len() > 1 {
            let mut parents = Vec::new();
            for (index, chunk) in summaries.chunks(node_capacity).enumerate() {
                let block = selected[level][index];
                let first = chunk.first().ok_or(FsError::Corrupted)?.0;
                let raw = encode_block(
                    ag_number,
                    ag_blocks,
                    block,
                    level as u16,
                    chunk.len(),
                    selected[level]
                        .get(index.wrapping_sub(1))
                        .copied()
                        .unwrap_or(NULLAGBLOCK),
                    selected[level]
                        .get(index + 1)
                        .copied()
                        .unwrap_or(NULLAGBLOCK),
                    block_size,
                    uuid,
                    |raw| {
                        let ptrs = HEADER_SIZE + node_capacity * KEY_SIZE;
                        for (entry, (key, child)) in chunk.iter().enumerate() {
                            let mut key_bytes = [0u8; KEY_SIZE];
                            key_bytes[0..4].copy_from_slice(&key.0.to_be_bytes());
                            key_bytes[4..12].copy_from_slice(&key.1.to_be_bytes());
                            key_bytes[12..20].copy_from_slice(&key.2.to_be_bytes());
                            raw[HEADER_SIZE + entry * KEY_SIZE
                                ..HEADER_SIZE + (entry + 1) * KEY_SIZE]
                                .copy_from_slice(&key_bytes);
                            raw[ptrs + entry * 4..ptrs + entry * 4 + 4]
                                .copy_from_slice(&child.to_be_bytes());
                        }
                        Ok(())
                    },
                )?;
                parents.push((first, block));
                output.push((block, raw));
            }
            summaries = parents;
            level += 1;
        }
        if level != selected.len() {
            return Err(FsError::Corrupted);
        }
        output.reverse();
        Ok(RmapBuildPlan {
            levels: selected,
            blocks: output,
        })
    }

    /// Record ownership of `[start, start + count)` and merge neighbours.
    pub fn add(&mut self, start: u32, count: u32, owner: u64, offset: u64) -> FsResult<()> {
        if count == 0 {
            return Err(FsError::InvalidArgument);
        }
        let end = start
            .checked_add(count)
            .ok_or(FsError::ArithmeticOverflow)?;
        if self.records.iter().any(|record| {
            record
                .end()
                .is_some_and(|record_end| start < record_end && record.start_block < end)
        }) {
            return Err(FsError::Corrupted);
        }
        let key = (start, owner, offset);
        let position = self.records.partition_point(|record| record.key() < key);
        self.records.insert(
            position,
            RmapRec {
                start_block: start,
                block_count: count,
                owner,
                offset,
            },
        );
        self.merge()
    }

    /// Remove ownership of `[start, start + count)`, splitting a larger record.
    pub fn remove(&mut self, start: u32, count: u32, owner: u64, offset: u64) -> FsResult<()> {
        if count == 0 {
            return Err(FsError::InvalidArgument);
        }
        let end = start
            .checked_add(count)
            .ok_or(FsError::ArithmeticOverflow)?;
        // Data-fork records advance their offset with the file block; metadata
        // owners (negative, high bit set) keep one offset for all their blocks.
        let metadata = owner & (1u64 << 63) != 0;
        let index = self
            .records
            .iter()
            .position(|record| {
                if record.owner != owner
                    || record.start_block > start
                    || !record.end().is_some_and(|record_end| record_end >= end)
                {
                    return false;
                }
                if metadata {
                    record.offset == offset
                } else {
                    record
                        .offset
                        .saturating_add(u64::from(start - record.start_block))
                        == offset
                }
            })
            .ok_or(FsError::Corrupted)?;
        let record = self.records.remove(index);
        let record_end = record.end().ok_or(FsError::ArithmeticOverflow)?;
        if record_end > end {
            let right_offset = if metadata {
                record.offset
            } else {
                record
                    .offset
                    .checked_add(u64::from(end - record.start_block))
                    .ok_or(FsError::ArithmeticOverflow)?
            };
            self.records.insert(
                index,
                RmapRec {
                    start_block: end,
                    block_count: record_end - end,
                    offset: right_offset,
                    ..record
                },
            );
        }
        if record.start_block < start {
            self.records.insert(
                index,
                RmapRec {
                    block_count: start - record.start_block,
                    ..record
                },
            );
        }
        Ok(())
    }

    fn merge(&mut self) -> FsResult<()> {
        let mut merged: Vec<RmapRec> = Vec::with_capacity(self.records.len());
        for record in self.records.drain(..) {
            if let Some(last) = merged.last_mut() {
                if last.owner == record.owner
                    && last.offset == record.offset
                    && last.end() == Some(record.start_block)
                {
                    last.block_count = last
                        .block_count
                        .checked_add(record.block_count)
                        .ok_or(FsError::ArithmeticOverflow)?;
                    continue;
                }
            }
            merged.push(record);
        }
        self.records = merged;
        Ok(())
    }

    /// Total blocks needed for `records` at `block_size`.
    pub fn required_block_count(records: usize, block_size: usize) -> FsResult<usize> {
        let leaf_capacity = leaf_capacity(block_size)?;
        let node_capacity = node_capacity(block_size)?;
        if leaf_capacity == 0 || node_capacity == 0 {
            return Err(FsError::InvalidArgument);
        }
        let mut current = if records == 0 {
            1
        } else {
            records.div_ceil(leaf_capacity)
        };
        let mut total = current;
        while current > 1 {
            current = current.div_ceil(node_capacity);
            total = total
                .checked_add(current)
                .ok_or(FsError::ArithmeticOverflow)?;
        }
        Ok(total)
    }

    /// Blocks recorded at `level` (0 = leaves).
    pub fn level_blocks(&self, level: usize) -> &[u32] {
        self.levels.get(level).map(Vec::as_slice).unwrap_or(&[])
    }

    /// Number of levels in the parsed tree.
    pub fn level_count(&self) -> usize {
        self.levels.len()
    }

    /// Remove and return the last block recorded at `level`.
    pub fn take_block(&mut self, level: usize) -> Option<u32> {
        self.levels.get_mut(level)?.pop()
    }

    /// Replace the level layout with a planned one.
    pub fn set_levels(&mut self, levels: Vec<Vec<u32>>) {
        self.levels = levels;
    }
}

fn leaf_capacity(block_size: usize) -> FsResult<usize> {
    Ok(block_size
        .checked_sub(HEADER_SIZE)
        .ok_or(FsError::BufferTooSmall)?
        / RmapRec::SIZE)
}

fn node_capacity(block_size: usize) -> FsResult<usize> {
    Ok(block_size
        .checked_sub(HEADER_SIZE)
        .ok_or(FsError::BufferTooSmall)?
        / (KEY_SIZE + 4))
}

struct Walker<'a, R> {
    reader: &'a R,
    ag_number: u32,
    ag_blocks: u32,
    block_size: usize,
    uuid: [u8; 16],
    visited: BTreeSet<u32>,
    levels: Vec<Vec<u32>>,
    records: Vec<RmapRec>,
    last_key: Option<(u32, u64, u64)>,
}

impl<R: BlockReader> Walker<'_, R> {
    /// Validate one block and return the first key of its subtree.
    fn walk(&mut self, block: u32, expected_level: u16) -> FsResult<(u32, u64, u64)> {
        if block == NULLAGBLOCK
            || block >= self.ag_blocks
            || !self.visited.insert(block)
            || expected_level >= MAX_LEVEL
            || expected_level as usize >= self.levels.len()
        {
            return Err(FsError::Corrupted);
        }
        let absolute = (self.ag_number as u64)
            .checked_mul(u64::from(self.ag_blocks))
            .and_then(|value| value.checked_add(u64::from(block)))
            .ok_or(FsError::ArithmeticOverflow)?;
        let raw = self.reader.read_block(absolute)?;
        if raw.len() != self.block_size
            || raw.read_be_u32(0)? != XFS_RMAP_CRC_MAGIC
            || raw.read_be_u16(4)? != expected_level
            || raw.read_be_u64(16)? != crate::address::fs_block_to_daddr(absolute, self.block_size)?
            || raw.read_be_u32(48)? != self.ag_number
            || raw[32..48] != self.uuid
        {
            return Err(FsError::Corrupted);
        }
        let crc = raw.read_le_u32(CRC_OFFSET)?;
        crate::crc::verify_crc32c_field(&raw, CRC_OFFSET, crc, true)?;
        for sibling in [raw.read_be_u32(8)?, raw.read_be_u32(12)?] {
            if sibling != NULLAGBLOCK && sibling >= self.ag_blocks {
                return Err(FsError::Corrupted);
            }
        }
        let num_records = raw.read_be_u16(6)? as usize;
        self.levels[expected_level as usize].push(block);

        if expected_level == 0 {
            let capacity = leaf_capacity(self.block_size)?;
            if num_records > capacity || (num_records == 0 && block != self.levels[0][0]) {
                return Err(FsError::Corrupted);
            }
            let mut first = None;
            for index in 0..num_records {
                let offset = HEADER_SIZE + index * RmapRec::SIZE;
                let record = RmapRec::parse(
                    raw.get(offset..offset + RmapRec::SIZE)
                        .ok_or(FsError::Corrupted)?,
                )?;
                let end = record.end().ok_or(FsError::ArithmeticOverflow)?;
                if record.block_count == 0
                    || end > self.ag_blocks
                    || self.last_key.is_some_and(|key| key >= record.key())
                {
                    return Err(FsError::Corrupted);
                }
                first.get_or_insert(record.key());
                self.last_key = Some(record.key());
                self.records.push(record);
            }
            Ok(first.unwrap_or((0, 0, 0)))
        } else {
            let capacity = node_capacity(self.block_size)?;
            if num_records == 0 || num_records > capacity {
                return Err(FsError::Corrupted);
            }
            let ptrs_offset = HEADER_SIZE + capacity * KEY_SIZE;
            let mut keys = Vec::with_capacity(num_records);
            let mut pointers = Vec::with_capacity(num_records);
            for index in 0..num_records {
                let key_offset = HEADER_SIZE + index * KEY_SIZE;
                let key_slice = raw
                    .get(key_offset..key_offset + KEY_SIZE)
                    .ok_or(FsError::Corrupted)?;
                let key = (
                    key_slice.read_be_u32(0)?,
                    key_slice.read_be_u64(4)?,
                    key_slice.read_be_u64(12)?,
                );
                if keys.last().is_some_and(|previous| *previous >= key) {
                    return Err(FsError::Corrupted);
                }
                let pointer = raw
                    .get(ptrs_offset + index * 4..ptrs_offset + index * 4 + 4)
                    .ok_or(FsError::Corrupted)?
                    .read_be_u32(0)?;
                if pointer == NULLAGBLOCK || pointer >= self.ag_blocks {
                    return Err(FsError::Corrupted);
                }
                keys.push(key);
                pointers.push(pointer);
            }
            for (index, pointer) in pointers.into_iter().enumerate() {
                if self.walk(pointer, expected_level - 1)? != keys[index] {
                    return Err(FsError::Corrupted);
                }
            }
            Ok(keys[0])
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn encode_block(
    ag_number: u32,
    ag_blocks: u32,
    block: u32,
    level: u16,
    num_records: usize,
    left_sibling: u32,
    right_sibling: u32,
    block_size: usize,
    uuid: [u8; 16],
    write_entries: impl FnOnce(&mut [u8]) -> FsResult<()>,
) -> FsResult<Vec<u8>> {
    if block >= ag_blocks {
        return Err(FsError::InvalidBlockAddress);
    }
    let absolute = (ag_number as u64)
        .checked_mul(u64::from(ag_blocks))
        .and_then(|value| value.checked_add(u64::from(block)))
        .ok_or(FsError::ArithmeticOverflow)?;
    let disk_address = crate::address::fs_block_to_daddr(absolute, block_size)?;
    let mut raw = vec![0u8; block_size];
    raw[0..4].copy_from_slice(&XFS_RMAP_CRC_MAGIC.to_be_bytes());
    raw[4..6].copy_from_slice(&level.to_be_bytes());
    raw[6..8].copy_from_slice(
        &u16::try_from(num_records)
            .map_err(|_| FsError::FileTooLarge)?
            .to_be_bytes(),
    );
    raw[8..12].copy_from_slice(&left_sibling.to_be_bytes());
    raw[12..16].copy_from_slice(&right_sibling.to_be_bytes());
    raw[16..24].copy_from_slice(&disk_address.to_be_bytes());
    raw[32..48].copy_from_slice(&uuid);
    raw[48..52].copy_from_slice(&ag_number.to_be_bytes());
    write_entries(&mut raw)?;
    crate::crc::recalculate_crc_le(&mut raw, CRC_OFFSET).ok_or(FsError::BufferTooSmall)?;
    Ok(raw)
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeMap;

    use super::*;

    #[derive(Default)]
    struct MemoryReader {
        blocks: BTreeMap<u64, Vec<u8>>,
    }

    impl BlockReader for MemoryReader {
        fn read_block(&self, block: u64) -> FsResult<Vec<u8>> {
            self.blocks
                .get(&block)
                .cloned()
                .ok_or(FsError::InvalidBlockAddress)
        }
    }

    const UUID: [u8; 16] = [0xA5; 16];
    const AG_BLOCKS: u32 = 1_000_000;

    fn records(count: usize) -> Vec<RmapRec> {
        (0..count)
            .map(|index| RmapRec {
                start_block: index as u32 * 8,
                owner: 1_000 + index as u64,
                offset: index as u64,
                block_count: 4,
            })
            .collect()
    }

    fn reader_for(blocks: &[(u32, Vec<u8>)]) -> MemoryReader {
        let mut reader = MemoryReader::default();
        for (block, raw) in blocks {
            reader.blocks.insert(u64::from(*block), raw.clone());
        }
        reader
    }

    #[test]
    fn leaf_round_trip_and_crc() {
        let tree = RmapTree {
            records: vec![RmapRec {
                start_block: 100,
                owner: 42,
                offset: 7,
                block_count: 4,
            }],
            levels: vec![vec![5]],
        };
        let blocks = tree.build(0, AG_BLOCKS, 4096, 512, UUID).unwrap();
        assert_eq!(blocks.len(), 1);
        let reader = reader_for(&blocks);
        let parsed = RmapTree::parse(&reader, 0, 5, 0, AG_BLOCKS, 4096, 512, UUID).unwrap();
        assert_eq!(parsed.records, tree.records);

        let mut corrupted = blocks;
        corrupted[0].1[100] ^= 1;
        let reader = reader_for(&corrupted);
        assert!(matches!(
            RmapTree::parse(&reader, 0, 5, 0, AG_BLOCKS, 4096, 512, UUID),
            Err(FsError::Corrupted)
        ));
    }

    #[test]
    fn multi_level_tree_round_trips() {
        let capacity = leaf_capacity(4096).unwrap();
        let node_capacity = node_capacity(4096).unwrap();
        let leaf_count = node_capacity + 1;
        let records = records(leaf_count * capacity);
        let leaves: Vec<u32> = (1_000..1_000 + leaf_count as u32).collect();
        let tree = RmapTree {
            records: records.clone(),
            levels: vec![leaves.clone(), vec![500, 501], vec![5]],
        };
        let blocks = tree.build(0, AG_BLOCKS, 4096, 512, UUID).unwrap();
        let reader = reader_for(&blocks);
        let parsed = RmapTree::parse(&reader, 0, 5, 2, AG_BLOCKS, 4096, 512, UUID).unwrap();
        assert_eq!(parsed.records, records);
        assert_eq!(parsed.block_count(), leaf_count + 3);
        assert_eq!(parsed.levels[0], leaves);
        assert_eq!(parsed.levels[2], vec![5]);
    }

    #[test]
    fn parse_rejects_broken_parent_keys_and_cycles() {
        let capacity = leaf_capacity(4096).unwrap();
        let tree = RmapTree {
            records: records(capacity + 1),
            levels: vec![vec![20, 21], vec![5]],
        };
        let blocks = tree.build(0, AG_BLOCKS, 4096, 512, UUID).unwrap();
        let ptrs = HEADER_SIZE + node_capacity(4096).unwrap() * KEY_SIZE;

        let mut wrong_key = blocks.clone();
        let root = wrong_key.iter_mut().find(|(block, _)| *block == 5).unwrap();
        root.1[HEADER_SIZE + 4..HEADER_SIZE + 8].copy_from_slice(&99u32.to_be_bytes());
        root.1[ptrs..ptrs + 4].copy_from_slice(&20u32.to_be_bytes());
        root.1[ptrs + 4..ptrs + 8].copy_from_slice(&21u32.to_be_bytes());
        crate::crc::recalculate_crc_le(&mut root.1, CRC_OFFSET).unwrap();
        let reader = reader_for(&wrong_key);
        assert!(matches!(
            RmapTree::parse(&reader, 0, 5, 1, AG_BLOCKS, 4096, 512, UUID),
            Err(FsError::Corrupted)
        ));

        let mut cycle = blocks;
        let root = cycle.iter_mut().find(|(block, _)| *block == 5).unwrap();
        root.1[ptrs..ptrs + 4].copy_from_slice(&5u32.to_be_bytes());
        crate::crc::recalculate_crc_le(&mut root.1, CRC_OFFSET).unwrap();
        let reader = reader_for(&cycle);
        assert!(matches!(
            RmapTree::parse(&reader, 0, 5, 1, AG_BLOCKS, 4096, 512, UUID),
            Err(FsError::Corrupted)
        ));
    }

    #[test]
    fn unsorted_or_overlapping_keys_are_rejected() {
        let tree = RmapTree {
            records: vec![
                RmapRec {
                    start_block: 20,
                    owner: 1,
                    offset: 0,
                    block_count: 4,
                },
                RmapRec {
                    start_block: 20,
                    owner: 1,
                    offset: 0,
                    block_count: 4,
                },
            ],
            levels: vec![vec![5]],
        };
        assert!(matches!(
            tree.build(0, AG_BLOCKS, 4096, 512, UUID),
            Err(FsError::Corrupted)
        ));
    }

    #[test]
    fn records_can_be_added_merged_and_removed() {
        let mut tree = RmapTree {
            records: Vec::new(),
            levels: vec![vec![5]],
        };
        tree.add(10, 4, 7, 0).unwrap();
        tree.add(14, 4, 7, 0).unwrap();
        assert_eq!(tree.records.len(), 1);
        assert_eq!(tree.records[0].block_count, 8);
        assert!(tree.add(10, 2, 9, 0).is_err());

        // Data-fork offsets advance with the file block.
        tree.remove(12, 4, 7, 2).unwrap();
        assert_eq!(tree.records.len(), 2);
        assert_eq!(
            (
                tree.records[0].start_block,
                tree.records[0].block_count,
                tree.records[0].offset
            ),
            (10, 2, 0)
        );
        assert_eq!(
            (
                tree.records[1].start_block,
                tree.records[1].block_count,
                tree.records[1].offset
            ),
            (16, 2, 6)
        );
        assert!(tree.remove(12, 4, 7, 2).is_err());

        // Metadata owners keep a constant offset.
        tree.add(30, 4, crate::XFS_RMAP_OWN_AG, 0).unwrap();
        tree.remove(31, 2, crate::XFS_RMAP_OWN_AG, 0).unwrap();
        assert_eq!(
            tree.records
                .iter()
                .filter(|record| record.owner == crate::XFS_RMAP_OWN_AG)
                .map(|record| (record.start_block, record.block_count, record.offset))
                .collect::<Vec<_>>(),
            vec![(30, 1, 0), (33, 1, 0)]
        );
    }

    #[test]
    fn build_plan_keeps_an_existing_multi_level_shape() {
        let capacity = leaf_capacity(4096).unwrap();
        // Two leaves plus a root.
        let tree = RmapTree {
            records: records(capacity + 1),
            levels: vec![vec![60, 61], vec![50]],
        };
        let plan = tree.build_plan(&[], 0, AG_BLOCKS, 4096, 512, UUID).unwrap();
        assert_eq!(plan.levels, vec![vec![60, 61], vec![50]]);
        assert_eq!(plan.blocks.len(), 3);
    }

    #[test]
    fn build_plan_uses_extra_blocks_to_grow() {
        let capacity = leaf_capacity(4096).unwrap();
        let records = records(capacity + 1);
        let tree = RmapTree {
            records,
            levels: vec![vec![5]],
        };
        assert_eq!(
            RmapTree::required_block_count(capacity + 1, 4096).unwrap(),
            3
        );
        let plan = tree
            .build_plan(&[6, 7], 0, AG_BLOCKS, 4096, 512, UUID)
            .unwrap();
        assert_eq!(plan.levels, vec![vec![6, 7], vec![5]]);
        assert_eq!(plan.blocks.len(), 3);
    }
}
