//! v5 reference-count B+tree codec.
//!
//! REFCOUNBT records are read at any depth and can be rebuilt into the same
//! block layout. The writer never mutates records: an extent tracked by the
//! tree is shared or CoW-staged, and allocating or freeing it is refused.

extern crate alloc;

use alloc::{collections::BTreeSet, vec, vec::Vec};

use fs_abstraction::{safe_math::CheckedSliceOps, FsError, FsResult};

use crate::{btree::BlockReader, constants::XFS_REFCOUNT_CRC_MAGIC};

const HEADER_SIZE: usize = 56;
const CRC_OFFSET: usize = 52;
const NULLAGBLOCK: u32 = u32::MAX;
const MAX_LEVEL: u16 = 9;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefcountRec {
    /// AG-relative starting filesystem block.
    pub start_block: u32,
    pub block_count: u32,
    pub refcount: u32,
}

impl RefcountRec {
    pub const SIZE: usize = 12;

    pub fn parse(buffer: &[u8]) -> FsResult<Self> {
        if buffer.len() < Self::SIZE {
            return Err(FsError::BufferTooSmall);
        }
        Ok(Self {
            start_block: buffer.read_be_u32(0)?,
            block_count: buffer.read_be_u32(4)?,
            refcount: buffer.read_be_u32(8)?,
        })
    }

    pub fn to_bytes(self) -> [u8; Self::SIZE] {
        let mut buffer = [0u8; Self::SIZE];
        buffer[0..4].copy_from_slice(&self.start_block.to_be_bytes());
        buffer[4..8].copy_from_slice(&self.block_count.to_be_bytes());
        buffer[8..12].copy_from_slice(&self.refcount.to_be_bytes());
        buffer
    }

    fn end(&self) -> Option<u32> {
        self.start_block.checked_add(self.block_count)
    }
}

/// A parsed REFCOUNBT: every record plus the block numbers of each level.
#[derive(Debug, Clone)]
pub struct RefcountTree {
    pub records: Vec<RefcountRec>,
    /// Blocks by btree level: `levels[0]` are leaves, the last level is the
    /// root. Order within a level is left to right.
    levels: Vec<Vec<u32>>,
}

impl RefcountTree {
    /// Build an in-memory single-leaf tree rooted at `block`.
    ///
    /// Used by callers that create a tree from scratch (the formatter and
    /// tests); a parsed tree keeps its on-disk levels instead.
    pub fn new_leaf(block: u32, records: Vec<RefcountRec>) -> Self {
        Self {
            records,
            levels: vec![vec![block]],
        }
    }

    /// Parse and validate a complete REFCOUNBT.
    ///
    /// `root_block` is AG-relative and `root_level` is the btree level stored
    /// in the root block (`agf_refcount_level - 1`). The reader is called with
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
        if root_level as usize >= MAX_LEVEL as usize {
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
            last_end: 0,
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
        if block_size < HEADER_SIZE || sector_size < 512 || sector_size > block_size {
            return Err(FsError::InvalidArgument);
        }
        let leaf_capacity = leaf_capacity(block_size)?;
        let node_capacity = node_capacity(block_size)?;
        if leaf_capacity == 0 || node_capacity == 0 {
            return Err(FsError::InvalidArgument);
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
        if self.levels.len() != level_counts.len() {
            return Err(FsError::NoSpace);
        }
        for (level, count) in level_counts.iter().enumerate() {
            if self.levels[level].len() < *count {
                return Err(FsError::NoSpace);
            }
        }

        // Build leaves first: each holds a run of records and its first key.
        let mut summaries: Vec<(u32, u32)> = Vec::new();
        let mut output: Vec<(u32, Vec<u8>)> = Vec::new();
        for (index, chunk) in self.records.chunks(leaf_capacity).enumerate() {
            let block = self.levels[0][index];
            let first = chunk.first().ok_or(FsError::Corrupted)?.start_block;
            let raw = encode_block(
                ag_number,
                ag_blocks,
                block,
                0,
                chunk.len(),
                self.levels[0]
                    .get(index.wrapping_sub(1))
                    .copied()
                    .unwrap_or(NULLAGBLOCK),
                self.levels[0]
                    .get(index + 1)
                    .copied()
                    .unwrap_or(NULLAGBLOCK),
                block_size,
                uuid,
                |raw| {
                    for (entry, record) in chunk.iter().enumerate() {
                        let offset = HEADER_SIZE + entry * RefcountRec::SIZE;
                        raw[offset..offset + RefcountRec::SIZE].copy_from_slice(&record.to_bytes());
                    }
                    Ok(())
                },
            )?;
            summaries.push((first, block));
            output.push((block, raw));
        }
        // An empty tree still has one empty root leaf.
        if self.records.is_empty() {
            let block = self.levels[0][0];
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
                let block = self.levels[level][index];
                let first = chunk.first().ok_or(FsError::Corrupted)?.0;
                let raw = encode_block(
                    ag_number,
                    ag_blocks,
                    block,
                    level as u16,
                    chunk.len(),
                    self.levels[level]
                        .get(index.wrapping_sub(1))
                        .copied()
                        .unwrap_or(NULLAGBLOCK),
                    self.levels[level]
                        .get(index + 1)
                        .copied()
                        .unwrap_or(NULLAGBLOCK),
                    block_size,
                    uuid,
                    |raw| {
                        let ptrs = HEADER_SIZE + node_capacity * 4;
                        for (entry, (key, child)) in chunk.iter().enumerate() {
                            raw[HEADER_SIZE + entry * 4..HEADER_SIZE + entry * 4 + 4]
                                .copy_from_slice(&key.to_be_bytes());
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
        if level != self.levels.len() {
            return Err(FsError::Corrupted);
        }
        // Root last in the layout but first in the returned order.
        output.reverse();
        Ok(output)
    }

    /// Reject any extent already tracked by REFCOUNBT.
    ///
    /// Normal single-owner data, metadata, and free extents are not represented
    /// in REFCOUNBT. A record therefore denotes shared data or a CoW staging
    /// extent, neither of which this writer can allocate or free safely.
    pub fn ensure_unshared(&self, start: u32, count: u32, ag_blocks: u32) -> FsResult<()> {
        if count == 0 {
            return Err(FsError::InvalidArgument);
        }
        let end = start
            .checked_add(count)
            .ok_or(FsError::ArithmeticOverflow)?;
        if end > ag_blocks {
            return Err(FsError::InvalidBlockAddress);
        }
        if self.records.iter().any(|record| {
            record
                .end()
                .is_some_and(|record_end| start < record_end && record.start_block < end)
        }) {
            return Err(FsError::NotSupported);
        }
        Ok(())
    }
}

fn leaf_capacity(block_size: usize) -> FsResult<usize> {
    Ok(block_size
        .checked_sub(HEADER_SIZE)
        .ok_or(FsError::BufferTooSmall)?
        / RefcountRec::SIZE)
}

fn node_capacity(block_size: usize) -> FsResult<usize> {
    Ok(block_size
        .checked_sub(HEADER_SIZE)
        .ok_or(FsError::BufferTooSmall)?
        / 8)
}

struct Walker<'a, R> {
    reader: &'a R,
    ag_number: u32,
    ag_blocks: u32,
    block_size: usize,
    uuid: [u8; 16],
    visited: BTreeSet<u32>,
    levels: Vec<Vec<u32>>,
    records: Vec<RefcountRec>,
    last_end: u32,
}

impl<R: BlockReader> Walker<'_, R> {
    /// Validate one block and return the first key of its subtree.
    fn walk(&mut self, block: u32, expected_level: u16) -> FsResult<u32> {
        if block == NULLAGBLOCK
            || block >= self.ag_blocks
            || !self.visited.insert(block)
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
            || raw.read_be_u32(0)? != XFS_REFCOUNT_CRC_MAGIC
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
                let offset = HEADER_SIZE + index * RefcountRec::SIZE;
                let record = RefcountRec::parse(
                    raw.get(offset..offset + RefcountRec::SIZE)
                        .ok_or(FsError::Corrupted)?,
                )?;
                let end = record.end().ok_or(FsError::ArithmeticOverflow)?;
                if record.block_count == 0
                    || record.refcount == 0
                    || end > self.ag_blocks
                    || records_overlap(self.records.last().copied(), record)
                {
                    return Err(FsError::Corrupted);
                }
                first.get_or_insert(record.start_block);
                self.last_end = end;
                self.records.push(record);
            }
            Ok(first.unwrap_or(0))
        } else {
            let capacity = node_capacity(self.block_size)?;
            if num_records == 0 || num_records > capacity {
                return Err(FsError::Corrupted);
            }
            let ptrs_offset = HEADER_SIZE + capacity * 4;
            let mut keys = Vec::with_capacity(num_records);
            let mut pointers = Vec::with_capacity(num_records);
            for index in 0..num_records {
                let key = raw
                    .get(HEADER_SIZE + index * 4..HEADER_SIZE + index * 4 + 4)
                    .ok_or(FsError::Corrupted)?
                    .read_be_u32(0)?;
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
                let child_first = self.walk(pointer, expected_level - 1)?;
                if child_first != keys[index] {
                    return Err(FsError::Corrupted);
                }
            }
            Ok(keys[0])
        }
    }
}

fn records_overlap(previous: Option<RefcountRec>, record: RefcountRec) -> bool {
    previous.is_some_and(|previous| previous.end().is_none_or(|end| end > record.start_block))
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
    raw[0..4].copy_from_slice(&XFS_REFCOUNT_CRC_MAGIC.to_be_bytes());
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
    const AG_BLOCKS: u32 = 4096;

    fn records(count: usize) -> Vec<RefcountRec> {
        (0..count)
            .map(|index| RefcountRec {
                start_block: index as u32 * 8,
                block_count: 4,
                refcount: 2,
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
        let tree = RefcountTree {
            records: vec![RefcountRec {
                start_block: 100,
                block_count: 4,
                refcount: 1,
            }],
            levels: vec![vec![5]],
        };
        let blocks = tree.build(0, AG_BLOCKS, 4096, 512, UUID).unwrap();
        assert_eq!(blocks.len(), 1);
        let reader = reader_for(&blocks);
        let parsed = RefcountTree::parse(&reader, 0, 5, 0, AG_BLOCKS, 4096, 512, UUID).unwrap();
        assert_eq!(parsed.records, tree.records);

        let mut corrupted = blocks;
        corrupted[0].1[100] ^= 1;
        let reader = reader_for(&corrupted);
        assert!(matches!(
            RefcountTree::parse(&reader, 0, 5, 0, AG_BLOCKS, 4096, 512, UUID),
            Err(FsError::Corrupted)
        ));
    }

    #[test]
    fn multi_level_tree_round_trips() {
        let ag_blocks = 2_000_000u32;
        let capacity = leaf_capacity(4096).unwrap();
        let node_capacity = node_capacity(4096).unwrap();
        // One leaf more than a single node can index forces three levels.
        let leaf_count = node_capacity + 1;
        let records = records(leaf_count * capacity);
        let leaves: Vec<u32> = (1_000..1_000 + leaf_count as u32).collect();
        let tree = RefcountTree {
            records: records.clone(),
            levels: vec![leaves.clone(), vec![500, 501], vec![5]],
        };
        let blocks = tree.build(0, ag_blocks, 4096, 512, UUID).unwrap();
        assert_eq!(blocks.len(), leaf_count + 3);
        let reader = reader_for(&blocks);
        let parsed = RefcountTree::parse(&reader, 0, 5, 2, ag_blocks, 4096, 512, UUID).unwrap();
        assert_eq!(parsed.records, records);
        assert_eq!(parsed.block_count(), leaf_count + 3);
        assert_eq!(parsed.levels[0], leaves);
        assert_eq!(parsed.levels[1], vec![500, 501]);
        assert_eq!(parsed.levels[2], vec![5]);
    }

    #[test]
    fn parse_rejects_broken_parent_keys_and_cycles() {
        let capacity = leaf_capacity(4096).unwrap();
        let records = records(capacity + 1);
        let tree = RefcountTree {
            records,
            levels: vec![vec![20, 21], vec![5]],
        };
        let blocks = tree.build(0, AG_BLOCKS, 4096, 512, UUID).unwrap();
        let ptrs = HEADER_SIZE + node_capacity(4096).unwrap() * 4;

        let mut wrong_key = blocks.clone();
        let root_raw = wrong_key.iter_mut().find(|(block, _)| *block == 5).unwrap();
        root_raw.1[HEADER_SIZE..HEADER_SIZE + 4].copy_from_slice(&7u32.to_be_bytes());
        root_raw.1[ptrs..ptrs + 4].copy_from_slice(&20u32.to_be_bytes());
        root_raw.1[ptrs + 4..ptrs + 8].copy_from_slice(&21u32.to_be_bytes());
        crate::crc::recalculate_crc_le(&mut root_raw.1, CRC_OFFSET).unwrap();
        let reader = reader_for(&wrong_key);
        assert!(matches!(
            RefcountTree::parse(&reader, 0, 5, 1, AG_BLOCKS, 4096, 512, UUID),
            Err(FsError::Corrupted)
        ));

        let mut cycle = blocks;
        let root_raw = cycle.iter_mut().find(|(block, _)| *block == 5).unwrap();
        root_raw.1[ptrs..ptrs + 4].copy_from_slice(&5u32.to_be_bytes());
        crate::crc::recalculate_crc_le(&mut root_raw.1, CRC_OFFSET).unwrap();
        let reader = reader_for(&cycle);
        assert!(matches!(
            RefcountTree::parse(&reader, 0, 5, 1, AG_BLOCKS, 4096, 512, UUID),
            Err(FsError::Corrupted)
        ));
    }

    #[test]
    fn shared_and_cow_extents_are_rejected() {
        let tree = RefcountTree {
            records: vec![
                RefcountRec {
                    start_block: 10,
                    block_count: 4,
                    refcount: 2,
                },
                RefcountRec {
                    start_block: 1 << 31,
                    block_count: 4,
                    refcount: 1,
                },
            ],
            levels: vec![vec![5]],
        };
        tree.ensure_unshared(20, 4, u32::MAX).unwrap();
        assert!(matches!(
            tree.ensure_unshared(12, 4, u32::MAX),
            Err(FsError::NotSupported)
        ));
        assert!(matches!(
            tree.ensure_unshared(1 << 31, 2, u32::MAX),
            Err(FsError::NotSupported)
        ));
    }
}
