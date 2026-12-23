//! XFS internal-log v2 transactions and recovery.
//!
//! Records are encoded with the real 512-byte `xlog_rec_header`, native-endian
//! transaction/item descriptors, cycle stamps, and CRC32C. A commit is durable
//! only after the log record has been flushed; metadata is applied afterwards.
//! Recovery replays complete committed buffer and inode records and stops at a
//! clean unmount record. The tail advances after every successful metadata
//! flush, so already-durable records are not replayed over later data reuse.

use std::{collections::BTreeMap, sync::Arc};

use fs_abstraction::{BlockDevice, FsError, FsResult};
use xfs_rs::{
    log_format::{
        decode_record_header,
        encode_record,
        encode_unmount_record,
        is_unmount_record,
        pack_transaction,
        LogBufferItem,
        LogRecordHeader,
        LogTransaction,
        XLOG_FMT_LINUX_BE,
        XLOG_FMT_LINUX_LE,
        XLOG_HEADER_MAGIC,
        XLOG_HEADER_SIZE,
        XLOG_VERSION_2,
    },
    Superblock,
};

use crate::{
    io::{read_exact_at, write_exact_at},
    transaction::PreparedTransaction,
};

const BASIC_BLOCK_SIZE: u64 = 512;
const DEFAULT_ICLOG_SIZE: u32 = 32 * 1024;
/// Largest log record this implementation understands: one 32 KiB in-core log
/// buffer plus the 512-byte record header.
const MAX_RECORD_BYTES: u32 = XLOG_HEADER_SIZE as u32 + DEFAULT_ICLOG_SIZE;

#[derive(Debug)]
struct PositionedRecord {
    block: u32,
    header: LogRecordHeader,
    raw: Vec<u8>,
}

/// One decoded item inside a log record, for `journal` diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JournalItem {
    /// A metadata buffer image.
    Buffer {
        /// Absolute device address in 512-byte basic blocks.
        block: u64,
        bytes: usize,
        /// Buffer type name (`xfs_blft`).
        kind: String,
        /// Whether `XFS_BLF_INODE_BUF` is set.
        inode_buffer: bool,
        /// Dirty chunk count; zero means the complete buffer.
        dirty_chunks: usize,
    },
    /// An inode image.
    Inode {
        ino: u64,
        block: u64,
        fields: u32,
        bytes: u32,
    },
}

impl JournalItem {
    fn describe(&self) -> String {
        match self {
            Self::Buffer {
                block,
                bytes,
                kind,
                inode_buffer,
                dirty_chunks,
            } => format!(
                "buffer block {block} bytes {bytes} type {kind}{}{}",
                if *inode_buffer { " inode-buffer" } else { "" },
                if *dirty_chunks == 0 {
                    String::new()
                } else {
                    format!(" dirty-chunks {dirty_chunks}")
                },
            ),
            Self::Inode {
                ino,
                block,
                fields,
                bytes,
            } => format!("inode ino {ino} block {block} fields {fields:#x} bytes {bytes}"),
        }
    }
}

/// One record of the internal log.
#[derive(Debug, Clone)]
pub struct JournalRecord {
    /// 512-byte basic block where the record starts.
    pub block: u32,
    pub cycle: u32,
    pub lsn: u64,
    pub tail_lsn: u64,
    pub previous_block: u32,
    /// Payload length in bytes (`h_len`).
    pub payload_bytes: u32,
    pub num_logops: u32,
    /// Transaction IDs completed by this record.
    pub transaction_ids: Vec<u32>,
    /// This record ends with a clean-unmount transaction.
    pub unmount: bool,
    pub items: Vec<JournalItem>,
    /// Transaction still incomplete after this record, if any.
    pub pending_transaction: Option<u32>,
    /// Decoding problem for this record, if any.
    pub error: Option<String>,
}

impl JournalRecord {
    fn describe(&self) -> String {
        let mut text = format!(
            "record block {} cycle {} lsn {:#x} len {} numops {} prev {}",
            self.block,
            self.cycle,
            self.lsn,
            self.payload_bytes,
            self.num_logops,
            self.previous_block,
        );
        if self.unmount {
            text.push_str(" unmount");
        }
        if !self.transaction_ids.is_empty() {
            text.push_str(&format!(" tid {:?}", self.transaction_ids));
        }
        if let Some(tid) = self.pending_transaction {
            text.push_str(&format!(" pending-tid {tid}"));
        }
        if let Some(error) = &self.error {
            text.push_str(&format!(" decode-error {error}"));
        }
        for item in &self.items {
            text.push_str("\n  ");
            text.push_str(&item.describe());
        }
        text
    }
}

/// Read-only scan of the internal log; nothing is replayed.
#[derive(Debug, Clone, Default)]
pub struct JournalDump {
    pub records: Vec<JournalRecord>,
    /// Basic block after the newest record (the log head).
    pub head: u32,
    /// Cycle of the newest record.
    pub head_cycle: u32,
    /// Whether committed transactions are not covered by a clean unmount.
    pub needs_replay: bool,
}

impl JournalDump {
    /// Human-readable multi-line report.
    pub fn describe(&self) -> String {
        let mut text = if self.records.is_empty() {
            "internal log: no records (clean)".to_string()
        } else {
            format!(
                "internal log: {} record(s), head cycle {} block {}, needs replay: {}",
                self.records.len(),
                self.head_cycle,
                self.head,
                if self.needs_replay { "yes" } else { "no" },
            )
        };
        for record in &self.records {
            text.push('\n');
            text.push_str(&record.describe());
        }
        text
    }
}

/// Manages the single internal XFS log.
#[expect(dead_code, reason = "diagnostic and test helpers share this type")]
pub(crate) struct Journal {
    /// Data device: where replayed metadata is applied.
    device: Arc<dyn BlockDevice>,
    /// Device that holds the log (the data device for an internal log).
    log_device: Arc<dyn BlockDevice>,
    /// Size of `log_device` in bytes, used to bound log I/O.
    log_device_size: u64,
    superblock: Superblock,
    filesystem_size: u64,
    log_start_bytes: u64,
    log_size_bytes: u64,
    log_basic_blocks: u32,
    cycle: u32,
    head_block: u32,
    prev_block: u32,
    tail_lsn: u64,
    iclog_size: u32,
    next_tid: u32,
    poisoned: bool,
    /// Set by [`Self::recover`] when committed records had to be replayed.
    replayed: bool,
}

impl Journal {
    pub(crate) fn new(device: Arc<dyn BlockDevice>, superblock: Superblock) -> FsResult<Self> {
        Self::new_with_log(device.clone(), device, superblock)
    }

    /// Open a journal whose log lives on `log_device` (external log).
    ///
    /// `superblock.log_start == 0` selects the external log: the whole log
    /// device is the log. Otherwise the log is a region of the data device and
    /// `log_device` must be that same device.
    pub(crate) fn new_with_log(
        device: Arc<dyn BlockDevice>,
        log_device: Arc<dyn BlockDevice>,
        superblock: Superblock,
    ) -> FsResult<Self> {
        if superblock.log_blocks == 0 {
            return Err(FsError::NotSupported);
        }
        if superblock.log_start == 0 && Arc::ptr_eq(&device, &log_device) {
            return Err(FsError::NotSupported);
        }
        // XFS v4 filesystems may still use the original log format. This
        // journal implementation only understands log-v2 records.
        if !superblock.is_v5() && superblock.version & 0x0400 == 0 {
            return Err(FsError::NotSupported);
        }
        let filesystem_size = superblock.size_bytes()?;
        let log_device_size = log_device.size();
        let log_start_bytes = if superblock.log_start == 0 {
            // External log: the log device holds the log from byte 0.
            0
        } else {
            superblock
                .log_start
                .checked_mul(u64::from(superblock.block_size))
                .ok_or(FsError::ArithmeticOverflow)?
        };
        let log_size_bytes = u64::from(superblock.log_blocks)
            .checked_mul(u64::from(superblock.block_size))
            .ok_or(FsError::ArithmeticOverflow)?;
        let log_end = log_start_bytes
            .checked_add(log_size_bytes)
            .ok_or(FsError::ArithmeticOverflow)?;
        // An internal log must stay inside the data device; an external log
        // is bounded by its own device.
        let log_limit = if superblock.log_start == 0 {
            log_device_size
        } else {
            filesystem_size.min(log_device_size)
        };
        if log_end > log_limit || log_size_bytes < 2 * BASIC_BLOCK_SIZE {
            return Err(FsError::Corrupted);
        }
        let log_basic_blocks = u32::try_from(log_size_bytes / BASIC_BLOCK_SIZE)
            .map_err(|_| FsError::ArithmeticOverflow)?;

        Ok(Self {
            device,
            log_device,
            log_device_size,
            superblock,
            filesystem_size,
            log_start_bytes,
            log_size_bytes,
            log_basic_blocks,
            cycle: 1,
            head_block: 0,
            prev_block: u32::MAX,
            tail_lsn: 0,
            iclog_size: DEFAULT_ICLOG_SIZE,
            next_tid: 1,
            poisoned: false,
            replayed: false,
        })
    }

    #[allow(dead_code)]
    pub(crate) fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Whether [`Self::recover`] had to replay committed transactions, i.e. the
    /// volume was not cleanly unmounted.
    pub(crate) fn was_replayed(&self) -> bool {
        self.replayed
    }

    /// Scan the physical log, locate its head/tail, and replay committed
    /// transactions that have not been covered by a clean unmount.
    pub(crate) fn recover(&mut self) -> FsResult<()> {
        let records = self.scan()?;
        let Some(last) = records.last() else {
            // A freshly formatted log is zeroed and holds no records:
            // nothing to replay, and the next record starts at block 0.
            return Ok(());
        };
        // Records are ordered oldest to newest by (cycle, block). A log that
        // wrapped without a clean unmount still has records from the older
        // cycle, so replay the full tail-to-head range instead of dropping
        // them.
        let mut last_unmount = None;
        for (index, record) in records.iter().enumerate() {
            if is_unmount_record(&record.raw, self.superblock.uuid)? {
                last_unmount = Some(index);
            }
        }
        let replay_start = last_unmount.map(|index| index + 1).unwrap_or(0);
        let tail_lsn = if let Some(index) = last_unmount {
            Self::lsn_after(&records[index].header, self.log_basic_blocks)
        } else {
            records
                .iter()
                .map(|record| record.header.h_tail_lsn)
                .filter(|lsn| *lsn != 0)
                .min()
                .unwrap_or_else(|| records[0].header.h_lsn)
        };

        let replay: Vec<_> = records[replay_start..]
            .iter()
            .filter(|record| record.header.h_lsn >= tail_lsn)
            .collect();
        self.replayed = !replay.is_empty();
        for pair in replay.windows(2) {
            let after = Self::block_after(&pair[0].header, self.log_basic_blocks);
            let same_cycle = after != 0
                && pair[1].block == after
                && pair[1].header.h_cycle == pair[0].header.h_cycle;
            let wrapped = pair[1].block == 0
                && pair[1].header.h_cycle == pair[0].header.h_cycle.wrapping_add(1);
            if !(same_cycle || wrapped) || pair[1].header.h_prev_block != pair[0].block {
                return Err(FsError::Corrupted);
            }
        }

        let mut assembler = xfs_rs::log_format::LogTransactionAssembler::new();
        let mut max_tid: Option<u32> = None;
        // Collect every transaction first: the cancel table needs to look at
        // newer items before deciding whether an older one may be replayed.
        let mut collected: Vec<(u64, xfs_rs::log_format::LogTransaction)> = Vec::new();
        for record in replay {
            if record.header.h_fmt != Self::native_format() {
                return Err(FsError::NotSupported);
            }
            let recovered = assembler.process_record(&record.raw, self.superblock.uuid)?;
            if recovered.unmount {
                continue;
            }
            for transaction in recovered.transactions {
                collected.push((record.header.h_lsn, transaction));
            }
        }

        // Buffer cancel table: walk the log newest to oldest. A cancel item
        // hides every older item for the same block (the block was freed and
        // may have been reused), while items newer than the cancel were
        // already replayed. Inode items are not cancellable and are applied
        // in log order below.
        let mut cancelled = std::collections::BTreeSet::new();
        let mut skipped = std::collections::BTreeSet::new();
        for (tx_index, (_, transaction)) in collected.iter().enumerate().rev() {
            for (item_index, item) in transaction.items.iter().enumerate().rev() {
                if item.cancel || cancelled.contains(&item.block_num) {
                    skipped.insert((tx_index, item_index));
                }
                if item.cancel {
                    cancelled.insert(item.block_num);
                }
            }
        }

        for (tx_index, (lsn, transaction)) in collected.into_iter().enumerate() {
            max_tid = Some(max_tid.map_or(transaction.tid, |tid| tid.max(transaction.tid)));
            let items: Vec<xfs_rs::log_format::LogBufferItem> = transaction
                .items
                .into_iter()
                .enumerate()
                .filter(|(index, _)| !skipped.contains(&(tx_index, *index)))
                .map(|(_, item)| item)
                .collect();
            if items.is_empty() && transaction.inode_items.is_empty() {
                continue;
            }
            self.apply_items(&items, &transaction.inode_items, lsn)?;
        }
        if let Some(tid) = assembler.pending_tid() {
            max_tid = Some(max_tid.map_or(tid, |current| current.max(tid)));
        }
        if self.replayed {
            // The log may have restored an inode's link count while its
            // next-unlinked pointer still chains it into an AGI bucket.
            self.process_unlinked_inodes()?;
        }
        self.device.flush().map_err(|_| FsError::DiskError)?;

        let next = Self::lsn_after(&last.header, self.log_basic_blocks);
        self.cycle = (next >> 32) as u32;
        self.head_block = next as u32;
        self.prev_block = last.block;
        self.tail_lsn = tail_lsn;
        self.iclog_size = last.header.h_size;
        self.next_tid = max_tid.unwrap_or(0).wrapping_add(1);
        Ok(())
    }

    /// Append and force one committed transaction, then apply its metadata
    /// images. This is the one-batch form of [`Self::commit_group`].
    pub(crate) fn commit(
        &mut self,
        items: Vec<LogBufferItem>,
        inode_items: Vec<xfs_rs::log_format::LogInodeItem>,
    ) -> FsResult<u64> {
        if self.poisoned {
            return Err(FsError::ReadOnly);
        }
        if items.is_empty() && inode_items.is_empty() {
            return Ok(self.current_lsn());
        }
        self.commit_group(vec![PreparedTransaction::new(items, inode_items)])
    }

    /// Aggregate prepared metadata batches into one standard v2 checkpoint
    /// record and one transaction ID, force it once, then apply the merged
    /// metadata once. Shared buffer/inode targets are coalesced in preparation
    /// order with the last complete image winning. If application fails the
    /// journal is poisoned so remount recovery can finish the group.
    pub(crate) fn commit_group(&mut self, transactions: Vec<PreparedTransaction>) -> FsResult<u64> {
        if self.poisoned {
            return Err(FsError::ReadOnly);
        }
        if transactions
            .iter()
            .all(|transaction| transaction.items.is_empty() && transaction.inode_items.is_empty())
        {
            return Ok(self.current_lsn());
        }

        let tid = self.next_tid;
        let mut items: Vec<LogBufferItem> = Vec::new();
        let mut inode_items: Vec<xfs_rs::log_format::LogInodeItem> = Vec::new();
        let mut buffer_indices = BTreeMap::<u64, usize>::new();
        let mut inode_indices = BTreeMap::<u64, usize>::new();
        for transaction in &transactions {
            for item in &transaction.items {
                if let Some(&index) = buffer_indices.get(&item.block_num) {
                    if items[index].data.len() != item.data.len() {
                        return Err(FsError::InvalidArgument);
                    }
                    items[index] = item.clone();
                    // Earlier batches may have dirtied chunks absent from the
                    // last batch's relative bitmap. Log the complete final
                    // image.
                    items[index].dirty_chunks.clear();
                } else {
                    items.try_reserve(1).map_err(|_| FsError::OutOfMemory)?;
                    buffer_indices.insert(item.block_num, items.len());
                    items.push(item.clone());
                }
            }
            for item in &transaction.inode_items {
                if let Some(&index) = inode_indices.get(&item.ino) {
                    // Writer-prepared inode items are complete images, so the
                    // last item also carries the final data-fork fields.
                    inode_items[index] = item.clone();
                } else {
                    inode_items
                        .try_reserve(1)
                        .map_err(|_| FsError::OutOfMemory)?;
                    inode_indices.insert(item.ino, inode_items.len());
                    inode_items.push(item.clone());
                }
            }
        }
        let tx = LogTransaction {
            tid,
            items,
            inode_items,
        };
        let payloads = pack_transaction(&tx, tid, self.iclog_size)?;
        let mut framed = Vec::with_capacity(payloads.len());
        let mut cycle = self.cycle;
        let mut block = self.head_block;
        let mut prev = self.prev_block;
        for payload in &payloads {
            let record_blocks = u32::try_from(
                (XLOG_HEADER_SIZE + payload.payload.len()) / BASIC_BLOCK_SIZE as usize,
            )
            .map_err(|_| FsError::ArithmeticOverflow)?;
            if u64::from(block) + u64::from(record_blocks) > u64::from(self.log_basic_blocks) {
                cycle = cycle.wrapping_add(1);
                if cycle == 0 || cycle == XLOG_HEADER_MAGIC {
                    return Err(FsError::NotSupported);
                }
                block = 0;
            }
            let raw = encode_record(
                payload,
                cycle,
                block,
                prev,
                self.tail_lsn,
                self.superblock.uuid,
                self.iclog_size,
                Self::native_format(),
            )?;
            framed.push((cycle, block, record_blocks, raw));
            prev = block;
            match block.checked_add(record_blocks) {
                Some(next) if next < self.log_basic_blocks => block = next,
                _ => {
                    cycle = cycle.wrapping_add(1);
                    if cycle == 0 || cycle == XLOG_HEADER_MAGIC {
                        return Err(FsError::NotSupported);
                    }
                    block = 0;
                }
            }
        }
        let (first_cycle, first_block, ..) = framed.first().ok_or(FsError::InvalidArgument)?;
        let lsn = (u64::from(*first_cycle) << 32) | u64::from(*first_block);

        for (_, record_block, _, record) in &framed {
            let offset = self
                .log_start_bytes
                .checked_add(u64::from(*record_block) * BASIC_BLOCK_SIZE)
                .ok_or(FsError::ArithmeticOverflow)?;
            if let Err(error) = write_exact_at(
                self.log_device.as_ref(),
                offset,
                record,
                self.log_device_size,
            ) {
                self.poisoned = true;
                return Err(error);
            }
        }
        if self.log_device.flush().is_err() {
            self.poisoned = true;
            return Err(FsError::DiskError);
        }

        if let Err(error) = self.apply_items(&tx.items, &tx.inode_items, lsn) {
            self.poisoned = true;
            return Err(error);
        }
        if self.device.flush().is_err() {
            self.poisoned = true;
            return Err(FsError::DiskError);
        }

        let (last_cycle, last_block, last_blocks, _) =
            framed.last().ok_or(FsError::InvalidArgument)?;
        self.advance(*last_cycle, *last_block, *last_blocks, tid);
        Ok(lsn)
    }

    /// Force all metadata and append a clean unmount record. The caller must
    /// have no active transactions.
    pub(crate) fn shutdown(&mut self) -> FsResult<()> {
        if self.poisoned {
            return Err(FsError::ReadOnly);
        }
        self.device.flush().map_err(|_| FsError::DiskError)?;
        let tid = self.next_tid;
        let build = |cycle: u32, block: u32| {
            encode_unmount_record(
                cycle,
                block,
                self.prev_block,
                self.tail_lsn,
                self.superblock.uuid,
                self.iclog_size,
                Self::native_format(),
                tid,
            )
        };
        let (cycle, start_block, record) = self.frame_record(build)?;
        let record_blocks = u32::try_from(record.len() as u64 / BASIC_BLOCK_SIZE)
            .map_err(|_| FsError::ArithmeticOverflow)?;
        let offset = self
            .log_start_bytes
            .checked_add(u64::from(start_block) * BASIC_BLOCK_SIZE)
            .ok_or(FsError::ArithmeticOverflow)?;
        write_exact_at(
            self.log_device.as_ref(),
            offset,
            &record,
            self.log_device_size,
        )?;
        self.log_device.flush().map_err(|_| FsError::DiskError)?;
        self.advance(cycle, start_block, record_blocks, tid);
        Ok(())
    }

    /// Encode a record at the current head, wrapping to block 0 of the next
    /// cycle when it would run past the end of the log.
    fn frame_record(
        &self,
        build: impl Fn(u32, u32) -> FsResult<Vec<u8>>,
    ) -> FsResult<(u32, u32, Vec<u8>)> {
        let record = build(self.cycle, self.head_block)?;
        let record_blocks = u32::try_from(record.len() as u64 / BASIC_BLOCK_SIZE)
            .map_err(|_| FsError::ArithmeticOverflow)?;
        if record_blocks == 0 || record_blocks > self.log_basic_blocks {
            return Err(FsError::NoSpace);
        }
        if u64::from(self.head_block) + u64::from(record_blocks) <= u64::from(self.log_basic_blocks)
        {
            return Ok((self.cycle, self.head_block, record));
        }

        // The record does not fit in the remaining space: start over at the
        // beginning of the log with the next cycle number. A wrapping cycle of
        // 0 or of the header magic would make the record look erased.
        let cycle = self.cycle.wrapping_add(1);
        if cycle == 0 || cycle == XLOG_HEADER_MAGIC {
            return Err(FsError::NotSupported);
        }
        Ok((cycle, 0, build(cycle, 0)?))
    }

    /// Account for a durable record and move the head past it.
    fn advance(&mut self, cycle: u32, start_block: u32, record_blocks: u32, tid: u32) {
        let end = u64::from(start_block) + u64::from(record_blocks);
        if end >= u64::from(self.log_basic_blocks) {
            self.cycle = cycle.wrapping_add(1);
            self.head_block = 0;
        } else {
            self.cycle = cycle;
            self.head_block = end as u32;
        }
        self.prev_block = start_block;
        // The tail is checkpointed synchronously to the head, so everything
        // before it is already durable and may be reclaimed.
        self.tail_lsn = (u64::from(self.cycle) << 32) | u64::from(self.head_block);
        self.next_tid = tid.wrapping_add(1);
    }

    /// Decode every record without replaying anything.
    ///
    /// A record that cannot be decoded keeps its header and records the error;
    /// decoding stops there because later records may continue its
    /// transaction.
    pub(crate) fn dump(&self) -> FsResult<JournalDump> {
        let records = self.scan()?;
        let mut dump = JournalDump::default();
        let mut assembler = xfs_rs::log_format::LogTransactionAssembler::new();
        for record in &records {
            let mut summary = JournalRecord {
                block: record.block,
                cycle: record.header.h_cycle,
                lsn: record.header.h_lsn,
                tail_lsn: record.header.h_tail_lsn,
                previous_block: record.header.h_prev_block,
                payload_bytes: record.header.h_len,
                num_logops: record.header.h_num_logops,
                transaction_ids: Vec::new(),
                unmount: false,
                items: Vec::new(),
                pending_transaction: None,
                error: None,
            };
            match assembler.process_record(&record.raw, self.superblock.uuid) {
                Ok(recovered) => {
                    summary.unmount = recovered.unmount;
                    for transaction in recovered.transactions {
                        summary.transaction_ids.push(transaction.tid);
                        for item in transaction.items {
                            summary.items.push(JournalItem::Buffer {
                                block: item.block_num,
                                bytes: item.data.len(),
                                kind: format!("{:?}", item.buffer_type),
                                inode_buffer: item.inode_buffer,
                                dirty_chunks: item.dirty_chunks.len(),
                            });
                        }
                        for item in transaction.inode_items {
                            summary.items.push(JournalItem::Inode {
                                ino: item.ino,
                                block: item.block_num,
                                fields: item.fields,
                                bytes: u32::from(item.dsize),
                            });
                        }
                    }
                    summary.pending_transaction = assembler.pending_tid();
                }
                Err(error) => {
                    // Keep dumping: later records may start fresh
                    // transactions even if this one is undecodable.
                    summary.error = Some(format!("{error:?}"));
                    assembler = xfs_rs::log_format::LogTransactionAssembler::new();
                }
            }
            dump.records.push(summary);
        }

        if let Some(last) = records.last() {
            let next = Self::lsn_after(&last.header, self.log_basic_blocks);
            dump.head_cycle = (next >> 32) as u32;
            dump.head = next as u32;
        }
        let mut last_unmount = None;
        for (index, record) in records.iter().enumerate() {
            if is_unmount_record(&record.raw, self.superblock.uuid)? {
                last_unmount = Some(index);
            }
        }
        dump.needs_replay = records.len() > last_unmount.map_or(0, |index| index + 1);
        Ok(dump)
    }

    pub(crate) fn current_lsn(&self) -> u64 {
        (u64::from(self.cycle) << 32) | u64::from(self.head_block)
    }

    fn native_format() -> u32 {
        if cfg!(target_endian = "little") {
            XLOG_FMT_LINUX_LE
        } else {
            XLOG_FMT_LINUX_BE
        }
    }

    /// Walk the log from its first block and collect the records that frame
    /// correctly.
    ///
    /// Records are framed by `h_len` (the payload length) plus their 512-byte
    /// header, so the walk jumps from one record to the next instead of probing
    /// every basic block. A torn write cannot start a record: such blocks are
    /// skipped. A well-framed header that this implementation cannot decode is
    /// an error when it is the newest record, because silently dropping it
    /// would report a committed transaction as clean.
    fn scan(&self) -> FsResult<Vec<PositionedRecord>> {
        let mut records = Vec::new();
        let mut newest_unsupported: Option<(u32, u32)> = None;
        let mut block = 0u32;
        while block < self.log_basic_blocks {
            let offset = self
                .log_start_bytes
                .checked_add(u64::from(block) * BASIC_BLOCK_SIZE)
                .ok_or(FsError::ArithmeticOverflow)?;
            let mut prefix = [0u8; 16];
            read_exact_at(
                self.log_device.as_ref(),
                offset,
                &mut prefix,
                self.log_device_size,
            )?;
            let cycle = u32::from_be_bytes([prefix[4], prefix[5], prefix[6], prefix[7]]);
            if u32::from_be_bytes([prefix[0], prefix[1], prefix[2], prefix[3]]) != XLOG_HEADER_MAGIC
                || u32::from_be_bytes([prefix[8], prefix[9], prefix[10], prefix[11]])
                    != XLOG_VERSION_2
                || cycle == 0
                || cycle == XLOG_HEADER_MAGIC
            {
                block += 1;
                continue;
            }

            let payload_len = u32::from_be_bytes([prefix[12], prefix[13], prefix[14], prefix[15]]);
            // A record is one 512-byte header plus `payload_len` bytes, a whole
            // number of basic blocks, and must fit before the end of the log.
            let record_blocks = 1 + payload_len / BASIC_BLOCK_SIZE as u32;
            if payload_len == 0
                || !payload_len.is_multiple_of(BASIC_BLOCK_SIZE as u32)
                || u64::from(block) + u64::from(record_blocks) > u64::from(self.log_basic_blocks)
            {
                block += 1;
                continue;
            }
            let record_len = XLOG_HEADER_SIZE as u32 + payload_len;

            if record_len > MAX_RECORD_BYTES {
                if newest_unsupported.is_none_or(|(seen_cycle, seen_block)| {
                    (cycle, block) > (seen_cycle, seen_block)
                }) {
                    newest_unsupported = Some((cycle, block));
                }
                block += record_blocks;
                continue;
            }

            let mut raw = vec![0u8; record_len as usize];
            read_exact_at(
                self.log_device.as_ref(),
                offset,
                &mut raw,
                self.log_device_size,
            )?;
            let header = match decode_record_header(&raw, self.superblock.uuid) {
                Ok(header) => header,
                Err(_) => {
                    block += 1;
                    continue;
                }
            };
            records.push(PositionedRecord { block, header, raw });

            block += record_blocks;
        }

        records.sort_by_key(|record| (record.header.h_cycle, record.block));
        if let Some((cycle, block)) = newest_unsupported {
            let newer_than_records = records
                .last()
                .is_none_or(|last| (cycle, block) > (last.header.h_cycle, last.block));
            if newer_than_records {
                return Err(FsError::NotSupported);
            }
        }
        Ok(records)
    }

    /// Whether the log holds transactions that a mount must replay.
    ///
    /// Used to warn on read-only mounts, which never replay the log.
    pub(crate) fn log_needs_replay(&self) -> FsResult<bool> {
        let records = self.scan()?;
        let mut last_unmount = None;
        for (index, record) in records.iter().enumerate() {
            if is_unmount_record(&record.raw, self.superblock.uuid)? {
                last_unmount = Some(index);
            }
        }
        Ok(records.len() > last_unmount.map_or(0, |index| index + 1))
    }

    /// Reconcile the AGI unlinked buckets with inode link counts after
    /// replay.
    ///
    /// Each bucket is a circular list of AG-relative inode numbers linked by
    /// `di_next_unlinked`. An inode whose link count is non-zero no longer
    /// belongs on the list (its link was restored), so it is dropped; the
    /// remaining inodes are re-chained in order. A malformed chain fails
    /// closed instead of being "repaired" into something else.
    fn process_unlinked_inodes(&self) -> FsResult<()> {
        const NULL_AGINO: u32 = u32::MAX;
        const BUCKETS: usize = 64;
        const MAX_CHAIN: usize = 1 << 20;

        for ag in 0..self.superblock.ag_count {
            let agi_offset = self
                .superblock
                .ag_offset(ag)?
                .checked_add(2 * u64::from(self.superblock.sector_size))
                .ok_or(FsError::ArithmeticOverflow)?;
            let mut agi_raw = vec![0u8; self.superblock.sector_size as usize];
            read_exact_at(
                self.device.as_ref(),
                agi_offset,
                &mut agi_raw,
                self.filesystem_size,
            )?;
            let mut agi = xfs_rs::AgInodeHeader::parse(&agi_raw)?;
            let mut changed = false;
            for (bucket, slot) in agi.unlinked.iter_mut().enumerate() {
                let head = *slot;
                if head == NULL_AGINO {
                    continue;
                }
                // Walk the circular chain once, remembering link counts.
                let mut chain: Vec<(u32, u32)> = Vec::new(); // (agino, nlink)
                let mut current = head;
                loop {
                    if chain.len() >= MAX_CHAIN {
                        return Err(FsError::Corrupted);
                    }
                    if current as usize % BUCKETS != bucket {
                        return Err(FsError::Corrupted);
                    }
                    let (nlink, next) = self.read_unlinked_inode(ag, current)?;
                    chain.push((current, nlink));
                    if next == head {
                        break;
                    }
                    if next == NULL_AGINO {
                        return Err(FsError::Corrupted);
                    }
                    current = next;
                }

                let kept: Vec<u32> = chain
                    .iter()
                    .filter(|(_, nlink)| *nlink == 0)
                    .map(|(agino, _)| *agino)
                    .collect();
                for (agino, nlink) in &chain {
                    if *nlink != 0 {
                        self.patch_next_unlinked(ag, *agino, NULL_AGINO)?;
                        changed = true;
                    }
                }
                if kept.is_empty() {
                    if head != NULL_AGINO {
                        *slot = NULL_AGINO;
                        changed = true;
                    }
                    continue;
                }
                for (index, agino) in kept.iter().enumerate() {
                    let next = kept[(index + 1) % kept.len()];
                    self.patch_next_unlinked(ag, *agino, next)?;
                }
                if *slot != kept[0] {
                    *slot = kept[0];
                    changed = true;
                }
            }
            if changed {
                let raw = agi.apply_to_sector(&agi_raw, self.superblock.is_v5())?;
                write_exact_at(self.device.as_ref(), agi_offset, &raw, self.filesystem_size)?;
            }
        }
        Ok(())
    }

    /// Byte offset of one inode inside its allocation group.
    fn inode_offset_in_ag(&self, ag: u32, agino: u32) -> FsResult<u64> {
        let inopblog = u32::from(self.superblock.inode_per_block_log);
        let block = u64::from(agino >> inopblog);
        let slot = u64::from(agino & ((1u32 << inopblog) - 1));
        self.superblock
            .ag_offset(ag)?
            .checked_add(block * u64::from(self.superblock.block_size))
            .and_then(|value| value.checked_add(slot * u64::from(self.superblock.inode_size)))
            .ok_or(FsError::ArithmeticOverflow)
    }

    /// Link count and next-unlinked pointer of an inode.
    fn read_unlinked_inode(&self, ag: u32, agino: u32) -> FsResult<(u32, u32)> {
        let offset = self.inode_offset_in_ag(ag, agino)?;
        let mut raw = vec![0u8; self.superblock.inode_size as usize];
        read_exact_at(self.device.as_ref(), offset, &mut raw, self.filesystem_size)?;
        let inode = xfs_rs::Inode::parse_with_features(
            &raw,
            self.superblock.inode_size as usize,
            self.superblock.features_incompat,
        )?;
        Ok((inode.core.nlink, inode.core.next_unlinked))
    }

    /// Rewrite `di_next_unlinked` of one inode (and its CRC).
    fn patch_next_unlinked(&self, ag: u32, agino: u32, next: u32) -> FsResult<()> {
        let offset = self.inode_offset_in_ag(ag, agino)?;
        let inode_size = self.superblock.inode_size as usize;
        let mut raw = vec![0u8; inode_size];
        read_exact_at(self.device.as_ref(), offset, &mut raw, self.filesystem_size)?;
        raw[0x60..0x64].copy_from_slice(&next.to_be_bytes());
        if self.superblock.is_v5() {
            xfs_rs::crc::recalculate_crc_le(&mut raw, 0x64).ok_or(FsError::BufferTooSmall)?;
        }
        write_exact_at(self.device.as_ref(), offset, &raw, self.filesystem_size)
    }

    fn apply_items(
        &self,
        items: &[LogBufferItem],
        inode_items: &[xfs_rs::log_format::LogInodeItem],
        lsn: u64,
    ) -> FsResult<()> {
        for item in items {
            if item.cancel {
                // The buffer is being freed; the cancel table in `recover`
                // decides what happens to older items for the same block.
                continue;
            }
            let offset = item
                .block_num
                .checked_mul(BASIC_BLOCK_SIZE)
                .ok_or(FsError::ArithmeticOverflow)?;
            let mut raw = vec![0u8; item.data.len()];
            read_exact_at(self.device.as_ref(), offset, &mut raw, self.filesystem_size)?;
            if let Some(lsn_offset) = Self::metadata_lsn_offset(item.buffer_type, &raw) {
                if let Some(field) = raw.get(lsn_offset..lsn_offset + 8) {
                    let on_disk =
                        u64::from_be_bytes(field.try_into().map_err(|_| FsError::Corrupted)?);
                    if on_disk != 0 && on_disk >= lsn {
                        // The metadata was already written back after this
                        // item was logged; replaying it would roll the
                        // buffer back.
                        continue;
                    }
                }
            }
            if item.dirty_chunks.is_empty() {
                raw.copy_from_slice(&item.data);
            } else {
                for &chunk in &item.dirty_chunks {
                    let start = chunk.checked_mul(128).ok_or(FsError::ArithmeticOverflow)?;
                    let end = start.checked_add(128).ok_or(FsError::ArithmeticOverflow)?;
                    let source = item.data.get(start..end).ok_or(FsError::Corrupted)?;
                    let destination = raw.get_mut(start..end).ok_or(FsError::Corrupted)?;
                    destination.copy_from_slice(source);
                }
            }
            write_exact_at(self.device.as_ref(), offset, &raw, self.filesystem_size)?;
        }
        for item in inode_items {
            let offset = item
                .block_num
                .checked_mul(BASIC_BLOCK_SIZE)
                .ok_or(FsError::ArithmeticOverflow)?;
            let len = usize::try_from(item.buffer_len)
                .ok()
                .and_then(|blocks| blocks.checked_mul(BASIC_BLOCK_SIZE as usize))
                .ok_or(FsError::ArithmeticOverflow)?;
            let mut raw = vec![0u8; len];
            read_exact_at(self.device.as_ref(), offset, &mut raw, self.filesystem_size)?;
            item.apply_to_disk(&mut raw, self.superblock.inode_size as usize, lsn)?;
            write_exact_at(self.device.as_ref(), offset, &raw, self.filesystem_size)?;
        }
        Ok(())
    }

    /// Byte offset of the on-disk LSN field of a metadata buffer, when the
    /// buffer's magic identifies a structure that has one at a fixed location.
    ///
    /// The magic check matters: a buffer type covers many block layouts, and
    /// reading an LSN from the wrong offset could wrongly skip a needed
    /// replay. Inode clusters are validated per inode by the inode replay
    /// path and are therefore not listed here.
    fn metadata_lsn_offset(
        buffer_type: xfs_rs::log_format::LogBufferType,
        raw: &[u8],
    ) -> Option<usize> {
        use xfs_rs::log_format::LogBufferType;

        let magic = raw
            .get(..4)
            .map(|bytes| u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))?;
        match buffer_type {
            LogBufferType::Sb if magic == xfs_rs::XFS_SB_MAGIC => Some(0xF0),
            LogBufferType::Agf if magic == xfs_rs::XFS_AGF_MAGIC => Some(0xD0),
            LogBufferType::Agi if magic == xfs_rs::XFS_AGI_MAGIC => Some(0x140),
            LogBufferType::Btree
                if matches!(
                    magic,
                    xfs_rs::XFS_ABTB_MAGIC
                        | xfs_rs::XFS_ABTB_CRC_MAGIC
                        | xfs_rs::XFS_ABTC_MAGIC
                        | xfs_rs::XFS_ABTC_CRC_MAGIC
                        | xfs_rs::XFS_IBT_MAGIC
                        | xfs_rs::XFS_IBT_CRC_MAGIC
                        | xfs_rs::XFS_FIBT_MAGIC
                        | xfs_rs::XFS_FIBT_CRC_MAGIC
                        | xfs_rs::XFS_RMAP_CRC_MAGIC
                        | xfs_rs::XFS_REFCOUNT_CRC_MAGIC
                        | xfs_rs::XFS_BMAP_MAGIC
                        | xfs_rs::XFS_BMAP_CRC_MAGIC
                ) =>
            {
                Some(0x18)
            }
            _ => None,
        }
    }

    fn block_after(header: &LogRecordHeader, log_blocks: u32) -> u32 {
        // A record is one 512-byte header block followed by `h_len` payload
        // bytes; `h_len` itself excludes the header.
        let blocks = 1 + header.h_len.div_ceil(BASIC_BLOCK_SIZE as u32);
        let end = u64::from(header.h_lsn as u32) + u64::from(blocks);
        if end >= u64::from(log_blocks) {
            0
        } else {
            end as u32
        }
    }

    fn lsn_after(header: &LogRecordHeader, log_blocks: u32) -> u64 {
        let block = Self::block_after(header, log_blocks);
        let cycle = if block == 0 {
            header.h_cycle.wrapping_add(1)
        } else {
            header.h_cycle
        };
        (u64::from(cycle) << 32) | u64::from(block)
    }
}

/// Read-only structural dump of the internal log of `device`.
///
/// Unlike a writable mount, this never replays records or writes to the
/// device.
pub fn dump_internal_log(
    device: Arc<dyn BlockDevice>,
    superblock: Superblock,
) -> FsResult<JournalDump> {
    Journal::new(device, superblock)?.dump()
}

#[cfg(test)]
mod tests {
    use std::sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc,
        Mutex,
    };

    use fs_abstraction::BlockDevice;
    use xfs_rs::log_format::{encode_transaction, LogBufferType, XLOG_FMT_LINUX_LE};

    use super::*;

    struct Device {
        data: Mutex<Vec<u8>>,
        flush_calls: AtomicUsize,
        log_writes: AtomicUsize,
        fail_write_at: AtomicU64,
    }

    impl Device {
        fn new() -> Arc<Self> {
            let device = Arc::new(Self {
                data: Mutex::new(vec![0u8; 4096 * 128]),
                flush_calls: AtomicUsize::new(0),
                log_writes: AtomicUsize::new(0),
                fail_write_at: AtomicU64::new(u64::MAX),
            });
            // A real allocation group always has its AGI header, and the
            // unlinked-list pass after every replay validates it.
            write_agi(&device, [u32::MAX; 64]);
            device
        }
    }

    impl BlockDevice for Device {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> FsResult<usize> {
            let data = self.data.lock().unwrap();
            let offset = usize::try_from(offset).map_err(|_| FsError::InvalidArgument)?;
            let len = buf.len().min(data.len().saturating_sub(offset));
            buf[..len].copy_from_slice(&data[offset..offset + len]);
            Ok(len)
        }

        fn write_at(&self, offset: u64, input: &[u8]) -> FsResult<usize> {
            if self.fail_write_at.load(Ordering::SeqCst) == offset {
                return Err(FsError::DiskError);
            }
            if (16 * 4096..32 * 4096).contains(&offset) {
                self.log_writes.fetch_add(1, Ordering::SeqCst);
            }
            let mut data = self.data.lock().unwrap();
            let offset = usize::try_from(offset).map_err(|_| FsError::InvalidArgument)?;
            data[offset..offset + input.len()].copy_from_slice(input);
            Ok(input.len())
        }

        fn size(&self) -> u64 {
            self.data.lock().unwrap().len() as u64
        }

        fn supports_write(&self) -> bool {
            true
        }

        fn flush(&self) -> FsResult<()> {
            self.flush_calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    fn superblock() -> Superblock {
        let mut raw = vec![0u8; 512];
        raw[0..4].copy_from_slice(&0x5846_5342u32.to_be_bytes());
        raw[4..8].copy_from_slice(&4096u32.to_be_bytes());
        raw[8..16].copy_from_slice(&128u64.to_be_bytes());
        raw[0x30..0x38].copy_from_slice(&16u64.to_be_bytes());
        raw[0x38..0x40].copy_from_slice(&128u64.to_be_bytes());
        raw[0x54..0x58].copy_from_slice(&128u32.to_be_bytes());
        raw[0x58..0x5C].copy_from_slice(&1u32.to_be_bytes());
        raw[0x60..0x64].copy_from_slice(&32u32.to_be_bytes());
        raw[0x64..0x66].copy_from_slice(&5u16.to_be_bytes());
        raw[0x66..0x68].copy_from_slice(&512u16.to_be_bytes());
        raw[0x68..0x6A].copy_from_slice(&512u16.to_be_bytes());
        raw[0x6A..0x6C].copy_from_slice(&8u16.to_be_bytes());
        raw[0x78] = 12;
        raw[0x79] = 9;
        raw[0x7A] = 9;
        raw[0x7B] = 3;
        raw[0x7C] = 7;
        raw[0x20..0x30].fill(0xA5);
        Superblock::parse(&raw).unwrap()
    }

    #[test]
    fn recovery_preserves_chunks_absent_from_the_dirty_bitmap() {
        let device = Device::new();
        let target = 4 * 512;
        {
            let mut data = device.data.lock().unwrap();
            data[target..target + 128].fill(0x11);
            data[target + 128..target + 256].fill(0x22);
            data[target + 256..target + 384].fill(0x33);
            data[target + 384..target + 512].fill(0x44);
        }
        let mut logged = vec![0u8; 512];
        logged[..128].fill(0xA1);
        logged[128..256].fill(0xFF);
        logged[256..384].fill(0xA3);
        logged[384..].fill(0xFF);
        let seed = encode_transaction(
            &LogTransaction {
                tid: 1,
                items: vec![LogBufferItem {
                    block_num: 4,
                    data: logged,
                    buffer_type: LogBufferType::Btree,
                    inode_buffer: false,
                    cancel: false,
                    dirty_chunks: vec![0, 2],
                }],
                inode_items: Vec::new(),
            },
            1,
            0,
            u32::MAX,
            0,
            [0xA5; 16],
            DEFAULT_ICLOG_SIZE,
            XLOG_FMT_LINUX_LE,
            1,
        )
        .unwrap();
        write_exact_at(device.as_ref(), 16 * 4096, &seed, 4096 * 128).unwrap();

        let mut journal = Journal::new(device.clone(), superblock()).unwrap();
        journal.recover().unwrap();
        let data = device.data.lock().unwrap();
        assert_eq!(&data[target..target + 128], &[0xA1; 128]);
        assert_eq!(&data[target + 128..target + 256], &[0x22; 128]);
        assert_eq!(&data[target + 256..target + 384], &[0xA3; 128]);
        assert_eq!(&data[target + 384..target + 512], &[0x44; 128]);
    }

    #[test]
    fn recovery_replays_logical_inode_items() {
        let device = Device::new();
        let mut core = xfs_rs::inode_alloc::create_empty_inode_core_at(
            0o100644,
            0,
            0,
            3,
            42,
            &[0xA5; 16],
            true,
            1_700_000_000,
            0,
        )
        .unwrap();
        core.size = 8192;
        core.nblocks = 16;
        core.format = xfs_rs::InodeFormat::Extents;
        core.nextents = 1;
        let extent = xfs_rs::Extent {
            file_offset: 0,
            start_block: 1234,
            block_count: 2,
            is_unwritten: false,
        };
        let inode = xfs_rs::Inode {
            core,
            data_fork: xfs_rs::DataFork::Extents(vec![extent]),
        };
        let item =
            xfs_rs::log_format::LogInodeItem::from_inode(&inode, 42, 4, 8, 0, 512, 99).unwrap();
        let mut target = vec![0u8; 4096];
        item.apply_to_disk(&mut target, 512, 99).unwrap();
        target[0x38..0x40].copy_from_slice(&1u64.to_be_bytes());
        write_exact_at(device.as_ref(), 4 * 512, &target, 4096 * 128).unwrap();
        let seed = encode_transaction(
            &LogTransaction {
                tid: 1,
                items: Vec::new(),
                inode_items: vec![item],
            },
            1,
            0,
            u32::MAX,
            0,
            [0xA5; 16],
            DEFAULT_ICLOG_SIZE,
            XLOG_FMT_LINUX_LE,
            1,
        )
        .unwrap();
        write_exact_at(device.as_ref(), 16 * 4096, &seed, 4096 * 128).unwrap();

        let mut journal = Journal::new(device.clone(), superblock()).unwrap();
        journal.recover().unwrap();
        let mut recovered = vec![0u8; 4096];
        read_exact_at(device.as_ref(), 4 * 512, &mut recovered, 4096 * 128).unwrap();
        let parsed = xfs_rs::Inode::parse(&recovered[..512], 512).unwrap();
        assert_eq!(parsed.core.size, 8192);
        assert_eq!(parsed.core.lsn, 1 << 32);
        assert!(parsed.verify_crc(&recovered[..512], 512).is_ok());
        match parsed.data_fork {
            xfs_rs::DataFork::Extents(extents) => assert_eq!(extents, vec![extent]),
            other => panic!("unexpected data fork: {other:?}"),
        }
    }

    fn cancel_record(tid: u32, block: u32, target: u64, byte: u8, prev_block: u32) -> Vec<u8> {
        encode_transaction(
            &LogTransaction {
                tid,
                items: vec![LogBufferItem {
                    block_num: target,
                    data: vec![byte; 512],
                    buffer_type: LogBufferType::Btree,
                    inode_buffer: false,
                    cancel: true,
                    dirty_chunks: Vec::new(),
                }],
                inode_items: Vec::new(),
            },
            1,
            block,
            prev_block,
            0,
            [0xA5; 16],
            DEFAULT_ICLOG_SIZE,
            XLOG_FMT_LINUX_LE,
            tid,
        )
        .unwrap()
    }

    fn commit_record(tid: u32, block: u32, target: u64, byte: u8, prev_block: u32) -> Vec<u8> {
        encode_transaction(
            &LogTransaction {
                tid,
                items: vec![LogBufferItem {
                    block_num: target,
                    data: vec![byte; 512],
                    buffer_type: LogBufferType::Btree,
                    inode_buffer: false,
                    cancel: false,
                    dirty_chunks: Vec::new(),
                }],
                inode_items: Vec::new(),
            },
            1,
            block,
            prev_block,
            0,
            [0xA5; 16],
            DEFAULT_ICLOG_SIZE,
            XLOG_FMT_LINUX_LE,
            tid,
        )
        .unwrap()
    }

    /// Every remount must resume exactly after the last record. An off-by-one
    /// head position overwrites the previous record and recovery then drops its
    /// transaction.
    #[test]
    fn successive_remounts_append_without_overlapping_records() {
        let device = Device::new();
        let superblock = superblock();
        let log_start = Journal::new(device.clone(), superblock.clone())
            .unwrap()
            .log_start_bytes;

        let seed = commit_record(1, 0, 20, 0xAA, u32::MAX);
        write_exact_at(device.as_ref(), log_start, &seed, device.size()).unwrap();

        let mut previous_head = None;
        for round in 0..3u8 {
            let mut journal = Journal::new(device.clone(), superblock.clone()).unwrap();
            journal.recover().unwrap();
            if let Some((cycle, block)) = previous_head {
                assert_eq!(
                    (journal.cycle, journal.head_block),
                    (cycle, block),
                    "recovery must resume exactly after the last record, not inside it"
                );
            }
            let record = 21 + u64::from(round);
            journal
                .commit(
                    vec![LogBufferItem {
                        block_num: record,
                        data: vec![0x40 + round; 512],
                        buffer_type: LogBufferType::Btree,
                        inode_buffer: false,
                        cancel: false,
                        dirty_chunks: Vec::new(),
                    }],
                    Vec::new(),
                )
                .unwrap();
            previous_head = Some((journal.cycle, journal.head_block));
            // Dropped without shutdown(), like a crash.
        }

        let mut reopened = Journal::new(device.clone(), superblock).unwrap();
        reopened.recover().unwrap();
        let data = device.data.lock().unwrap();
        assert_eq!(&data[20 * 512..21 * 512], &[0xAA; 512]);
        for round in 0..3u8 {
            let record = (21 + u64::from(round)) as usize * 512;
            assert_eq!(&data[record..record + 512], &[0x40 + round; 512]);
        }
    }

    #[test]
    fn commit_wraps_to_the_next_cycle_at_the_end_of_the_log() {
        let device = Device::new();
        let superblock = superblock();
        let mut journal = Journal::new(device.clone(), superblock.clone()).unwrap();

        journal.cycle = 7;
        journal.head_block = journal.log_basic_blocks - 1;
        journal.prev_block = u32::MAX;
        journal.tail_lsn = (7u64 << 32) | u64::from(journal.log_basic_blocks - 1);

        let lsn = journal
            .commit(
                vec![LogBufferItem {
                    block_num: 30,
                    data: vec![0x77; 512],
                    buffer_type: LogBufferType::Btree,
                    inode_buffer: false,
                    cancel: false,
                    dirty_chunks: Vec::new(),
                }],
                Vec::new(),
            )
            .expect("a record that does not fit must wrap instead of failing");
        assert_eq!(lsn >> 32, 8, "wrapped record starts a new cycle");
        assert_eq!(lsn as u32, 0, "wrapped record starts at block 0");
        assert_eq!(journal.cycle, 8);
        assert!(journal.head_block >= 2);

        let mut reopened = Journal::new(device.clone(), superblock).unwrap();
        reopened.recover().unwrap();
        assert_eq!(
            &device.data.lock().unwrap()[30 * 512..31 * 512],
            &[0x77; 512]
        );
        assert_eq!(reopened.cycle, journal.cycle);
        assert_eq!(reopened.head_block, journal.head_block);
    }

    #[test]
    fn recovery_spans_a_wrap_without_a_clean_unmount() {
        let device = Device::new();
        let superblock = superblock();
        let log_start = Journal::new(device.clone(), superblock.clone())
            .unwrap()
            .log_start_bytes;
        let log_blocks = Journal::new(device.clone(), superblock.clone())
            .unwrap()
            .log_basic_blocks;
        // An old-cycle record near the end of the log stays active after the
        // head wraps to block 0 of the next cycle.
        let seed_block = log_blocks - 10;
        let seed = encode_transaction(
            &LogTransaction {
                tid: 1,
                items: vec![buffer_item(20, 0xAA)],
                inode_items: Vec::new(),
            },
            7,
            seed_block,
            u32::MAX,
            0,
            [0xA5; 16],
            DEFAULT_ICLOG_SIZE,
            XLOG_FMT_LINUX_LE,
            1,
        )
        .unwrap();
        write_exact_at(
            device.as_ref(),
            log_start + u64::from(seed_block) * 512,
            &seed,
            device.size(),
        )
        .unwrap();

        let mut journal = Journal::new(device.clone(), superblock.clone()).unwrap();
        journal.cycle = 7;
        journal.head_block = log_blocks - 1;
        journal.prev_block = seed_block;
        journal.tail_lsn = (7u64 << 32) | u64::from(seed_block);
        journal.next_tid = 2;
        let lsn = journal
            .commit(vec![buffer_item(21, 0xB2)], Vec::new())
            .unwrap();
        assert_eq!(lsn >> 32, 8, "the record starts a new cycle");
        assert_eq!(lsn as u32, 0);
        drop(journal);

        let mut reopened = Journal::new(device.clone(), superblock).unwrap();
        reopened
            .recover()
            .expect("recovery must replay across the wrap");
        let data = device.data.lock().unwrap();
        assert_eq!(&data[20 * 512..21 * 512], &[0xAA; 512]);
        assert_eq!(&data[21 * 512..22 * 512], &[0xB2; 512]);
    }

    fn buffer_item(target: u64, byte: u8) -> LogBufferItem {
        LogBufferItem {
            block_num: target,
            data: vec![byte; 512],
            buffer_type: LogBufferType::Btree,
            inode_buffer: false,
            cancel: false,
            dirty_chunks: Vec::new(),
        }
    }

    #[test]
    fn group_commit_uses_one_record_one_id_and_recovers_every_batch() {
        let device = Device::new();
        let superblock = superblock();
        let mut journal = Journal::new(device.clone(), superblock.clone()).unwrap();
        let first_tid = journal.next_tid;
        let lsn = journal
            .commit_group(vec![
                PreparedTransaction::new(vec![buffer_item(20, 0xA1)], Vec::new()),
                PreparedTransaction::new(vec![buffer_item(21, 0xB2)], Vec::new()),
            ])
            .unwrap();
        assert_eq!(lsn >> 32, 1);
        assert_eq!(journal.next_tid, first_tid + 1);
        assert_eq!(device.log_writes.load(Ordering::SeqCst), 1);
        assert_eq!(device.flush_calls.load(Ordering::SeqCst), 2);

        let records = journal.scan().unwrap();
        assert_eq!(records.len(), 1);
        let decoded = xfs_rs::log_format::decode_record(&records[0].raw, [0xA5; 16]).unwrap();
        assert_eq!(decoded.tid, first_tid);
        assert_eq!(decoded.items.len(), 2);
        drop(journal);

        let mut reopened = Journal::new(device.clone(), superblock).unwrap();
        reopened.recover().unwrap();
        assert_eq!(reopened.next_tid, first_tid + 1);
        let data = device.data.lock().unwrap();
        assert_eq!(&data[20 * 512..21 * 512], &[0xA1; 512]);
        assert_eq!(&data[21 * 512..22 * 512], &[0xB2; 512]);
    }

    #[test]
    fn group_commit_larger_than_one_record_is_recovered() {
        let device = Device::new();
        let superblock = superblock();
        let mut journal = Journal::new(device.clone(), superblock.clone()).unwrap();
        let items: Vec<LogBufferItem> = (0..100u64)
            .map(|index| LogBufferItem {
                block_num: 20 + index,
                data: vec![index as u8; 512],
                buffer_type: LogBufferType::Btree,
                inode_buffer: false,
                cancel: false,
                dirty_chunks: Vec::new(),
            })
            .collect();
        let tid = journal.next_tid;
        journal
            .commit_group(vec![PreparedTransaction::new(items.clone(), Vec::new())])
            .unwrap();
        let records = journal.scan().unwrap();
        assert!(
            records.len() > 1,
            "a >32 KiB transaction must span several records"
        );
        drop(journal);

        let mut reopened = Journal::new(device.clone(), superblock).unwrap();
        reopened.recover().unwrap();
        assert_eq!(reopened.next_tid, tid + 1);
        let data = device.data.lock().unwrap();
        for (index, item) in items.iter().enumerate() {
            let start = item.block_num as usize * 512;
            assert_eq!(&data[start..start + 512], &item.data, "item {index}");
        }
    }

    #[test]
    fn group_commit_coalesces_shared_targets_with_last_image_winning() {
        let device = Device::new();
        let superblock = superblock();
        let mut journal = Journal::new(device.clone(), superblock.clone()).unwrap();
        let tid = journal.next_tid;
        journal
            .commit_group(vec![
                PreparedTransaction::new(vec![buffer_item(20, 0xA1)], Vec::new()),
                PreparedTransaction::new(vec![buffer_item(20, 0xB2)], Vec::new()),
            ])
            .unwrap();
        assert!(!journal.is_poisoned());
        assert_eq!(journal.next_tid, tid + 1);
        assert_eq!(device.log_writes.load(Ordering::SeqCst), 1);
        assert_eq!(device.flush_calls.load(Ordering::SeqCst), 2);
        assert_eq!(
            &device.data.lock().unwrap()[20 * 512..21 * 512],
            &[0xB2; 512]
        );
        drop(journal);

        let mut reopened = Journal::new(device.clone(), superblock).unwrap();
        reopened.recover().unwrap();
        assert_eq!(
            &device.data.lock().unwrap()[20 * 512..21 * 512],
            &[0xB2; 512]
        );
    }

    #[test]
    fn group_apply_failure_poisons_and_recovery_finishes_the_group() {
        let device = Device::new();
        let superblock = superblock();
        let mut journal = Journal::new(device.clone(), superblock.clone()).unwrap();
        device.fail_write_at.store(21 * 512, Ordering::SeqCst);
        assert!(matches!(
            journal.commit_group(vec![
                PreparedTransaction::new(vec![buffer_item(20, 0xA1)], Vec::new()),
                PreparedTransaction::new(vec![buffer_item(21, 0xB2)], Vec::new()),
            ]),
            Err(FsError::DiskError)
        ));
        assert!(journal.is_poisoned());
        assert_eq!(device.log_writes.load(Ordering::SeqCst), 1);
        assert_eq!(
            &device.data.lock().unwrap()[20 * 512..21 * 512],
            &[0xA1; 512]
        );
        drop(journal);

        device.fail_write_at.store(u64::MAX, Ordering::SeqCst);
        let mut reopened = Journal::new(device.clone(), superblock).unwrap();
        reopened.recover().unwrap();
        assert!(!reopened.is_poisoned());
        let data = device.data.lock().unwrap();
        assert_eq!(&data[20 * 512..21 * 512], &[0xA1; 512]);
        assert_eq!(&data[21 * 512..22 * 512], &[0xB2; 512]);
    }

    #[test]
    fn scan_rejects_an_unsupported_record_size_at_the_head() {
        let device = Device::new();
        let superblock = superblock();
        let journal = Journal::new(device.clone(), superblock).unwrap();

        let mut header = vec![0u8; 512];
        header[0..4].copy_from_slice(&XLOG_HEADER_MAGIC.to_be_bytes());
        header[4..8].copy_from_slice(&2u32.to_be_bytes());
        header[8..12].copy_from_slice(&XLOG_VERSION_2.to_be_bytes());
        let oversized = MAX_RECORD_BYTES + 512;
        header[12..16].copy_from_slice(&oversized.to_be_bytes());
        write_exact_at(
            device.as_ref(),
            journal.log_start_bytes,
            &header,
            device.size(),
        )
        .unwrap();

        assert!(
            matches!(journal.scan(), Err(FsError::NotSupported)),
            "a well-framed record this driver cannot decode must not be skipped"
        );
    }

    #[test]
    fn read_only_probe_reports_whether_the_log_needs_replay() {
        let device = Device::new();
        let superblock = superblock();
        let journal = Journal::new(device.clone(), superblock.clone()).unwrap();
        let seed = commit_record(1, 0, 20, 0xAA, u32::MAX);
        write_exact_at(
            device.as_ref(),
            journal.log_start_bytes,
            &seed,
            device.size(),
        )
        .unwrap();
        assert!(journal.log_needs_replay().unwrap());

        let mut mounted = Journal::new(device.clone(), superblock.clone()).unwrap();
        mounted.recover().unwrap();
        mounted.shutdown().unwrap();

        let probe = Journal::new(device.clone(), superblock).unwrap();
        assert!(!probe.log_needs_replay().unwrap());
    }

    #[test]
    fn commit_and_clean_recovery_are_idempotent() {
        let device = Device::new();
        let mut journal = Journal::new(device.clone(), superblock()).unwrap();
        let seed = encode_transaction(
            &LogTransaction {
                tid: 1,
                items: vec![LogBufferItem {
                    block_num: 4,
                    data: vec![0x11; 512],
                    buffer_type: LogBufferType::Btree,
                    inode_buffer: false,
                    cancel: false,
                    dirty_chunks: Vec::new(),
                }],
                inode_items: Vec::new(),
            },
            1,
            0,
            u32::MAX,
            0,
            [0xA5; 16],
            DEFAULT_ICLOG_SIZE,
            XLOG_FMT_LINUX_LE,
            1,
        )
        .unwrap();
        write_exact_at(device.as_ref(), 16 * 4096, &seed, 4096 * 128).unwrap();
        journal.recover().unwrap();
        assert_eq!(
            &device.data.lock().unwrap()[4 * 512..4 * 512 + 512],
            &[0x11; 512]
        );

        let items = vec![LogBufferItem {
            block_num: 5,
            data: vec![0x22; 512],
            buffer_type: LogBufferType::Agf,
            inode_buffer: false,
            cancel: false,
            dirty_chunks: Vec::new(),
        }];
        journal.commit(items.clone(), Vec::new()).unwrap();
        assert_eq!(
            &device.data.lock().unwrap()[5 * 512..5 * 512 + 512],
            &[0x22; 512]
        );
        journal.shutdown().unwrap();

        let mut reopened = Journal::new(device.clone(), superblock()).unwrap();
        reopened.recover().unwrap();
        assert!(!reopened.is_poisoned());
    }

    #[test]
    fn dump_reports_headers_and_decoded_items() {
        let device = Device::new();
        let superblock = superblock();
        let mut journal = Journal::new(device.clone(), superblock.clone()).unwrap();
        journal
            .commit(
                vec![LogBufferItem {
                    block_num: 20,
                    data: vec![0xAA; 512],
                    buffer_type: LogBufferType::Agf,
                    inode_buffer: false,
                    cancel: false,
                    dirty_chunks: Vec::new(),
                }],
                Vec::new(),
            )
            .unwrap();

        let dump = dump_internal_log(device, superblock).unwrap();
        assert_eq!(dump.records.len(), 1);
        let record = &dump.records[0];
        assert_eq!(record.block, 0);
        assert_eq!(record.cycle, 1);
        assert_eq!(record.error, None);
        assert_eq!(record.transaction_ids.len(), 1);
        assert!(!record.unmount);
        assert!(matches!(
            record.items.as_slice(),
            [JournalItem::Buffer {
                block: 20,
                bytes: 512,
                inode_buffer: false,
                ..
            }]
        ));
        assert!(dump.describe().contains("buffer block 20"));
        assert!(dump.needs_replay);
    }

    #[test]
    fn dump_of_a_clean_or_empty_log_is_small() {
        let device = Device::new();
        let superblock = superblock();
        let empty = dump_internal_log(device.clone(), superblock.clone()).unwrap();
        assert!(empty.records.is_empty());
        assert!(!empty.needs_replay);
        assert!(empty.describe().contains("no records"));

        let mut journal = Journal::new(device.clone(), superblock.clone()).unwrap();
        journal.shutdown().unwrap();
        let clean = dump_internal_log(device, superblock).unwrap();
        assert_eq!(clean.records.len(), 1);
        assert!(clean.records[0].unmount);
        assert!(!clean.needs_replay);
        assert!(clean.describe().contains("unmount"));
    }

    #[test]
    fn replay_skips_metadata_newer_than_the_log_item() {
        let device = Device::new();
        let superblock = superblock();
        let mut journal = Journal::new(device.clone(), superblock.clone()).unwrap();
        let mut data = vec![0u8; 512];
        data[0..4].copy_from_slice(&xfs_rs::XFS_AGF_MAGIC.to_be_bytes());
        data[0x40] = 0xAA; // marker outside the LSN field
        journal
            .commit(
                vec![LogBufferItem {
                    block_num: 4,
                    data,
                    buffer_type: LogBufferType::Agf,
                    inode_buffer: false,
                    cancel: false,
                    dirty_chunks: Vec::new(),
                }],
                Vec::new(),
            )
            .unwrap();

        // The AGF on disk claims to be newer than the log item: keep it.
        write_exact_at(
            device.as_ref(),
            4 * 512 + 0xD0,
            &u64::MAX.to_be_bytes(),
            device.size(),
        )
        .unwrap();
        let mut recovered = Journal::new(device.clone(), superblock.clone()).unwrap();
        recovered.recover().unwrap();
        let data = device.data.lock().unwrap();
        let raw = &data[4 * 512..4 * 512 + 512];
        assert_eq!(
            u64::from_be_bytes(raw[0xD0..0xD8].try_into().unwrap()),
            u64::MAX,
            "newer AGF must not be replayed"
        );
    }

    #[test]
    fn replay_applies_metadata_with_no_newer_on_disk_lsn() {
        let device = Device::new();
        let superblock = superblock();
        let mut journal = Journal::new(device.clone(), superblock.clone()).unwrap();
        let mut data = vec![0u8; 512];
        data[0..4].copy_from_slice(&xfs_rs::XFS_AGF_MAGIC.to_be_bytes());
        data[0x40] = 0xAA;
        journal
            .commit(
                vec![LogBufferItem {
                    block_num: 4,
                    data,
                    buffer_type: LogBufferType::Agf,
                    inode_buffer: false,
                    cancel: false,
                    dirty_chunks: Vec::new(),
                }],
                Vec::new(),
            )
            .unwrap();

        // A zero on-disk LSN means "never written back": replay it.
        let mut recovered = Journal::new(device.clone(), superblock).unwrap();
        recovered.recover().unwrap();
        let data = device.data.lock().unwrap();
        assert_eq!(data[4 * 512 + 0x40], 0xAA);
    }

    #[test]
    fn older_buffer_before_a_cancel_is_not_replayed() {
        let device = Device::new();
        let superblock = superblock();
        let log_start = Journal::new(device.clone(), superblock.clone())
            .unwrap()
            .log_start_bytes;
        let older = commit_record(1, 0, 4, 0xAA, u32::MAX);
        let second_block = u32::try_from(older.len() / 512).unwrap();
        write_exact_at(device.as_ref(), log_start, &older, device.size()).unwrap();
        let cancel = cancel_record(2, second_block, 4, 0xBB, 0);
        write_exact_at(
            device.as_ref(),
            log_start + older.len() as u64,
            &cancel,
            device.size(),
        )
        .unwrap();

        let mut journal = Journal::new(device.clone(), superblock).unwrap();
        journal.recover().unwrap();
        let data = device.data.lock().unwrap();
        assert_eq!(
            data[4 * 512],
            0,
            "a buffer cancelled by a newer item must not be replayed"
        );
    }

    #[test]
    fn newer_buffer_after_a_cancel_is_replayed() {
        let device = Device::new();
        let superblock = superblock();
        let log_start = Journal::new(device.clone(), superblock.clone())
            .unwrap()
            .log_start_bytes;
        let cancel = cancel_record(1, 0, 4, 0xBB, u32::MAX);
        let second_block = u32::try_from(cancel.len() / 512).unwrap();
        write_exact_at(device.as_ref(), log_start, &cancel, device.size()).unwrap();
        let newer = commit_record(2, second_block, 4, 0xAA, 0);
        write_exact_at(
            device.as_ref(),
            log_start + cancel.len() as u64,
            &newer,
            device.size(),
        )
        .unwrap();

        let mut journal = Journal::new(device.clone(), superblock).unwrap();
        journal.recover().unwrap();
        let data = device.data.lock().unwrap();
        assert_eq!(
            data[4 * 512],
            0xAA,
            "an item logged after the cancel owns the block again"
        );
    }

    #[test]
    fn newest_buffer_wins_without_a_cancel() {
        let device = Device::new();
        let superblock = superblock();
        let log_start = Journal::new(device.clone(), superblock.clone())
            .unwrap()
            .log_start_bytes;
        let older = commit_record(1, 0, 4, 0xAA, u32::MAX);
        let second_block = u32::try_from(older.len() / 512).unwrap();
        write_exact_at(device.as_ref(), log_start, &older, device.size()).unwrap();
        let newer = commit_record(2, second_block, 4, 0xBB, 0);
        write_exact_at(
            device.as_ref(),
            log_start + older.len() as u64,
            &newer,
            device.size(),
        )
        .unwrap();

        let mut journal = Journal::new(device.clone(), superblock).unwrap();
        journal.recover().unwrap();
        let data = device.data.lock().unwrap();
        assert_eq!(data[4 * 512], 0xBB);
    }

    fn write_agi(device: &Arc<Device>, unlinked: [u32; 64]) {
        let superblock = superblock();
        let agi = xfs_rs::AgInodeHeader {
            magic: xfs_rs::XFS_AGI_MAGIC,
            version: 1,
            seq_number: 0,
            length: superblock.ag_blocks,
            inode_count: 0,
            inode_root: 0,
            inode_level: 0,
            free_inode_count: 0,
            recent_inode: u32::MAX,
            dir_inode: u32::MAX,
            unlinked,
            crc: 0,
            lsn: 0,
            uuid: superblock.uuid,
            free_inode_root: u32::MAX,
            free_inode_level: 0,
            inode_btree_blocks: 0,
            free_inode_btree_blocks: 0,
        };
        let raw = agi.apply_to_sector(&vec![0u8; 512], true).unwrap();
        write_exact_at(device.as_ref(), 2 * 512, &raw, device.size()).unwrap();
    }

    fn write_unlinked_inode(device: &Arc<Device>, agino: u32, nlink: u32, next: u32) {
        let superblock = superblock();
        let mut core = xfs_rs::inode_alloc::create_empty_inode_core_at(
            0o100644,
            0,
            0,
            3,
            u64::from(agino),
            &superblock.uuid,
            false,
            0,
            0,
        )
        .unwrap();
        core.nlink = nlink;
        core.next_unlinked = next;
        let inode = xfs_rs::Inode {
            core,
            data_fork: xfs_rs::DataFork::Local(Vec::new()),
        };
        let raw = crate::inode_write::serialize_inode(&inode, 512).unwrap();
        let offset = u64::from(agino >> 3) * 4096 + u64::from(agino & 7) * 512;
        write_exact_at(device.as_ref(), offset, &raw, device.size()).unwrap();
    }

    fn read_unlinked_inode(device: &Arc<Device>, agino: u32) -> (u32, u32) {
        let offset = u64::from(agino >> 3) * 4096 + u64::from(agino & 7) * 512;
        let mut raw = [0u8; 512];
        read_exact_at(device.as_ref(), offset, &mut raw, device.size()).unwrap();
        let inode = xfs_rs::Inode::parse(&raw, 512).unwrap();
        (inode.core.nlink, inode.core.next_unlinked)
    }

    fn read_agi_unlinked(device: &Arc<Device>) -> [u32; 64] {
        let mut raw = [0u8; 512];
        read_exact_at(device.as_ref(), 2 * 512, &mut raw, device.size()).unwrap();
        xfs_rs::AgInodeHeader::parse(&raw).unwrap().unlinked
    }

    /// Seed one committed record so that recovery has something to replay.
    fn seed_log(device: &Arc<Device>) {
        let log_start = Journal::new(device.clone(), superblock())
            .unwrap()
            .log_start_bytes;
        let seed = commit_record(1, 0, 4, 0xAA, u32::MAX);
        write_exact_at(device.as_ref(), log_start, &seed, device.size()).unwrap();
    }

    #[test]
    fn unlinked_inode_with_links_is_removed_from_the_agi() {
        let device = Device::new();
        let mut unlinked = [u32::MAX; 64];
        unlinked[16] = 16; // bucket = agino % 64
        write_agi(&device, unlinked);
        write_unlinked_inode(&device, 16, 1, 16);
        seed_log(&device);

        let mut journal = Journal::new(device.clone(), superblock()).unwrap();
        journal.recover().unwrap();
        assert_eq!(read_agi_unlinked(&device)[16], u32::MAX);
        assert_eq!(read_unlinked_inode(&device, 16).1, u32::MAX);
    }

    #[test]
    fn unlinked_inode_without_links_stays_in_the_agi() {
        let device = Device::new();
        let mut unlinked = [u32::MAX; 64];
        unlinked[16] = 16;
        write_agi(&device, unlinked);
        write_unlinked_inode(&device, 16, 0, 16);
        seed_log(&device);

        let mut journal = Journal::new(device.clone(), superblock()).unwrap();
        journal.recover().unwrap();
        assert_eq!(read_agi_unlinked(&device)[16], 16);
        assert_eq!(read_unlinked_inode(&device, 16).1, 16);
    }

    #[test]
    fn mixed_unlinked_chain_is_rewritten_in_order() {
        let device = Device::new();
        let mut unlinked = [u32::MAX; 64];
        unlinked[16] = 16;
        write_agi(&device, unlinked);
        // 16 -> 80 -> 16 (same bucket), 16 has a link again, 80 does not.
        write_unlinked_inode(&device, 16, 1, 80);
        write_unlinked_inode(&device, 80, 0, 16);
        seed_log(&device);

        let mut journal = Journal::new(device.clone(), superblock()).unwrap();
        journal.recover().unwrap();
        assert_eq!(read_agi_unlinked(&device)[16], 80);
        assert_eq!(read_unlinked_inode(&device, 16).1, u32::MAX);
        assert_eq!(read_unlinked_inode(&device, 80).1, 80);
    }
}
