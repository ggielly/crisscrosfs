//! XFS Superblock parser.
//!
//! The superblock is the primary metadata structure of an XFS filesystem.
//! It's located at the beginning of each Allocation Group (AG), with the
//! primary copy in AG 0.

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use fs_abstraction::{FsError, FsResult};
use zerocopy::{
    byteorder::{BigEndian, LittleEndian, U16, U32, U64},
    FromBytes,
};

trait OnDiskBytes {
    fn be_u16(&self, offset: usize) -> FsResult<u16>;
    fn be_u32(&self, offset: usize) -> FsResult<u32>;
    fn be_u64(&self, offset: usize) -> FsResult<u64>;
    fn le_u32(&self, offset: usize) -> FsResult<u32>;
}

impl OnDiskBytes for [u8] {
    #[inline(always)]
    fn be_u16(&self, offset: usize) -> FsResult<u16> {
        let end = offset.checked_add(2).ok_or(FsError::ArithmeticOverflow)?;
        let bytes = self.get(offset..end).ok_or(FsError::BufferTooSmall)?;
        Ok(U16::<BigEndian>::ref_from_prefix(bytes)
            .map_err(|_| FsError::BufferTooSmall)?
            .0
            .get())
    }

    #[inline(always)]
    fn be_u32(&self, offset: usize) -> FsResult<u32> {
        let end = offset.checked_add(4).ok_or(FsError::ArithmeticOverflow)?;
        let bytes = self.get(offset..end).ok_or(FsError::BufferTooSmall)?;
        Ok(U32::<BigEndian>::ref_from_prefix(bytes)
            .map_err(|_| FsError::BufferTooSmall)?
            .0
            .get())
    }

    #[inline(always)]
    fn be_u64(&self, offset: usize) -> FsResult<u64> {
        let end = offset.checked_add(8).ok_or(FsError::ArithmeticOverflow)?;
        let bytes = self.get(offset..end).ok_or(FsError::BufferTooSmall)?;
        Ok(U64::<BigEndian>::ref_from_prefix(bytes)
            .map_err(|_| FsError::BufferTooSmall)?
            .0
            .get())
    }

    #[inline(always)]
    fn le_u32(&self, offset: usize) -> FsResult<u32> {
        let end = offset.checked_add(4).ok_or(FsError::ArithmeticOverflow)?;
        let bytes = self.get(offset..end).ok_or(FsError::BufferTooSmall)?;
        Ok(U32::<LittleEndian>::ref_from_prefix(bytes)
            .map_err(|_| FsError::BufferTooSmall)?
            .0
            .get())
    }
}

use crate::constants::*;

/// Parsed XFS superblock.
///
/// Contains all filesystem-level metadata including sizes, counts, and
/// feature flags.
#[derive(Debug, Clone)]
pub struct Superblock {
    // ─── Basic Info (offset 0x000-0x007) ──────────────────────────────
    /// Magic number (must be XFS_SB_MAGIC).
    pub magic: u32,
    /// Block size in bytes (e.g., 4096).
    pub block_size: u32,

    // ─── Block Counts (offset 0x008-0x01F) ────────────────────────────
    /// Total data blocks in filesystem.
    pub total_blocks: u64,
    /// Total realtime blocks.
    pub realtime_blocks: u64,
    /// Total realtime extents.
    pub realtime_extents: u64,

    // ─── UUID (offset 0x020-0x02F) ────────────────────────────────────
    /// Filesystem UUID.
    pub uuid: [u8; 16],

    // ─── Log and Root (offset 0x030-0x04F) ────────────────────────────
    /// First block of internal log (0 if external).
    pub log_start: u64,
    /// Root directory inode number.
    pub root_inode: u64,
    /// Realtime bitmap inode.
    pub realtime_bitmap_inode: u64,
    /// Realtime summary inode.
    pub realtime_summary_inode: u64,

    // ─── Sizes (offset 0x050-0x06B) ───────────────────────────────────
    /// Realtime extent size in blocks.
    pub realtime_extent_size: u32,
    /// AG size in blocks.
    pub ag_blocks: u32,
    /// Number of AGs.
    pub ag_count: u32,
    /// Realtime bitmap blocks.
    pub realtime_bitmap_blocks: u32,
    /// Log size in blocks.
    pub log_blocks: u32,
    /// Version number (4 or 5).
    pub version: u16,
    /// Sector size in bytes.
    pub sector_size: u16,
    /// Inode size in bytes.
    pub inode_size: u16,
    /// Inodes per block.
    pub inodes_per_block: u16,
    /// Filesystem name (12 bytes, may not be null-terminated).
    pub name: [u8; 12],

    // ─── Log2 Values (offset 0x078-0x07F) ─────────────────────────────
    /// log2(block_size).
    pub block_log: u8,
    /// log2(sector_size).
    pub sector_log: u8,
    /// log2(inode_size).
    pub inode_log: u8,
    /// log2(inodes_per_block).
    pub inode_per_block_log: u8,
    /// log2(ag_blocks).
    pub ag_block_log: u8,
    /// log2(realtime_extents).
    pub realtime_extent_log: u8,
    /// Set to 1 during mkfs.
    pub in_progress: u8,
    /// Maximum percentage of inodes.
    pub inode_max_percent: u8,

    // ─── Inode/Block Stats (offset 0x080-0x09F) ───────────────────────
    /// Allocated inode count.
    pub inode_count: u64,
    /// Free inode count.
    pub free_inodes: u64,
    /// Free data block count.
    pub free_blocks: u64,
    /// Free realtime extent count.
    pub free_realtime_extents: u64,

    /// Directory block size log2 relative to the filesystem block size.
    pub dir_block_log: u8,
    /// Log sector size log2.
    pub log_sector_log: u8,
    /// Log sector size in bytes.
    pub log_sector_size: u16,
    /// Log stripe unit in basic blocks.
    pub log_unit: u32,
    /// Inode chunk alignment in filesystem blocks (`sb_inoalignmt`).
    ///
    /// Zero means the filesystem does not require a particular alignment for
    /// newly allocated inode chunks.
    pub inode_align: u32,

    // ─── V4 Extended Features (offset 0x0C8) ───────────────────────────
    /// v4 `sb_features2` flags (e.g. ftype).
    pub features2: u32,

    // ─── V5 Fields (offset 0x0D0-0x107) ───────────────────────────────
    /// Compatible features.
    pub features_compat: u32,
    /// Read-only compatible features.
    pub features_ro_compat: u32,
    /// Incompatible features.
    pub features_incompat: u32,
    /// Log incompatible features.
    pub features_log_incompat: u32,
    /// CRC32c of superblock.
    pub crc: u32,
    /// Sparse inode alignment.
    pub sparse_inode_align: u32,
    /// Project quota inode.
    pub project_quota_inode: u64,
    /// Last write sequence number.
    pub lsn: u64,
    /// Metadata UUID.
    pub meta_uuid: [u8; 16],
}

impl Superblock {
    /// Incompatible features implemented for read-only parsing.
    pub const READ_ONLY_INCOMPAT_FEATURES: u32 = XFS_SB_FEAT_INCOMPAT_FTYPE
        | XFS_SB_FEAT_INCOMPAT_SPINODES
        | XFS_SB_FEAT_INCOMPAT_META_UUID
        | XFS_SB_FEAT_INCOMPAT_BIGTIME
        | XFS_SB_FEAT_INCOMPAT_NREXT64
        | XFS_SB_FEAT_INCOMPAT_PARENT;
    /// Read-only compatible features implemented for read-only parsing.
    pub const READ_ONLY_RO_COMPAT_FEATURES: u32 = XFS_SB_FEAT_RO_COMPAT_FINOBT
        | XFS_SB_FEAT_RO_COMPAT_REFLINK
        | XFS_SB_FEAT_RO_COMPAT_RMAPBT
        | XFS_SB_FEAT_RO_COMPAT_INOBTCNT
        | XFS_SB_FEAT_RO_COMPAT_SPARSE;
    /// Incompatible features implemented by the writable VFS.
    pub const WRITABLE_INCOMPAT_FEATURES: u32 = XFS_SB_FEAT_INCOMPAT_FTYPE
        | XFS_SB_FEAT_INCOMPAT_SPINODES
        | XFS_SB_FEAT_INCOMPAT_META_UUID
        | XFS_SB_FEAT_INCOMPAT_BIGTIME
        | XFS_SB_FEAT_INCOMPAT_PARENT
        | XFS_SB_FEAT_INCOMPAT_NREXT64;
    /// Read-only compatible features implemented by the writable VFS.
    ///
    /// REFLINK is accepted because REFCOUNBT is parsed and preserved and every
    /// shared or CoW-staged extent is refused before it is allocated or freed.
    /// INOBTCNT is deliberately not claimed here: although its counters are
    /// decoded, the writer does not implement every inode-tree shape change
    /// needed to maintain them safely.
    pub const WRITABLE_RO_COMPAT_FEATURES: u32 =
        XFS_SB_FEAT_RO_COMPAT_FINOBT | XFS_SB_FEAT_RO_COMPAT_REFLINK | XFS_SB_FEAT_RO_COMPAT_RMAPBT;

    /// Parses a superblock from a byte buffer.
    ///
    /// # Arguments
    /// * `buffer` - Raw bytes from disk (at least XFS_SB_SIZE_V4 bytes)
    ///
    /// # Returns
    /// * `Ok(Superblock)` - Parsed superblock
    /// * `Err(FsError)` - Parse error (buffer too small, invalid magic, etc.)
    ///
    /// # Security
    /// This function performs a local copy of metadata before validation
    /// to prevent TOCTOU attacks.
    pub fn parse(buffer: &[u8]) -> FsResult<Self> {
        if buffer.len() < XFS_SB_SIZE_V4 {
            return Err(FsError::BufferTooSmall);
        }

        // Local copy to prevent TOCTOU
        let mut local = [0u8; XFS_SB_SIZE_V5];
        let copy_len = buffer.len().min(XFS_SB_SIZE_V5);
        local[..copy_len].copy_from_slice(&buffer[..copy_len]);

        // Borrow fixed-width big-endian fields directly from the local copy.
        let local_slice = &local[..];

        // Check magic
        let magic = local_slice.be_u32(0x000)?;
        if magic != XFS_SB_MAGIC {
            return Err(FsError::InvalidMagic);
        }

        // Parse common fields (v4/v5)
        let block_size = local_slice.be_u32(0x004)?;
        let total_blocks = local_slice.be_u64(0x008)?;
        let realtime_blocks = local_slice.be_u64(0x010)?;
        let realtime_extents = local_slice.be_u64(0x018)?;

        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&local[0x020..0x030]);

        let log_start = local_slice.be_u64(0x030)?;
        let root_inode = local_slice.be_u64(0x038)?;
        let realtime_bitmap_inode = local_slice.be_u64(0x040)?;
        let realtime_summary_inode = local_slice.be_u64(0x048)?;

        let realtime_extent_size = local_slice.be_u32(0x050)?;
        let ag_blocks = local_slice.be_u32(0x054)?;
        let ag_count = local_slice.be_u32(0x058)?;
        let realtime_bitmap_blocks = local_slice.be_u32(0x05C)?;
        let log_blocks = local_slice.be_u32(0x060)?;
        let version = local_slice.be_u16(0x064)?;
        let version_num = version & 0x000F;
        if version_num != XFS_SB_VERSION_4 && version_num != XFS_SB_VERSION_5 {
            return Err(FsError::UnsupportedVersion);
        }
        let is_v5_version = version_num == XFS_SB_VERSION_5;
        if is_v5_version && buffer.len() < XFS_SB_SIZE_V5 {
            return Err(FsError::BufferTooSmall);
        }

        let sector_size = local_slice.be_u16(0x066)?;
        let inode_size = local_slice.be_u16(0x068)?;
        let inodes_per_block = local_slice.be_u16(0x06A)?;

        let mut name = [0u8; 12];
        name.copy_from_slice(&local[0x06C..0x078]);

        let block_log = local[0x078];
        let sector_log = local[0x079];
        let inode_log = local[0x07A];
        let inode_per_block_log = local[0x07B];
        let ag_block_log = local[0x07C];
        let realtime_extent_log = local[0x07D];
        let in_progress = local[0x07E];
        let inode_max_percent = local[0x07F];

        let inode_count = local_slice.be_u64(0x080)?;
        let free_inodes = local_slice.be_u64(0x088)?;
        let free_blocks = local_slice.be_u64(0x090)?;
        let free_realtime_extents = local_slice.be_u64(0x098)?;
        let dir_block_log = local[0x0C0];
        let log_sector_log = local[0x0C1];
        let log_sector_size = local_slice.be_u16(0x0C2)?;
        let log_unit = local_slice.be_u32(0x0C4)?;
        let inode_align = local_slice.be_u32(0x0B4)?;
        let features2 = local_slice.be_u32(0x0C8)?;

        // The version nibble (not the whole versionnum word, which contains
        // v4 feature flags) determines the v5 layout.  Its full fixed-size
        // structure must be present; a truncated v5 superblock is not a v4
        // superblock with optional fields.
        let (features_compat, features_ro_compat, features_incompat, features_log_incompat) =
            if is_v5_version {
                (
                    local_slice.be_u32(0x0D0)?,
                    local_slice.be_u32(0x0D4)?,
                    local_slice.be_u32(0x0D8)?,
                    local_slice.be_u32(0x0DC)?,
                )
            } else {
                (0, 0, 0, 0)
            };

        // XFS stores the superblock CRC as little-endian __le32.
        let crc = if is_v5_version {
            local_slice.le_u32(0x0E0)?
        } else {
            0
        };

        let sparse_inode_align = if is_v5_version {
            local_slice.be_u32(0x0E4)?
        } else {
            0
        };

        let project_quota_inode = if is_v5_version {
            local_slice.be_u64(0x0E8)?
        } else {
            0
        };

        let lsn = if is_v5_version {
            local_slice.be_u64(0x0F0)?
        } else {
            0
        };

        let mut meta_uuid = [0u8; 16];
        if is_v5_version {
            meta_uuid.copy_from_slice(&local[0x0F8..0x108]);
        }

        let sb = Self {
            magic,
            block_size,
            total_blocks,
            realtime_blocks,
            realtime_extents,
            uuid,
            log_start,
            root_inode,
            realtime_bitmap_inode,
            realtime_summary_inode,
            realtime_extent_size,
            ag_blocks,
            ag_count,
            realtime_bitmap_blocks,
            log_blocks,
            version,
            sector_size,
            inode_size,
            inodes_per_block,
            name,
            block_log,
            sector_log,
            inode_log,
            inode_per_block_log,
            ag_block_log,
            realtime_extent_log,
            in_progress,
            inode_max_percent,
            inode_count,
            free_inodes,
            free_blocks,
            free_realtime_extents,
            dir_block_log,
            log_sector_log,
            log_sector_size,
            log_unit,
            inode_align,
            features2,
            features_compat,
            features_ro_compat,
            features_incompat,
            features_log_incompat,
            crc,
            sparse_inode_align,
            project_quota_inode,
            lsn,
            meta_uuid,
        };

        // Validate parsed values
        sb.validate()?;

        Ok(sb)
    }

    /// Validates superblock consistency.
    fn validate(&self) -> FsResult<()> {
        // Check block size is power of 2 and reasonable
        if !self.block_size.is_power_of_two() || self.block_size < 512 || self.block_size > 65536 {
            return Err(FsError::Corrupted);
        }

        // Check log2 fields are consistent with the values they describe.
        if self.block_log >= 32 || (1u64 << self.block_log) != u64::from(self.block_size) {
            return Err(FsError::Corrupted);
        }
        if self.dir_block_log > self.block_log {
            return Err(FsError::Corrupted);
        }
        if self.log_sector_size != 0
            && (!self.log_sector_size.is_power_of_two()
                || self.log_sector_size < 512
                || u32::from(self.log_sector_size) > self.block_size)
        {
            return Err(FsError::Corrupted);
        }
        if self.log_sector_size != 0
            && (self.log_sector_log >= 32
                || (1u32 << self.log_sector_log) != u32::from(self.log_sector_size))
        {
            return Err(FsError::Corrupted);
        }

        // Check sector size
        if !self.sector_size.is_power_of_two()
            || self.sector_size < 512
            || u32::from(self.sector_size) > self.block_size
        {
            return Err(FsError::Corrupted);
        }
        if self.sector_log >= 32 || (1u32 << self.sector_log) != u32::from(self.sector_size) {
            return Err(FsError::Corrupted);
        }

        // Check inode size and inodes-per-block geometry
        if !self.inode_size.is_power_of_two()
            || (self.inode_size as usize) < XFS_MIN_INODE_SIZE
            || (self.inode_size as usize) > XFS_MAX_INODE_SIZE
        {
            return Err(FsError::Corrupted);
        }
        if self.inode_log >= 32 || (1u32 << self.inode_log) != u32::from(self.inode_size) {
            return Err(FsError::Corrupted);
        }
        if self.inodes_per_block == 0
            || usize::from(self.inodes_per_block) * usize::from(self.inode_size)
                != self.block_size as usize
        {
            return Err(FsError::Corrupted);
        }
        if self.inode_per_block_log >= 32
            || (1u32 << self.inode_per_block_log) != u32::from(self.inodes_per_block)
        {
            return Err(FsError::Corrupted);
        }
        if self.realtime_extent_log >= 32 {
            return Err(FsError::Corrupted);
        }
        if self.realtime_extents != 0 && (1u64 << self.realtime_extent_log) != self.realtime_extents
        {
            return Err(FsError::Corrupted);
        }

        // Check AG geometry.
        if self.ag_count == 0 || self.ag_blocks == 0 || self.total_blocks == 0 {
            return Err(FsError::Corrupted);
        }
        if self.ag_block_log >= 32 || (1u64 << self.ag_block_log) < u64::from(self.ag_blocks) {
            return Err(FsError::Corrupted);
        }
        if self.ag_block_log > 0 && (1u64 << (self.ag_block_log - 1)) >= u64::from(self.ag_blocks) {
            return Err(FsError::Corrupted);
        }

        // All but the last AG have `ag_blocks` blocks.  The last AG may be
        // shorter, but it must contain at least one block and the AGs must not
        // cover more than one full extra AG.
        let covered = (self.ag_blocks as u64)
            .checked_mul(self.ag_count as u64)
            .ok_or(FsError::ArithmeticOverflow)?;
        let before_last_ag = (self.ag_blocks as u64)
            .checked_mul(u64::from(self.ag_count - 1))
            .ok_or(FsError::ArithmeticOverflow)?;
        if self.total_blocks <= before_last_ag || self.total_blocks > covered {
            return Err(FsError::Corrupted);
        }

        // Internal-log geometry is deliberately validated by the log reader,
        // not by structural superblock parsing. Read-only data/directory access
        // can continue when the log is unavailable (the VFS reports that it is
        // mounting without recovery), while writable mounts still fail in
        // Journal::new before any mutation.

        // Reject feature bits whose on-disk meaning we do not understand.
        // Recognized-but-unsupported semantics are handled separately by
        // validate_feature_support so read-only and writable mounts can have
        // an explicit policy.
        if self.is_v5()
            && ((self.features_incompat & !XFS_SB_FEAT_INCOMPAT_KNOWN) != 0
                || (self.features_ro_compat & !XFS_SB_FEAT_RO_COMPAT_KNOWN) != 0)
        {
            return Err(FsError::NotSupported);
        }

        // Check the version nibble exactly; high bits are v4 feature flags.
        let version_num = self.version & 0x000F;
        if version_num != XFS_SB_VERSION_4 && version_num != XFS_SB_VERSION_5 {
            return Err(FsError::UnsupportedVersion);
        }

        Ok(())
    }

    /// Verifies the v5 superblock CRC32c.
    ///
    /// `raw` must contain at least `sector_size` bytes: XFS computes the
    /// superblock CRC over one sector, with the CRC field itself zeroed.
    pub fn verify_crc(&self, raw: &[u8]) -> FsResult<()> {
        if !self.is_v5() {
            return Ok(());
        }

        let sector_size = usize::from(self.sector_size);
        if raw.len() < sector_size || sector_size < 0xE4 {
            return Err(FsError::BufferTooSmall);
        }

        crate::crc::verify_crc32c_field(&raw[..sector_size], 0xE0, self.crc, true)
    }

    /// Returns `true` if this is a v5 filesystem.
    pub fn is_v5(&self) -> bool {
        (self.version & 0x000F) == XFS_SB_VERSION_5
    }

    /// Validate feature semantics for the requested mount mode.
    ///
    /// Parsing recognizes all known feature bits so callers can distinguish a
    /// structurally valid filesystem from one whose semantics they implement.
    /// Read-only mounts accept BIGTIME, NREXT64, REFLINK and RMAPBT; the latter
    /// two are transparent for ordinary data and directory reads. Writable
    /// mounts accept BIGTIME and REFLINK (shared extents are refused at
    /// allocation time) but reject NREXT64, rmapbt, metadir, exchange, parent,
    /// INOBTCNT, and every feature not explicitly listed.
    pub fn validate_feature_support(&self, read_only: bool) -> FsResult<()> {
        if !self.is_v5() {
            return Ok(());
        }
        if (self.features_incompat & !XFS_SB_FEAT_INCOMPAT_KNOWN) != 0
            || (self.features_ro_compat & !XFS_SB_FEAT_RO_COMPAT_KNOWN) != 0
            || self.features_log_incompat != 0
        {
            return Err(FsError::NotSupported);
        }

        let incompat = if read_only {
            Self::READ_ONLY_INCOMPAT_FEATURES
        } else {
            Self::WRITABLE_INCOMPAT_FEATURES
        };
        let ro_compat = if read_only {
            Self::READ_ONLY_RO_COMPAT_FEATURES
        } else {
            Self::WRITABLE_RO_COMPAT_FEATURES
        };
        if (self.features_incompat & !incompat) != 0 || (self.features_ro_compat & !ro_compat) != 0
        {
            return Err(FsError::NotSupported);
        }
        Ok(())
    }

    /// UUID stored in v5 metadata structures. Filesystems without the
    /// META_UUID feature use the primary filesystem UUID.
    pub fn metadata_uuid(&self) -> [u8; 16] {
        if self.features_incompat & XFS_SB_FEAT_INCOMPAT_META_UUID != 0 {
            self.meta_uuid
        } else {
            self.uuid
        }
    }

    /// Directory block size in bytes.
    pub fn directory_block_size(&self) -> FsResult<u32> {
        let multiplier = 1u32
            .checked_shl(u32::from(self.dir_block_log))
            .ok_or(FsError::ArithmeticOverflow)?;
        self.block_size
            .checked_mul(multiplier)
            .ok_or(FsError::ArithmeticOverflow)
    }

    /// Effective log sector size; zero in the superblock means the filesystem
    /// sector size for log-v2 filesystems.
    pub fn effective_log_sector_size(&self) -> u32 {
        if self.log_sector_size == 0 {
            u32::from(self.sector_size)
        } else {
            u32::from(self.log_sector_size)
        }
    }

    /// Returns `true` if the filesystem has file type in directory entries.
    pub fn has_ftype(&self) -> bool {
        if self.is_v5() {
            (self.features_incompat & XFS_SB_FEAT_INCOMPAT_FTYPE) != 0
        } else {
            // v4 stores this in sb_features2, gated by the MOREBITS flag.
            (self.version & XFS_SB_VERSION_MOREBITSBIT) != 0
                && (self.features2 & XFS_SB_VERSION2_FTYPE) != 0
        }
    }

    /// Returns `true` if the filesystem supports sparse inodes.
    pub fn has_sparse_inodes(&self) -> bool {
        self.is_v5() && (self.features_incompat & XFS_SB_FEAT_INCOMPAT_SPINODES) != 0
    }

    /// Returns `true` if the filesystem has big timestamps.
    pub fn has_bigtime(&self) -> bool {
        self.is_v5() && (self.features_incompat & XFS_SB_FEAT_INCOMPAT_BIGTIME) != 0
    }

    /// Gets the filesystem name as a string slice.
    pub fn name_str(&self) -> &str {
        // Find null terminator or end
        let end = self.name.iter().position(|&b| b == 0).unwrap_or(12);
        core::str::from_utf8(&self.name[..end]).unwrap_or("")
    }

    /// Calculates the byte offset of an AG.
    pub fn ag_offset(&self, ag_number: u32) -> FsResult<u64> {
        if ag_number >= self.ag_count {
            return Err(FsError::InvalidBlockAddress);
        }
        (ag_number as u64)
            .checked_mul(self.ag_blocks as u64)
            .ok_or(FsError::ArithmeticOverflow)?
            .checked_mul(self.block_size as u64)
            .ok_or(FsError::ArithmeticOverflow)
    }

    /// Calculates the block number from an AG-relative address.
    pub fn ag_to_absolute_block(&self, ag: u32, ag_block: u32) -> FsResult<u64> {
        if ag >= self.ag_count || ag_block >= self.ag_blocks {
            return Err(FsError::InvalidBlockAddress);
        }
        (ag as u64)
            .checked_mul(self.ag_blocks as u64)
            .ok_or(FsError::ArithmeticOverflow)?
            .checked_add(ag_block as u64)
            .ok_or(FsError::ArithmeticOverflow)
    }

    /// Calculates the byte offset for a given block number.
    pub fn block_to_byte_offset(&self, block: u64) -> FsResult<u64> {
        block
            .checked_mul(self.block_size as u64)
            .ok_or(FsError::ArithmeticOverflow)
    }

    /// Calculates which AG contains a given block.
    pub fn block_to_ag(&self, block: u64) -> FsResult<(u32, u32)> {
        let ag = (block / self.ag_blocks as u64) as u32;
        let ag_block = (block % self.ag_blocks as u64) as u32;
        if ag >= self.ag_count {
            return Err(FsError::InvalidBlockAddress);
        }
        Ok((ag, ag_block))
    }

    /// Gets filesystem size in bytes.
    pub fn size_bytes(&self) -> FsResult<u64> {
        self.total_blocks
            .checked_mul(self.block_size as u64)
            .ok_or(FsError::ArithmeticOverflow)
    }

    /// Serialize the superblock to bytes (without CRC - caller should
    /// recalculate).
    ///
    /// Returns XFS_SB_SIZE_V5 bytes for v5 or XFS_SB_SIZE_V4 bytes for v4.
    pub fn to_bytes(&self) -> [u8; XFS_SB_SIZE_V5] {
        let mut buf = [0u8; XFS_SB_SIZE_V5];

        // Basic info
        buf[0x000..0x004].copy_from_slice(&self.magic.to_be_bytes());
        buf[0x004..0x008].copy_from_slice(&self.block_size.to_be_bytes());

        // Block counts
        buf[0x008..0x010].copy_from_slice(&self.total_blocks.to_be_bytes());
        buf[0x010..0x018].copy_from_slice(&self.realtime_blocks.to_be_bytes());
        buf[0x018..0x020].copy_from_slice(&self.realtime_extents.to_be_bytes());

        // UUID
        buf[0x020..0x030].copy_from_slice(&self.uuid);

        // Log and root
        buf[0x030..0x038].copy_from_slice(&self.log_start.to_be_bytes());
        buf[0x038..0x040].copy_from_slice(&self.root_inode.to_be_bytes());
        buf[0x040..0x048].copy_from_slice(&self.realtime_bitmap_inode.to_be_bytes());
        buf[0x048..0x050].copy_from_slice(&self.realtime_summary_inode.to_be_bytes());

        // Sizes
        buf[0x050..0x054].copy_from_slice(&self.realtime_extent_size.to_be_bytes());
        buf[0x054..0x058].copy_from_slice(&self.ag_blocks.to_be_bytes());
        buf[0x058..0x05C].copy_from_slice(&self.ag_count.to_be_bytes());
        buf[0x05C..0x060].copy_from_slice(&self.realtime_bitmap_blocks.to_be_bytes());
        buf[0x060..0x064].copy_from_slice(&self.log_blocks.to_be_bytes());
        buf[0x064..0x066].copy_from_slice(&self.version.to_be_bytes());
        buf[0x066..0x068].copy_from_slice(&self.sector_size.to_be_bytes());
        buf[0x068..0x06A].copy_from_slice(&self.inode_size.to_be_bytes());
        buf[0x06A..0x06C].copy_from_slice(&self.inodes_per_block.to_be_bytes());
        buf[0x06C..0x078].copy_from_slice(&self.name);

        // Log2 values
        buf[0x078] = self.block_log;
        buf[0x079] = self.sector_log;
        buf[0x07A] = self.inode_log;
        buf[0x07B] = self.inode_per_block_log;
        buf[0x07C] = self.ag_block_log;
        buf[0x07D] = self.realtime_extent_log;
        buf[0x07E] = self.in_progress;
        buf[0x07F] = self.inode_max_percent;

        // Inode/block stats
        buf[0x080..0x088].copy_from_slice(&self.inode_count.to_be_bytes());
        buf[0x088..0x090].copy_from_slice(&self.free_inodes.to_be_bytes());
        buf[0x090..0x098].copy_from_slice(&self.free_blocks.to_be_bytes());
        buf[0x098..0x0A0].copy_from_slice(&self.free_realtime_extents.to_be_bytes());
        buf[0x0C8..0x0CC].copy_from_slice(&self.features2.to_be_bytes());

        // Preserve the v4 fields that are not represented by this struct.
        buf[0x0C0] = self.dir_block_log;
        buf[0x0C1] = self.log_sector_log;
        buf[0x0C2..0x0C4].copy_from_slice(&self.log_sector_size.to_be_bytes());
        buf[0x0C4..0x0C8].copy_from_slice(&self.log_unit.to_be_bytes());
        buf[0x0B4..0x0B8].copy_from_slice(&self.inode_align.to_be_bytes());

        // V5 fields
        if self.is_v5() {
            buf[0x0D0..0x0D4].copy_from_slice(&self.features_compat.to_be_bytes());
            buf[0x0D4..0x0D8].copy_from_slice(&self.features_ro_compat.to_be_bytes());
            buf[0x0D8..0x0DC].copy_from_slice(&self.features_incompat.to_be_bytes());
            buf[0x0DC..0x0E0].copy_from_slice(&self.features_log_incompat.to_be_bytes());
            buf[0x0E0..0x0E4].copy_from_slice(&self.crc.to_le_bytes());
            buf[0x0E4..0x0E8].copy_from_slice(&self.sparse_inode_align.to_be_bytes());
            buf[0x0E8..0x0F0].copy_from_slice(&self.project_quota_inode.to_be_bytes());
            buf[0x0F0..0x0F8].copy_from_slice(&self.lsn.to_be_bytes());
            buf[0x0F8..0x108].copy_from_slice(&self.meta_uuid);
        }

        buf
    }

    /// Apply the parsed superblock fields to an existing sector while
    /// preserving fields this parser does not yet decode.
    ///
    /// XFS uses the otherwise undocumented v4 range `0xA0..0xC8` for quota and
    /// implementation-specific state.  Zeroing that range during a counter
    /// update would silently change filesystem policy, so writers must patch
    /// only the fields represented by [`Self`].
    #[cfg(feature = "alloc")]
    pub fn apply_to_sector(&self, raw: &[u8]) -> FsResult<Vec<u8>> {
        let sector_size = usize::from(self.sector_size);
        if raw.len() < sector_size || sector_size < XFS_SB_SIZE_V4 {
            return Err(FsError::BufferTooSmall);
        }
        let encoded = self.to_bytes();
        let mut sector = raw[..sector_size].to_vec();
        sector[..0xA0].copy_from_slice(&encoded[..0xA0]);
        sector[0xB4..0xB8].copy_from_slice(&encoded[0xB4..0xB8]);
        sector[0xC0..0xC8].copy_from_slice(&encoded[0xC0..0xC8]);
        sector[0xC8..0xCC].copy_from_slice(&encoded[0xC8..0xCC]);
        if self.is_v5() {
            sector[0xD0..0x108].copy_from_slice(&encoded[0xD0..0x108]);
            crate::crc::recalculate_crc_le(&mut sector, 0xE0).ok_or(FsError::BufferTooSmall)?;
        }
        Ok(sector)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate alloc;
    use alloc::{vec, vec::Vec};

    #[test]
    fn test_parse_too_small() {
        let buf = [0u8; 100];
        assert!(matches!(
            Superblock::parse(&buf),
            Err(FsError::BufferTooSmall)
        ));
    }

    #[test]
    fn test_parse_invalid_magic() {
        let mut buf = [0u8; XFS_SB_SIZE_V4];
        // Wrong magic
        buf[0..4].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]);
        assert!(matches!(
            Superblock::parse(&buf),
            Err(FsError::InvalidMagic)
        ));
    }

    #[test]
    fn test_parse_valid_v4() {
        let mut buf = [0u8; XFS_SB_SIZE_V4];
        // Set valid magic
        buf[0..4].copy_from_slice(&XFS_SB_MAGIC.to_be_bytes());
        // Set block size to 4096
        buf[4..8].copy_from_slice(&4096u32.to_be_bytes());
        // Set total blocks to 1024
        buf[0x008..0x010].copy_from_slice(&1024u64.to_be_bytes());
        // Set AG blocks to 1024
        buf[0x054..0x058].copy_from_slice(&1024u32.to_be_bytes());
        // Set AG count to 1
        buf[0x058..0x05C].copy_from_slice(&1u32.to_be_bytes());
        // Set version
        buf[0x064..0x066].copy_from_slice(&4u16.to_be_bytes());
        // Set sector size
        buf[0x066..0x068].copy_from_slice(&512u16.to_be_bytes());
        // Set inode size and inodes per block
        buf[0x068..0x06A].copy_from_slice(&256u16.to_be_bytes());
        buf[0x06A..0x06C].copy_from_slice(&16u16.to_be_bytes());

        // Logs
        buf[0x078] = 12; // block_log
        buf[0x079] = 9; // sector_log
        buf[0x07A] = 8; // inode_log
        buf[0x07B] = 4; // inode_per_block_log
        buf[0x07C] = 10; // ag_block_log

        let sb = Superblock::parse(&buf).expect("Valid v4 superblock should parse");
        assert_eq!(sb.magic, XFS_SB_MAGIC);
        assert_eq!(sb.block_size, 4096);
        assert_eq!(sb.ag_count, 1);
        assert_eq!(sb.ag_blocks, 1024);
    }

    #[test]
    fn test_is_v5() {
        let mut buf = [0u8; XFS_SB_SIZE_V4];
        buf[0..4].copy_from_slice(&XFS_SB_MAGIC.to_be_bytes());
        buf[4..8].copy_from_slice(&4096u32.to_be_bytes());
        buf[0x008..0x010].copy_from_slice(&1024u64.to_be_bytes());
        buf[0x054..0x058].copy_from_slice(&1024u32.to_be_bytes());
        buf[0x058..0x05C].copy_from_slice(&1u32.to_be_bytes());
        buf[0x066..0x068].copy_from_slice(&512u16.to_be_bytes());
        buf[0x068..0x06A].copy_from_slice(&256u16.to_be_bytes());
        buf[0x06A..0x06C].copy_from_slice(&16u16.to_be_bytes());
        buf[0x078] = 12; // block_log
        buf[0x079] = 9; // sector_log
        buf[0x07A] = 8; // inode_log
        buf[0x07B] = 4; // inode_per_block_log
        buf[0x07C] = 10; // ag_block_log

        // Version 4
        buf[0x064..0x066].copy_from_slice(&4u16.to_be_bytes());
        let sb = Superblock::parse(&buf).unwrap();
        assert!(!sb.is_v5());

        // Version 5
        let mut buf5 = [0u8; XFS_SB_SIZE_V5];
        buf5[..XFS_SB_SIZE_V4].copy_from_slice(&buf);
        buf5[0x064..0x066].copy_from_slice(&5u16.to_be_bytes());
        let sb = Superblock::parse(&buf5).unwrap();
        assert!(sb.is_v5());
    }

    fn valid_superblock_buffer(version: u16, len: usize) -> Vec<u8> {
        let mut buf = vec![0u8; len];
        buf[0..4].copy_from_slice(&XFS_SB_MAGIC.to_be_bytes());
        buf[4..8].copy_from_slice(&4096u32.to_be_bytes());
        buf[0x008..0x010].copy_from_slice(&1024u64.to_be_bytes());
        buf[0x054..0x058].copy_from_slice(&1024u32.to_be_bytes());
        buf[0x058..0x05C].copy_from_slice(&1u32.to_be_bytes());
        buf[0x064..0x066].copy_from_slice(&version.to_be_bytes());
        buf[0x066..0x068].copy_from_slice(&512u16.to_be_bytes());
        buf[0x068..0x06A].copy_from_slice(&256u16.to_be_bytes());
        buf[0x06A..0x06C].copy_from_slice(&16u16.to_be_bytes());
        buf[0x078] = 12;
        buf[0x079] = 9;
        buf[0x07A] = 8;
        buf[0x07B] = 4;
        buf[0x07C] = 10;
        buf
    }

    #[test]
    fn v5_requires_the_complete_fixed_header() {
        let buf = valid_superblock_buffer(XFS_SB_VERSION_5, XFS_SB_SIZE_V4);
        assert!(matches!(
            Superblock::parse(&buf),
            Err(FsError::BufferTooSmall)
        ));
    }

    #[test]
    fn inode_chunk_alignment_is_parsed_and_serialized() {
        let mut buf = valid_superblock_buffer(XFS_SB_VERSION_4, XFS_SB_SIZE_V4);
        buf[0xB4..0xB8].copy_from_slice(&8u32.to_be_bytes());
        let sb = Superblock::parse(&buf).unwrap();
        assert_eq!(sb.inode_align, 8);
        assert_eq!(&sb.to_bytes()[0xB4..0xB8], &8u32.to_be_bytes());
    }

    #[test]
    fn version_is_checked_by_nibble() {
        let buf = valid_superblock_buffer(
            XFS_SB_VERSION_4 | XFS_SB_VERSION_MOREBITSBIT,
            XFS_SB_SIZE_V4,
        );
        assert!(Superblock::parse(&buf).is_ok());

        let buf = valid_superblock_buffer(6, XFS_SB_SIZE_V4);
        assert!(matches!(
            Superblock::parse(&buf),
            Err(FsError::UnsupportedVersion)
        ));
    }

    #[test]
    fn rejects_out_of_range_log_fields() {
        for offset in [0x078, 0x079, 0x07A, 0x07B, 0x07C, 0x07D] {
            let mut buf = valid_superblock_buffer(XFS_SB_VERSION_4, XFS_SB_SIZE_V4);
            buf[offset] = 32;
            assert!(matches!(Superblock::parse(&buf), Err(FsError::Corrupted)));
        }
    }

    #[test]
    fn rejects_inconsistent_ag_coverage() {
        let mut buf = valid_superblock_buffer(XFS_SB_VERSION_4, XFS_SB_SIZE_V4);
        buf[0x058..0x05C].copy_from_slice(&2u32.to_be_bytes());
        buf[0x008..0x010].copy_from_slice(&1024u64.to_be_bytes());
        assert!(matches!(Superblock::parse(&buf), Err(FsError::Corrupted)));

        buf[0x008..0x010].copy_from_slice(&2049u64.to_be_bytes());
        assert!(matches!(Superblock::parse(&buf), Err(FsError::Corrupted)));

        // A shorter final AG is valid.
        buf[0x008..0x010].copy_from_slice(&1500u64.to_be_bytes());
        assert!(Superblock::parse(&buf).is_ok());
    }

    #[test]
    fn log_geometry_is_left_to_the_log_reader() {
        let mut buf = valid_superblock_buffer(XFS_SB_VERSION_5, XFS_SB_SIZE_V5);
        buf[0x030..0x038].copy_from_slice(&u64::MAX.to_be_bytes());
        buf[0x060..0x064].copy_from_slice(&u32::MAX.to_be_bytes());
        let sb = Superblock::parse(&buf).unwrap();
        assert_eq!(sb.log_start, u64::MAX);
        assert_eq!(sb.log_blocks, u32::MAX);
    }

    #[test]
    fn rejects_unknown_features_and_gates_known_features_by_mount_mode() {
        let mut unknown = valid_superblock_buffer(XFS_SB_VERSION_5, XFS_SB_SIZE_V5);
        unknown[0x0D8..0x0DC].copy_from_slice(&(1u32 << 30).to_be_bytes());
        assert!(matches!(
            Superblock::parse(&unknown),
            Err(FsError::NotSupported)
        ));

        for feature in [
            XFS_SB_FEAT_INCOMPAT_BIGTIME,
            XFS_SB_FEAT_INCOMPAT_NREXT64,
            XFS_SB_FEAT_INCOMPAT_METADIR,
            XFS_SB_FEAT_INCOMPAT_EXCHANGE,
            XFS_SB_FEAT_INCOMPAT_PARENT,
            XFS_SB_FEAT_INCOMPAT_NEEDSREPAIR,
        ] {
            let mut buf = valid_superblock_buffer(XFS_SB_VERSION_5, XFS_SB_SIZE_V5);
            buf[0x0D8..0x0DC].copy_from_slice(&feature.to_be_bytes());
            let sb = Superblock::parse(&buf).unwrap();
            let read_only_supported = matches!(
                feature,
                XFS_SB_FEAT_INCOMPAT_BIGTIME
                    | XFS_SB_FEAT_INCOMPAT_NREXT64
                    | XFS_SB_FEAT_INCOMPAT_PARENT
            );
            assert_eq!(
                sb.validate_feature_support(true).is_ok(),
                read_only_supported
            );
            assert_eq!(
                sb.validate_feature_support(false).is_ok(),
                matches!(
                    feature,
                    XFS_SB_FEAT_INCOMPAT_BIGTIME
                        | XFS_SB_FEAT_INCOMPAT_PARENT
                        | XFS_SB_FEAT_INCOMPAT_NREXT64
                )
            );
        }

        for feature in [
            XFS_SB_FEAT_RO_COMPAT_FINOBT,
            XFS_SB_FEAT_RO_COMPAT_INOBTCNT,
            XFS_SB_FEAT_RO_COMPAT_REFLINK,
            XFS_SB_FEAT_RO_COMPAT_RMAPBT,
        ] {
            let mut buf = valid_superblock_buffer(XFS_SB_VERSION_5, XFS_SB_SIZE_V5);
            buf[0x0D4..0x0D8].copy_from_slice(&feature.to_be_bytes());
            let sb = Superblock::parse(&buf).unwrap();
            assert!(sb.validate_feature_support(true).is_ok());
            assert_eq!(
                sb.validate_feature_support(false).is_ok(),
                matches!(
                    feature,
                    XFS_SB_FEAT_RO_COMPAT_FINOBT
                        | XFS_SB_FEAT_RO_COMPAT_REFLINK
                        | XFS_SB_FEAT_RO_COMPAT_RMAPBT
                )
            );
        }

        let mut log_feature = valid_superblock_buffer(XFS_SB_VERSION_5, XFS_SB_SIZE_V5);
        log_feature[0x0DC..0x0E0].copy_from_slice(&1u32.to_be_bytes());
        assert!(matches!(
            Superblock::parse(&log_feature)
                .unwrap()
                .validate_feature_support(true),
            Err(FsError::NotSupported)
        ));
    }

    #[test]
    fn v5_crc_covers_exactly_one_sector() {
        let mut buf = valid_superblock_buffer(XFS_SB_VERSION_5, 1024);
        for byte in &mut buf[512..] {
            *byte = 0xA5;
        }
        let crc = crate::crc::xfs_crc32c(&buf[..512]);
        buf[0xE0..0xE4].copy_from_slice(&crc.to_le_bytes());

        let sb = Superblock::parse(&buf).unwrap();
        assert!(sb.verify_crc(&buf).is_ok());

        let mut corrupted = buf;
        corrupted[512] ^= 1;
        assert!(sb.verify_crc(&corrupted).is_ok());
        corrupted[20] ^= 1;
        assert!(matches!(sb.verify_crc(&corrupted), Err(FsError::Corrupted)));
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn applying_to_sector_preserves_unparsed_v4_fields() {
        let mut raw = valid_superblock_buffer(XFS_SB_VERSION_5, 512);
        raw[0xA0..0xC0].fill(0x5A);
        let mut sb = Superblock::parse(&raw).unwrap();
        sb.free_blocks = 77;
        sb.free_inodes = 11;

        let sector = sb.apply_to_sector(&raw).unwrap();
        assert_eq!(&sector[0xA0..0xC8], &raw[0xA0..0xC8]);
        let updated = Superblock::parse(&sector).unwrap();
        assert_eq!(updated.free_blocks, 77);
        assert_eq!(updated.free_inodes, 11);
        assert!(updated.verify_crc(&sector).is_ok());
    }

    #[test]
    fn v5_crc_verification() {
        let mut buf = [0u8; 512];
        buf[0..4].copy_from_slice(&XFS_SB_MAGIC.to_be_bytes());
        buf[4..8].copy_from_slice(&4096u32.to_be_bytes());
        buf[0x008..0x010].copy_from_slice(&1024u64.to_be_bytes());
        buf[0x054..0x058].copy_from_slice(&1024u32.to_be_bytes());
        buf[0x058..0x05C].copy_from_slice(&1u32.to_be_bytes());
        buf[0x064..0x066].copy_from_slice(&5u16.to_be_bytes());
        buf[0x066..0x068].copy_from_slice(&512u16.to_be_bytes());
        buf[0x068..0x06A].copy_from_slice(&256u16.to_be_bytes());
        buf[0x06A..0x06C].copy_from_slice(&16u16.to_be_bytes());
        buf[0x078] = 12;
        buf[0x079] = 9;
        buf[0x07A] = 8;
        buf[0x07B] = 4;
        buf[0x07C] = 10;

        let mut hashed = buf;
        hashed[0xE0..0xE4].fill(0);
        let crc = crate::crc::xfs_crc32c(&hashed);
        buf[0xE0..0xE4].copy_from_slice(&crc.to_le_bytes());

        let sb = Superblock::parse(&buf).unwrap();
        assert!(sb.verify_crc(&buf).is_ok());

        let mut corrupted = buf;
        corrupted[0x20] ^= 0xFF;
        assert!(matches!(sb.verify_crc(&corrupted), Err(FsError::Corrupted)));
    }
}
