//! Read-only XFS volume summary for the GUI details pane.
//!
//! The summary is derived from the primary superblock only: it describes the
//! geometry, features, and whether the experimental writer accepts the volume.
//! It never mounts the filesystem or writes to the source.

use std::{io::Read, path::Path};

use fs_abstraction::{FsError, FsResult};
use xfs_rs::{
    constants::{
        XFS_SB_FEAT_INCOMPAT_BIGTIME,
        XFS_SB_FEAT_INCOMPAT_EXCHANGE,
        XFS_SB_FEAT_INCOMPAT_FTYPE,
        XFS_SB_FEAT_INCOMPAT_METADIR,
        XFS_SB_FEAT_INCOMPAT_META_UUID,
        XFS_SB_FEAT_INCOMPAT_NEEDSREPAIR,
        XFS_SB_FEAT_INCOMPAT_NREXT64,
        XFS_SB_FEAT_INCOMPAT_PARENT,
        XFS_SB_FEAT_INCOMPAT_SPINODES,
        XFS_SB_FEAT_INCOMPAT_ZONED,
        XFS_SB_FEAT_RO_COMPAT_FINOBT,
        XFS_SB_FEAT_RO_COMPAT_INOBTCNT,
        XFS_SB_FEAT_RO_COMPAT_REFLINK,
        XFS_SB_FEAT_RO_COMPAT_RMAPBT,
        XFS_SB_FEAT_RO_COMPAT_SPARSE,
    },
    Superblock,
};

/// Superblock field holding the 12-byte volume label.
const LABEL_OFFSET: usize = 108;
const LABEL_LENGTH: usize = 12;
/// Longest superblock prefix needed to cover any supported sector size.
const MAX_PROBE: usize = 4096;

/// One-volume summary suitable for display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeSummary {
    /// XFS v5 (CRC enabled) versus v4.
    pub v5: bool,
    pub label: Option<String>,
    pub uuid: String,
    pub block_size: u32,
    pub ag_count: u32,
    pub ag_blocks: u32,
    pub inode_size: u16,
    pub inodes: u64,
    pub total_bytes: u64,
    pub free_bytes: u64,
    /// Named features that are enabled.
    pub features: Vec<String>,
    /// Whether a writable mount is expected to succeed.
    pub writable: bool,
    /// Why a writable mount is refused (empty when `writable`).
    pub writable_blockers: Vec<String>,
}

impl VolumeSummary {
    /// Read and summarize the superblock of an image file.
    pub fn from_image(path: &Path) -> FsResult<Self> {
        let mut file = std::fs::File::open(path).map_err(|_| FsError::DiskError)?;
        let mut raw = Vec::with_capacity(MAX_PROBE);
        (&mut file)
            .take(MAX_PROBE as u64)
            .read_to_end(&mut raw)
            .map_err(|_| FsError::DiskError)?;

        // The advertised sector size decides how much of the superblock the
        // v5 CRC covers, mirroring the mount path.
        let advertised = Superblock::parse(&raw)?;
        let sector_size = usize::from(advertised.sector_size);
        if sector_size < 512 || raw.len() < sector_size {
            return Err(FsError::BufferTooSmall);
        }
        let raw = &raw[..sector_size];
        let superblock = Superblock::parse(raw)?;
        if superblock.is_v5() {
            superblock.verify_crc(raw)?;
        }
        Self::from_superblock(&superblock, raw)
    }

    /// Summarize an already parsed superblock; `raw` supplies the label.
    pub fn from_superblock(superblock: &Superblock, raw: &[u8]) -> FsResult<Self> {
        let block_size = superblock.block_size;
        let total_bytes = superblock.size_bytes()?;
        let free_bytes = u64::from(block_size).saturating_mul(superblock.free_blocks);

        let mut features = Vec::new();
        let mut blockers = Vec::new();
        let incompat = superblock.features_incompat;
        for (bit, name, writable) in [
            (XFS_SB_FEAT_INCOMPAT_FTYPE, "ftype", true),
            (XFS_SB_FEAT_INCOMPAT_SPINODES, "sparse-inodes", true),
            (XFS_SB_FEAT_INCOMPAT_META_UUID, "meta-uuid", true),
            (XFS_SB_FEAT_INCOMPAT_BIGTIME, "bigtime", true),
            (XFS_SB_FEAT_INCOMPAT_NEEDSREPAIR, "needs-repair", false),
            (XFS_SB_FEAT_INCOMPAT_NREXT64, "nrext64", false),
            (XFS_SB_FEAT_INCOMPAT_EXCHANGE, "exchange", false),
            (XFS_SB_FEAT_INCOMPAT_PARENT, "parent", false),
            (XFS_SB_FEAT_INCOMPAT_METADIR, "metadir", false),
            (XFS_SB_FEAT_INCOMPAT_ZONED, "zoned", false),
        ] {
            note_feature(
                &mut features,
                &mut blockers,
                incompat & bit != 0,
                name,
                writable,
            );
        }
        let ro_compat = superblock.features_ro_compat;
        for (bit, name, writable) in [
            (XFS_SB_FEAT_RO_COMPAT_FINOBT, "finobt", true),
            (XFS_SB_FEAT_RO_COMPAT_REFLINK, "reflink", false),
            (XFS_SB_FEAT_RO_COMPAT_RMAPBT, "rmapbt", false),
            (XFS_SB_FEAT_RO_COMPAT_INOBTCNT, "inobtcount", false),
            (XFS_SB_FEAT_RO_COMPAT_SPARSE, "sparse-inode-counts", false),
        ] {
            note_feature(
                &mut features,
                &mut blockers,
                ro_compat & bit != 0,
                name,
                writable,
            );
        }

        if superblock.realtime_blocks != 0 {
            blockers.push("realtime device".to_string());
        }
        if superblock.features_log_incompat != 0 {
            blockers.push("log-incompat features".to_string());
        }
        if superblock.in_progress != 0 {
            blockers.push("mkfs/repair in progress".to_string());
        }
        if quotas_enabled(raw, superblock.is_v5()) {
            blockers.push("quotas".to_string());
        }

        let label = raw
            .get(LABEL_OFFSET..LABEL_OFFSET + LABEL_LENGTH)
            .map(|bytes| {
                let end = bytes
                    .iter()
                    .position(|byte| *byte == 0)
                    .unwrap_or(bytes.len());
                String::from_utf8_lossy(&bytes[..end]).trim().to_string()
            })
            .filter(|label| !label.is_empty());

        Ok(Self {
            v5: superblock.is_v5(),
            label,
            uuid: format_uuid(&superblock.uuid),
            block_size,
            ag_count: superblock.ag_count,
            ag_blocks: superblock.ag_blocks,
            inode_size: superblock.inode_size,
            inodes: superblock.inode_count,
            total_bytes,
            free_bytes,
            features,
            writable: blockers.is_empty(),
            writable_blockers: blockers,
        })
    }

    /// Multi-line text for the details pane.
    pub fn describe(&self) -> String {
        let mut text = String::new();
        text.push_str(&format!(
            "{} · {} total · {} free\n",
            if self.v5 { "XFS v5" } else { "XFS v4" },
            format_size(self.total_bytes),
            format_size(self.free_bytes),
        ));
        text.push_str(&format!(
            "Block {} · {} AG × {} blocks · inode {} B · {} inodes\n",
            format_size(u64::from(self.block_size)),
            self.ag_count,
            self.ag_blocks,
            self.inode_size,
            self.inodes,
        ));
        text.push_str(&format!(
            "Label: {} · UUID: {}\n",
            self.label.as_deref().unwrap_or("none"),
            self.uuid,
        ));
        let features = if self.features.is_empty() {
            "none".to_string()
        } else {
            self.features.join(", ")
        };
        text.push_str(&format!("Features: {features} · "));
        if self.writable {
            text.push_str("writable mount: yes");
        } else {
            text.push_str(&format!(
                "writable mount: no ({})",
                self.writable_blockers.join(", ")
            ));
        }
        text
    }
}

/// Record one enabled feature and, when the writer refuses it, the reason.
fn note_feature(
    features: &mut Vec<String>,
    blockers: &mut Vec<String>,
    enabled: bool,
    name: &str,
    writable: bool,
) {
    if enabled {
        features.push(name.to_string());
        if !writable {
            blockers.push(name.to_string());
        }
    }
}

/// Format a UUID the usual 8-4-4-4-12 way.
pub fn format_uuid(uuid: &[u8; 16]) -> String {
    let hex = |range: std::ops::Range<usize>| -> String {
        uuid[range]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    };
    format!(
        "{}-{}-{}-{}-{}",
        hex(0..4),
        hex(4..6),
        hex(6..8),
        hex(8..10),
        hex(10..16)
    )
}

/// Compact binary size used by the GUI ("4.0 KiB", "12.5 MiB").
pub fn format_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Whether the superblock has user/group/project quota inodes or quota flags.
fn quotas_enabled(raw: &[u8], v5: bool) -> bool {
    let offsets: &[usize] = if v5 {
        &[0xA0, 0xA8, 0xE8]
    } else {
        &[0xA0, 0xA8, 0xB0]
    };
    let inodes = offsets.iter().any(|offset| {
        raw.get(*offset..*offset + 8).is_some_and(|field| {
            let ino = u64::from_be_bytes(field.try_into().expect("8-byte slice"));
            ino != 0 && ino != u64::MAX
        })
    });
    let flags = raw
        .get(0xB8..0xBA)
        .is_some_and(|field| field.iter().any(|byte| *byte != 0));
    inodes || flags
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Option<std::path::PathBuf> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("test-images")
            .join("xfs-16M.img");
        path.is_file().then_some(path)
    }

    #[test]
    fn uuid_and_size_formatting() {
        let uuid = [
            0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
            0x77, 0x88,
        ];
        assert_eq!(format_uuid(&uuid), "12345678-9abc-def0-1122-334455667788");
        assert_eq!(format_size(0), "0 B");
        assert_eq!(format_size(4096), "4.0 KiB");
        assert_eq!(format_size(16 * 1024 * 1024), "16.0 MiB");
    }

    #[test]
    fn real_fixture_is_summarized_without_mounting() {
        let Some(path) = fixture() else {
            return;
        };
        let summary = VolumeSummary::from_image(&path).unwrap();
        assert!(summary.v5);
        assert_eq!(summary.block_size, 4096);
        assert!(summary.total_bytes > 0);
        assert!(summary.free_bytes <= summary.total_bytes);
        assert_eq!(summary.uuid.len(), 36);
        let text = summary.describe();
        assert!(text.contains("XFS v5"));
        assert!(text.contains("writable mount:"));
        assert_eq!(text.lines().count(), 4);
    }

    #[test]
    fn truncated_or_non_xfs_images_are_rejected() {
        let directory = tempfile::tempdir().unwrap();
        let empty = directory.path().join("empty.img");
        std::fs::write(&empty, []).unwrap();
        assert!(VolumeSummary::from_image(&empty).is_err());

        let junk = directory.path().join("junk.img");
        std::fs::write(&junk, vec![0x55u8; 4096]).unwrap();
        assert!(VolumeSummary::from_image(&junk).is_err());
    }
}
