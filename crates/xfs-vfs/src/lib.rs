//! XFS VFS Implementation
//!
//! This crate provides an implementation of the VFS traits for the XFS
//! filesystem.
//!
//! # Architecture
//!
//! ```text
//! ┌─────────────────────────────────────┐
//! │          fs-winfsp-glue             │
//! │     (uses dyn VfsFileSystem)        │
//! └─────────────────────────────────────┘
//!                  │
//!                  ▼
//! ┌─────────────────────────────────────┐
//! │            xfs-vfs                  │  ◄── This crate
//! │   impl VfsFileSystem for XfsVfs     │
//! └─────────────────────────────────────┘
//!                  │
//!                  ▼
//! ┌─────────────────────────────────────┐
//! │             xfs-rs                  │
//! │      (low-level XFS parsing)        │
//! └─────────────────────────────────────┘
//! ```
//!
//! # Usage
//!
//! ```rust,no_run
//! use std::sync::Arc;
//!
//! use fs_abstraction::{BlockDevice, VfsFileSystem};
//! use xfs_vfs::XfsVfs;
//!
//! // Create a block device (disk, file, etc.)
//! // let device: Arc<dyn BlockDevice> = ...;
//!
//! // Create a structurally read-only XFS VFS instance
//! // let xfs = XfsVfs::read_only(device)?;
//!
//! // Use through VFS trait
//! // let root = xfs.root_inode();
//! // let entries = xfs.readdir(root)?;
//! ```

mod allocator;
mod cache;
mod directory;
mod error;
mod filesystem;
pub mod format;
mod inode;
mod inode_allocator;
mod inode_write;
mod io;
mod journal;
mod name_mangling;
mod read_ops;
mod transaction;
mod writer;
mod xattr;

// The legacy write_ops module remains uncompiled. The active transactional
// implementation is writer.rs; read_only constructors never expose it.

pub use error::XfsVfsError;
pub use filesystem::{ParentAudit, ParentRecord, XfsVfs};
// Re-export VFS types for convenience
pub use fs_abstraction::{
    BlockDevice,
    FsCapabilities,
    FsError,
    FsResult,
    VfsDirEntry,
    VfsFileInfo,
    VfsFileSystem,
    VfsFileType,
    VfsTimestamp,
    VfsVolumeInfo,
};
pub use journal::{dump_internal_log, JournalDump, JournalItem, JournalRecord};

/// XFS filesystem magic number
pub const XFS_MAGIC: &[u8; 4] = b"XFSB";

/// Check if a buffer starts with XFS magic number
pub fn is_xfs_filesystem(buffer: &[u8]) -> bool {
    buffer.len() >= 4 && &buffer[0..4] == XFS_MAGIC
}
