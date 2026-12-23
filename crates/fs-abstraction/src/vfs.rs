//! Virtual File System (VFS) traits.
//!
//! This module defines the core traits that all filesystem implementations
//! must implement to be usable through the VFS layer.
//!
//! # Architecture
//!
//! The VFS layer provides a uniform interface between the platform-specific
//! code (WinFsp, FUSE, etc.) and the filesystem implementations (XFS, ext4,
//! etc.).
//!
//! ```text
//! Platform Layer (WinFsp/FUSE)
//!          │
//!          ▼
//!    ┌─────────────┐
//!    │ VFS Traits  │  ◄── This module
//!    └─────────────┘
//!          │
//!    ┌─────┼─────┐
//!    ▼     ▼     ▼
//!   XFS  ext4  btrfs
//! ```
//!
//! # Design Principles
//!
//! 1. **Stateless Operations**: The `VfsFileSystem` trait operates on inode
//!    numbers. File handles and state are managed by the platform layer.
//!
//! 2. **Inode-Centric**: All operations use inode numbers as the primary
//!    identifier. This matches the Unix/Linux filesystem model.
//!
//! 3. **Thread Safety**: All traits require `Send + Sync` for concurrent
//!    access.
//!
//! 4. **Default Implementations**: Write operations have default
//!    implementations that return `ReadOnly` error, making read-only
//!    filesystems easy to implement.

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "alloc")]
use alloc::{string::String, sync::Arc, vec::Vec};

#[cfg(feature = "alloc")]
use crate::types::{VfsDirEntry, VfsVolumeInfo};
use crate::{
    capabilities::FsCapabilities,
    error::{FsError, FsResult},
    types::{RenameFlags, VfsFileInfo, VfsPosixAcl, VfsTimestamp},
};

/// Main filesystem trait.
///
/// All filesystem implementations must implement this trait to be usable
/// through the VFS layer. The trait is designed to be object-safe, allowing
/// use of `dyn VfsFileSystem`.
///
/// # Thread Safety
///
/// Implementations must be thread-safe (`Send + Sync`). Multiple threads
/// may call methods concurrently on the same filesystem instance.
///
/// # Error Handling
///
/// All methods return `FsResult<T>` which wraps `Result<T, FsError>`.
/// Implementations should map their internal errors to appropriate `FsError`
/// variants.
#[cfg(feature = "alloc")]
pub trait VfsFileSystem: Send + Sync {
    // =========================================================================
    // Identification & Capabilities
    // =========================================================================

    /// Returns the filesystem type name.
    ///
    /// This should be a short, lowercase identifier like "xfs", "ext4",
    /// "btrfs".
    fn fs_type(&self) -> &'static str;

    /// Returns the filesystem capabilities.
    ///
    /// The VFS layer uses this to:
    /// - Reject unsupported operations early
    /// - Report correct information to applications
    /// - Adapt behavior (e.g., case sensitivity)
    fn capabilities(&self) -> &FsCapabilities;

    /// Enables optional case-insensitive lookup. Backends must reject ambiguous
    /// names rather than choosing a directory entry arbitrarily.
    fn set_case_insensitive_lookup(&self, _enabled: bool) {}

    fn is_case_insensitive_lookup(&self) -> bool {
        false
    }

    // =========================================================================
    // Volume Operations
    // =========================================================================

    /// Returns the root directory inode number.
    ///
    /// For most Unix filesystems, this is inode 2.
    fn root_inode(&self) -> u64;

    /// Returns volume information.
    ///
    /// This includes total/free space, filesystem type, and other metadata.
    fn get_volume_info(&self) -> FsResult<VfsVolumeInfo>;

    /// Synchronizes all pending writes to disk.
    ///
    /// For read-only filesystems, this is a no-op.
    fn sync(&self) -> FsResult<()> {
        Ok(())
    }

    /// Makes one file's pending writes durable without syncing the volume.
    /// Backends whose writes are already durable may leave this as a no-op.
    fn flush_file(&self, _ino: u64) -> FsResult<()> {
        Ok(())
    }

    /// Flush and place the filesystem in a clean shutdown state.
    ///
    /// Read-only filesystems normally need only [`Self::sync`]. Writable
    /// backends may override this to write an unmount record after all pending
    /// metadata is durable.
    fn shutdown(&self) -> FsResult<()> {
        self.sync()
    }

    /// Whether the volume was not cleanly unmounted when it was opened.
    ///
    /// A writable mount reports `true` when the journal still held committed
    /// transactions and had to be replayed. A read-only mount reports `true`
    /// when such transactions are pending but cannot be replayed without
    /// writing. Front-ends use this to warn the user that the volume is in an
    /// inconsistent state or that recent changes are missing.
    fn unclean_unmount(&self) -> bool {
        false
    }

    // =========================================================================
    // Inode Operations
    // =========================================================================

    /// Returns file metadata for an inode.
    ///
    /// # Arguments
    /// * `ino` - Inode number
    ///
    /// # Errors
    /// * `FsError::InodeNotFound` - Inode doesn't exist
    fn stat(&self, ino: u64) -> FsResult<VfsFileInfo>;

    /// Returns validated raw POSIX ACL xattrs without implying write support.
    ///
    /// Backends that already include ACLs in [`Self::stat`] need not override
    /// this method. A backend may override it when ACL loading is optional or
    /// decoupled from its ordinary metadata cache.
    fn read_posix_acl(&self, ino: u64) -> FsResult<Option<VfsPosixAcl>> {
        self.stat(ino).map(|info| info.posix_acl)
    }

    /// List extended attribute names stored for an inode.
    ///
    /// Backends that cannot mutate attributes still implement this as a read.
    fn list_xattr(&self, _ino: u64) -> FsResult<Vec<String>> {
        Err(FsError::NotSupported)
    }

    /// Read one extended attribute value.
    fn get_xattr(&self, _ino: u64, _name: &str) -> FsResult<Vec<u8>> {
        Err(FsError::NotSupported)
    }

    /// Set (create or replace) one extended attribute.
    fn set_xattr(&self, _ino: u64, _name: &str, _value: &[u8]) -> FsResult<()> {
        Err(FsError::NotSupported)
    }

    /// Remove one extended attribute.
    fn remove_xattr(&self, _ino: u64, _name: &str) -> FsResult<()> {
        Err(FsError::NotSupported)
    }

    /// Returns metadata for several inodes while preserving input order.
    ///
    /// Backends may batch inode-buffer reads. Errors are per item so callers
    /// such as readdir can skip one corrupt entry without losing the listing.
    fn stat_many(&self, inos: &[u64]) -> Vec<FsResult<VfsFileInfo>> {
        inos.iter().map(|&ino| self.stat(ino)).collect()
    }

    /// Looks up an entry in a directory by name.
    ///
    /// # Arguments
    /// * `parent_ino` - Parent directory inode
    /// * `name` - Entry name to look up
    ///
    /// # Errors
    /// * `FsError::NotFound` - Entry doesn't exist
    /// * `FsError::NotADirectory` - Parent is not a directory
    fn lookup(&self, parent_ino: u64, name: &str) -> FsResult<VfsFileInfo>;

    fn lookup_wide(&self, parent_ino: u64, name: &[u16]) -> FsResult<VfsFileInfo> {
        self.lookup(parent_ino, &String::from_utf16_lossy(name))
    }

    /// Resolves a path to an inode number.
    ///
    /// # Arguments
    /// * `path` - Path relative to filesystem root (e.g., "/dir/file" or
    ///   "dir/file")
    ///
    /// # Errors
    /// * `FsError::NotFound` - Path component doesn't exist
    /// * `FsError::NotADirectory` - Path component is not a directory
    fn resolve_path(&self, path: &str) -> FsResult<u64>;

    /// UTF-16 path resolution for frontends that already have a Windows path.
    /// Backends with byte-preserving names should override this to avoid a
    /// lossy UTF-16 → UTF-8 conversion.
    fn resolve_path_wide(&self, path: &[u16]) -> FsResult<u64> {
        self.resolve_path(&String::from_utf16_lossy(path))
    }

    // =========================================================================
    // Read Operations
    // =========================================================================

    /// Reads data from a file.
    ///
    /// # Arguments
    /// * `ino` - File inode
    /// * `offset` - Starting offset in bytes
    /// * `buf` - Buffer to read into
    ///
    /// # Returns
    /// Number of bytes actually read. May be less than `buf.len()` at EOF.
    ///
    /// # Errors
    /// * `FsError::IsADirectory` - Inode is a directory
    fn read(&self, ino: u64, offset: u64, buf: &mut [u8]) -> FsResult<usize>;

    /// Reads directory entries.
    ///
    /// # Arguments
    /// * `ino` - Directory inode
    ///
    /// # Returns
    /// Vector of directory entries. Does NOT include "." and ".." entries.
    ///
    /// # Errors
    /// * `FsError::NotADirectory` - Inode is not a directory
    fn readdir(&self, ino: u64) -> FsResult<Vec<VfsDirEntry>>;

    /// Reads symlink target.
    ///
    /// # Arguments
    /// * `ino` - Symlink inode
    ///
    /// # Returns
    /// The symlink target path as a string.
    ///
    /// # Errors
    /// * `FsError::NotSupported` - Inode is not a symlink
    fn readlink(&self, ino: u64) -> FsResult<String>;

    // =========================================================================
    // Write Operations (optional - check capabilities first)
    // =========================================================================

    /// Writes data to a file.
    ///
    /// # Arguments
    /// * `ino` - File inode
    /// * `offset` - Starting offset in bytes
    /// * `data` - Data to write
    ///
    /// # Returns
    /// Number of bytes written.
    ///
    /// # Errors
    /// * `FsError::ReadOnly` - Filesystem is read-only
    /// * `FsError::NoSpace` - No space left on device
    fn write(&self, ino: u64, offset: u64, data: &[u8]) -> FsResult<usize> {
        let _ = (ino, offset, data);
        Err(FsError::ReadOnly)
    }

    /// Writes data and returns post-write metadata when the backend can provide
    /// it without an extra inode read.
    fn write_with_info(
        &self,
        ino: u64,
        offset: u64,
        data: &[u8],
    ) -> FsResult<(usize, VfsFileInfo)> {
        let written = self.write(ino, offset, data)?;
        Ok((written, self.stat(ino)?))
    }

    /// Atomically appends data at the current end of file and returns the
    /// post-write metadata. Backends without an atomic primitive may use the
    /// default, but concurrent writers should override it.
    fn append_with_info(&self, ino: u64, data: &[u8]) -> FsResult<(usize, VfsFileInfo)> {
        let offset = self.stat(ino)?.size;
        self.write_with_info(ino, offset, data)
    }

    /// Creates a new regular file.
    ///
    /// # Arguments
    /// * `parent_ino` - Parent directory inode
    /// * `name` - New file name
    /// * `mode` - Unix permission mode (e.g., 0o644)
    ///
    /// # Returns
    /// File info of the newly created file.
    ///
    /// # Errors
    /// * `FsError::ReadOnly` - Filesystem is read-only
    fn create_file(&self, parent_ino: u64, name: &str, mode: u32) -> FsResult<VfsFileInfo> {
        let _ = (parent_ino, name, mode);
        Err(FsError::ReadOnly)
    }

    /// Creates a new directory.
    ///
    /// # Arguments
    /// * `parent_ino` - Parent directory inode
    /// * `name` - New directory name
    /// * `mode` - Unix permission mode (e.g., 0o755)
    ///
    /// # Returns
    /// File info of the newly created directory.
    ///
    /// # Errors
    /// * `FsError::ReadOnly` - Filesystem is read-only
    fn create_directory(&self, parent_ino: u64, name: &str, mode: u32) -> FsResult<VfsFileInfo> {
        let _ = (parent_ino, name, mode);
        Err(FsError::ReadOnly)
    }

    /// Creates a symbolic link.
    ///
    /// # Arguments
    /// * `parent_ino` - Parent directory inode
    /// * `name` - Symlink name
    /// * `target` - Symlink target path
    ///
    /// # Returns
    /// File info of the newly created symlink.
    fn create_symlink(&self, parent_ino: u64, name: &str, target: &str) -> FsResult<VfsFileInfo> {
        let _ = (parent_ino, name, target);
        Err(FsError::ReadOnly)
    }

    /// Creates a hard link.
    ///
    /// # Arguments
    /// * `target_ino` - Inode to link to
    /// * `parent_ino` - Parent directory for new link
    /// * `name` - Name of new link
    ///
    /// # Returns
    /// Updated file info (with incremented nlink).
    fn link(&self, target_ino: u64, parent_ino: u64, name: &str) -> FsResult<VfsFileInfo> {
        let _ = (target_ino, parent_ino, name);
        Err(FsError::ReadOnly)
    }

    /// Replaces the permission bits and access ACL of an inode atomically.
    ///
    /// `acl` is the raw `system.posix_acl_access` value; `None` removes the
    /// extended ACL and leaves only the mode bits. Backends that cannot apply
    /// both in one transaction return `NotSupported`.
    fn set_acl(&self, _ino: u64, _mode: u32, _acl: Option<&[u8]>) -> FsResult<()> {
        Err(FsError::NotSupported)
    }

    /// Creates a regular file with an initial access ACL.
    ///
    /// `acl` is the raw `system.posix_acl_access` value. The ACL must be
    /// applied in the same transaction as the creation: a backend that cannot
    /// do that returns `NotSupported` instead of creating the file without it,
    /// which would silently widen access.
    fn create_file_with_acl(
        &self,
        parent_ino: u64,
        name: &str,
        mode: u32,
        acl: Option<&[u8]>,
    ) -> FsResult<VfsFileInfo> {
        if acl.is_some() {
            return Err(FsError::NotSupported);
        }
        self.create_file(parent_ino, name, mode)
    }

    /// Creates a directory with an initial access ACL, atomically.
    fn create_directory_with_acl(
        &self,
        parent_ino: u64,
        name: &str,
        mode: u32,
        acl: Option<&[u8]>,
    ) -> FsResult<VfsFileInfo> {
        if acl.is_some() {
            return Err(FsError::NotSupported);
        }
        self.create_directory(parent_ino, name, mode)
    }

    /// Creates a copy-on-write clone of a file's data (reflink).
    ///
    /// The new file starts with the source's contents and size, but its data
    /// extents are shared, so a later write to either file must copy the
    /// affected blocks first. Backends without reflink support return
    /// `NotSupported`.
    fn reflink(&self, _source_ino: u64, _parent_ino: u64, _name: &str) -> FsResult<VfsFileInfo> {
        Err(FsError::NotSupported)
    }

    /// Removes a file or empty directory.
    ///
    /// # Arguments
    /// * `parent_ino` - Parent directory inode
    /// * `name` - Name of entry to remove
    /// * `target_ino` - Inode of the target (for validation)
    ///
    /// # Errors
    /// * `FsError::ReadOnly` - Filesystem is read-only
    /// * `FsError::NotFound` - Entry doesn't exist
    /// * `FsError::IsADirectory` - Target is a non-empty directory
    fn unlink(&self, parent_ino: u64, name: &str, target_ino: u64) -> FsResult<()> {
        let _ = (parent_ino, name, target_ino);
        Err(FsError::ReadOnly)
    }

    /// Renames or moves a file or directory.
    ///
    /// # Arguments
    /// * `old_parent` - Source parent directory inode
    /// * `old_name` - Source entry name
    /// * `new_parent` - Destination parent directory inode
    /// * `new_name` - Destination entry name
    /// * `flags` - Rename behavior flags
    fn rename(
        &self,
        old_parent: u64,
        old_name: &str,
        new_parent: u64,
        new_name: &str,
        flags: RenameFlags,
    ) -> FsResult<()> {
        let _ = (old_parent, old_name, new_parent, new_name, flags);
        Err(FsError::ReadOnly)
    }

    /// Sets file size (truncate or extend).
    ///
    /// # Arguments
    /// * `ino` - File inode
    /// * `size` - New file size
    fn set_size(&self, ino: u64, size: u64) -> FsResult<()> {
        let _ = (ino, size);
        Err(FsError::ReadOnly)
    }

    /// Sets file timestamps.
    ///
    /// # Arguments
    /// * `ino` - File inode
    /// * `atime` - New access time (None to keep current)
    /// * `mtime` - New modification time (None to keep current)
    fn set_times(
        &self,
        ino: u64,
        atime: Option<VfsTimestamp>,
        mtime: Option<VfsTimestamp>,
    ) -> FsResult<()> {
        let _ = (ino, atime, mtime);
        Err(FsError::ReadOnly)
    }

    // =========================================================================
    // Cache Management
    // =========================================================================

    /// Pins an inode for an open handle. Unlink must not reclaim its data until
    /// every successful pin has been released.
    fn pin_inode(&self, _ino: u64) -> FsResult<()> {
        Ok(())
    }

    fn unpin_inode(&self, _ino: u64) {}

    /// Invalidates cached data for an inode.
    ///
    /// Called when external changes may have occurred or after write
    /// operations.
    fn invalidate_inode(&self, ino: u64);

    /// Invalidates all cached data.
    ///
    /// Called during unmount or when major changes occur.
    fn invalidate_all_caches(&self);
}

// =============================================================================
// Object-Safe Extensions
// =============================================================================

/// Extension trait for cloning boxed filesystems.
#[cfg(feature = "alloc")]
pub trait VfsFileSystemExt {
    /// Wraps the filesystem in an Arc for shared ownership.
    fn into_arc(self) -> Arc<dyn VfsFileSystem>
    where
        Self: Sized + 'static;
}

#[cfg(feature = "alloc")]
impl<T: VfsFileSystem + 'static> VfsFileSystemExt for T {
    fn into_arc(self) -> Arc<dyn VfsFileSystem> {
        Arc::new(self)
    }
}

// =============================================================================
// BlockDevice Trait (for filesystem implementations)
// =============================================================================

/// Block device trait for reading raw disk data.
///
/// Filesystem implementations use this to read from the underlying storage.
#[cfg(feature = "alloc")]
pub trait BlockDevice: Send + Sync {
    /// Reads data from the device at the specified offset.
    ///
    /// # Arguments
    /// * `offset` - Byte offset to read from
    /// * `buf` - Buffer to read into
    ///
    /// # Returns
    /// Number of bytes read.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> FsResult<usize>;

    /// Writes data to the device at the specified offset.
    ///
    /// # Arguments
    /// * `offset` - Byte offset to write at
    /// * `data` - Data to write
    ///
    /// # Returns
    /// Number of bytes written.
    fn write_at(&self, offset: u64, data: &[u8]) -> FsResult<usize> {
        let _ = (offset, data);
        Err(FsError::ReadOnly)
    }

    /// Returns the total size of the device in bytes.
    fn size(&self) -> u64;

    /// Returns the sector size (typically 512 or 4096).
    fn sector_size(&self) -> u32 {
        512
    }

    /// Whether this device implements writable positional I/O.
    ///
    /// The default is `false`; read-only devices must not be passed to a
    /// writable filesystem constructor. Implementations that override
    /// `write_at` should also override this capability query.
    fn supports_write(&self) -> bool {
        false
    }

    /// Flushes any cached writes to the device.
    fn flush(&self) -> FsResult<()> {
        Ok(())
    }
}
