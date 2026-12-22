# CrissCrossFS Implementation Roadmap

> **Version**: 7.2
> **Last Updated**: 2026-12-22
> **Overall Status**: 🚧 Experimental read/write image support

---

## Architecture

```text
fs-abstraction → xfs-rs → xfs-vfs → fs-winfsp-glue
   (traits)    (parser)   (VFS)     (crisscrossfs.exe)
```

- `xfs-rs` owns on-disk parsing, validation, and metadata codecs.
- `xfs-vfs` owns filesystem operations, allocation, transactions, and recovery.
- `fs-winfsp-glue` owns Windows device access, WinFsp callbacks, mount policy, and ACL mapping.
- `VfsFileSystem` in `crates/fs-abstraction/src/vfs.rs` is the object-safe integration boundary.

### On-disk conventions

- XFS metadata is big-endian; CRC fields are little-endian `__le32`.
- Use checked arithmetic and bounded slices for all device-derived values.
- Use `tracing`, not ad-hoc logging.
- Verify v5 metadata CRCs before trusting structure contents.
- Preserve unmodeled inode bytes, especially the attribute fork.

---

## Current status

### Reading: experimental

- [x] XFS v4/v5 superblock, inode, extent, and B+tree parsing
- [x] Local, extent, and B+tree file reads
- [x] Sparse and unwritten extent semantics
- [x] Shortform, block, leaf, and node-directory data reads
- [x] Cycle, depth, record-count, CRC, and physical-bound validation
- [x] Real XFS v5 fixture read/readdir regressions
- [ ] Real XFS v4 image fixture
- [x] Real WinFsp mount on Windows: read-only listing/read, writable create/read, and crash followed by log replay

### Writable image mounts: experimental

- [x] Real XFS log-v2 record encoding, CRC32C, commit records, and unmount records
- [x] Logical inode log items with native-endian core and data-fork regions
- [x] Multi-record transactions with `XLOG_CONTINUE_TRANS` fragments, reassembled during recovery
- [x] Recovery scanning and replay of committed buffer and inode items
- [x] Partial-buffer dirty bitmaps (128-byte chunks)
- [x] Tail advancement after each durable metadata flush
- [x] Checked write batching, short-write retries, data-block rollback, and best-effort metadata rollback
- [x] Transactional BNO/CNT collection and rebuild
- [x] AGF, AGFL, and superblock free-space updates
- [x] Existing-chunk INOBT/FINOBT allocation/free and AGI updates
- [x] New 64-inode chunk creation: aligned block allocation, inode-image initialization, INOBT/FINOBT insertion, and AGI/superblock counting
- [x] INOBT/FINOBT growth through `plan_short_btree` extra blocks, with AGI tree levels/block counts updated
- [x] Surplus INOBT/FINOBT blocks returned to free space when the tree shrinks
- [x] Fully free inode chunks removed from INOBT/FINOBT, with AGI/superblock counters decremented and the chunk blocks returned to free space
- [x] Sparse inode B+tree records
- [x] Multi-level REFCOUNBT validation and rebuild, with shared/CoW overwrite/free rejection
- [x] Local/extent/B+tree file writes and BMBT rebuild
- [x] Hole allocation, unwritten conversion, truncate/free, and timestamps
- [x] Local → extents conversion, including inline-size extension
- [x] Partial unwritten-extent conversion without exposing stale blocks
- [x] File, directory, and inline-symlink creation
- [x] Hard links, unlink, rename/replacement, `RENAME_EXCHANGE`, and cross-directory moves
- [x] Raw-byte name handling: the writer stores original XFS names while Windows sees the reversible presentation encoding
- [x] POSIX unlink-through-handle: pinned inodes stay readable until the final close, then are reclaimed through the AGI unlinked list
- [x] Shortform and single-block directory mutation
- [x] Block → single-leaf conversion
- [x] Multi-level LEAFN/DA-node directory rebuilding with multiple free-index blocks
- [x] Attribute-fork preservation during inode serialization
- [x] Attribute-fork mutation for `user.*` xattrs in local and single-leaf forks, including remote value blocks: set/replace/remove with block allocation/free, forkoff, aformat, anextents, nblocks and CRC updates
- [x] Attribute leaf-block codec for local and remote entries (parse + serialize)
- [x] Disposable real-image write regression and clean read-only reopen on the bundled reflink fixture
- [x] Writable mounts of reflink images: REFCOUNBT preserved at any depth and shared/CoW extents refused
- [x] RMAP owner/offset tracking for allocated/freed extents, fixed-point tree rebuild and AGF root/level/block counters (synthetic tests only)
- [x] Writable reopen cross-checks AGI/INOBT/FINOBT counters and BNO/CNT free space
- [x] Filesystem-full failure, inode-chunk growth, DA-node directory growth, and attribute-fork preservation regressions
- [x] WinFsp policy permits writable regular image files only
- [x] Physical disks, partitions, and Windows volume paths remain read-only

### Explicit write limitations

The writer fails closed for these cases:

- New chunks are unavailable on allocation groups whose free space cannot satisfy the chunk alignment.
- Realtime or quota-enabled filesystems.
- REFCOUNBT mutation, including shared-refcount and CoW staging extents.
- Namespaces other than `user.*` (attribute bmbt forks are now mutable).
- Physical-device writes and service auto-mount writes.

### Validation status

- [ ] Linux `xfs_repair -n` after the real-image write suite (needs a Linux host)
- [ ] Linux mount/read/write/unmount interoperability (needs a Linux host)
- [x] Real WinFsp writable mount (a clean Ctrl+C unmount is still unscripted; crash/replay was verified)
- [x] Crash followed by recovery through WinFsp; systematic fault injection is still pending
- [ ] Larger real-image directory and allocation stress tests
- [x] Filesystem-full failure and reopen; concurrent writes are covered, broader concurrency stress is still pending

---

## Implementation map

| Area | Primary files |
|------|---------------|
| On-disk codecs | `crates/xfs-rs/src/{log_format,short_btree,bmbt_write,refcount,dir_write}.rs` |
| Journal and replay | `crates/xfs-vfs/src/journal.rs` |
| Staged writes | `crates/xfs-vfs/src/transaction.rs` |
| Block allocation | `crates/xfs-vfs/src/allocator.rs` |
| Inode allocation | `crates/xfs-vfs/src/inode_allocator.rs` |
| Mutation engine | `crates/xfs-vfs/src/writer.rs` |
| VFS dispatch/locking | `crates/xfs-vfs/src/filesystem.rs` |
| WinFsp policy | `crates/fs-winfsp-glue/src/{main,mount,disk,context,winfsp_mount}.rs` |
| Real-image writes | `crates/xfs-vfs/tests/write_image.rs` |

---

## Next priorities

### Priority 1: external correctness validation

1. Run `xfs_repair -n` on a disposable image after `write_image`.
2. Mount the image on Linux and verify namespaces, data, sparse files, and clean unmount.
3. Repeat through a real WinFsp image mount on Windows (done read-only and writable; clean unmount still manual).
4. Add crash points between log force and metadata apply, then verify replay.

### Priority 2: bounded writer completion

1. Add integration coverage for new inode-chunk allocation on a writable image (geometry, records, initialization, and AGI/superblock accounting are unit-tested).
2. Validate RMAP updates against a real RMAPBT image (`mkfs.xfs -m rmapbt=1` on Linux).
3. Add refcount-record mutation and CoW staging only with a complete reflink transaction model.
4. Add crash-injection coverage for recovery across a log wrap.
5. Add non-user attribute namespaces and validate the bmbt path with a forced-btree image.

### Priority 3: hardening and performance

1. Stress allocation, fragmentation, filesystem-full, and rollback paths.
2. Add writer fuzz targets and malformed-metadata transaction tests; parser targets (superblock, log record, inode, directory) and matching proptests exist.
3. Reduce directory rebuild amplification with in-place mutation where safe.
4. Benchmark BMBT, allocation-tree, and journal paths on larger images.
5. Keep physical-device writes disabled until exclusive-access and dismount semantics are proven.

---

## Required checks

```powershell
cargo fmt --all -- --check
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo check --workspace --all-features --all-targets
cargo check -p xfs-rs --no-default-features
cargo test -p xfs-vfs --test write_image
cargo build -p fs-winfsp-glue --release
```

The real-image write test copies `test-images/xfs-16M.img` to a temporary file. It must never modify the committed fixture.

---

## Safety policy

- Do not enable physical-device writes.
- Do not silently accept unsupported metadata features.
- Do not commit a filesystem mutation before its log record is durable.
- Do not expose a successful write when device I/O makes zero progress.
- Keep read-only mounts structurally unable to call device writes.
- Treat every writable-image mount as experimental until external checker and mount validation pass.
