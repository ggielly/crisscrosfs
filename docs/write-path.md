# Writable image path

This note describes how a metadata mutation reaches the XFS image, which
invariants the code enforces, and which parts still need external validation.
It complements `README.md` (user-facing limits) and `ROADMAP.md` (priorities).

## Layers

```text
fs-winfsp-glue  WinFsp callbacks, mount policy, ACL mapping, disk sources
      │
      ▼
xfs-vfs         XfsVfs, inode/directory caches, writer, allocators, journal
      │
      ▼
xfs-rs          on-disk codecs: superblock, inode, btree, dir, log, attr
```

`XfsVfs` in `crates/xfs-vfs/src/filesystem.rs` implements the
`VfsFileSystem` trait from `fs-abstraction`. Only regular image files are
mounted writable; physical disks, partitions and Windows volume paths are
read-only by construction.

## Transaction lifecycle

A mutation (create, write, unlink, rename, truncate, timestamp) runs under the
metadata write lock and the per-inode lock, then:

1. **Prepare.** Data blocks are allocated through `BlockAllocator`,
   delalloc blocks are staged, inodes are read, mutated and serialized, and
   directory blocks are rebuilt in memory. New metadata is staged in a
   `WriteBatch`, keyed by byte offset. Staging the same offset again replaces
   the image but keeps the original bytes for rollback.
2. **Stage metadata.** `allocator.stage`, `inode_allocator.stage` and
   `stage_superblock` write the mutated free-space trees, AGI/AGF sectors,
   inode B+trees and superblock counters into the same batch.
3. **Commit to the log.** `WriteBatch` turns the buffers into XFS log buffer
   items plus logical inode items and hands them to `Journal::commit` (or
   `commit_group`). The record is encoded, written and flushed. Only after
   that flush is the metadata applied, and the applied metadata is flushed
   again before the tail advances.
4. **Finish.** `finish_transaction` clears the transaction-local counters of
   both allocators. If anything fails, the journal is poisoned and the mount
   refuses further writes; remount recovery replays the durable record.

Data blocks are written before the committing record and restored from
`data_rollback` if preparation fails before the record is durable. A grouped
flush of many dirty inodes is split into several records once its approximate
payload reaches 16 KiB, so each record stays inside the 32 KiB limit; every
split batch stages its own superblock counters and is independently durable.

## Allocator accounting

- `BlockAllocator` keeps a per-AG model of free extents. BNO and CNT are
  cross-checked on load, mutated together, and rebuilt with the canonical
  short-B+tree planner. `free_block_delta` feeds `sb_fdblocks`.
- REFCOUNBT is parsed at any depth, cross-checked against the AGF block count,
  and rebuilt unchanged. Its records are never mutated: any extent it tracks is
  shared or CoW-staged, and allocating or freeing it is refused.
- The reverse-map tree records the owner and offset of every extent allocated
  or freed, and is rebuilt at staging time with a fixed point over its own
  blocks. AGF root, level and block counters follow the plan. This path has
  synthetic unit tests only, because no RMAPBT image is available.
- `InodeAllocator` keeps per-AG AGI state plus INOBT (and FINOBT) records.
  `agi_count` and `sb_icount` count the inodes that *exist* in chunks;
  `agi_freecount` and `sb_ifree` count the free ones. Allocating or freeing an
  inode in an existing chunk therefore changes only the free counts. Creating
  a chunk adds 64 to both the total and the free counts.
- New chunks are allocated on an `sb_inoalignmt` boundary, initialized with
  valid empty inode images (magic, version, `di_next_unlinked`, and on v5
  `di_ino`, `di_uuid` and CRC), and linked into INOBT/FINOBT/AGI in the same
  transaction. The inode images are written and flushed first: until the
  linking transaction commits those blocks are still free, so a crash can
  only leave inode bytes in free space. This also keeps a whole chunk out of
  the 32 KiB log record.
- Freeing the last inode of a chunk removes its INOBT/FINOBT record,
  decrements AGI and superblock counters by the chunk's physical inode count,
  and queues the chunk blocks for release to the allocator. Sparse chunks
  release only the blocks that still contain a physical inode.
- Chunk creation grows the INOBT/FINOBT with extra blocks from the same AG
  when the new record no longer fits in a leaf; the AGI tree level and block
  counts are updated in the same transaction. When a tree shrinks, surplus
  blocks are returned to the allocator before its free-space trees are
  rebuilt.

## Log and recovery

`Journal` writes standard v2 records (512-byte header, native-endian items,
cycle stamps, CRC32C) and wraps to the next cycle when a record does not fit.
Recovery scans the physical log, replays committed buffer and logical inode
items up to the last clean-unmount record, and spans log cycles when the log
wrapped without a clean unmount: replay starts at the recorded tail and walks
the old cycle's records before the new cycle's. Read-only mounts never replay;
they only warn when replay would be needed.

A transaction that does not fit one record is written as several records;
operations are merged across them and `XLOG_CONTINUE_TRANS` fragments are
appended to the operation they continue before decoding.

`user.*` extended attributes can be set, replaced and removed in the local
(shortform) fork and in a single leaf block, including values stored in remote
blocks. The mutation adjusts `di_forkoff`, `di_aformat`, `di_anextents`,
`di_nblocks` and the inode CRC, allocates or frees the leaf and remote blocks,
and is logged as a normal inode transaction. Attribute bmbt forks are parsed, rebuilt and mutated too.

Not implemented: `XFS_BLF_INODE_BUF` next-unlinked processing, the cancellation
table, and per-item on-disk LSN comparison.

## WinFsp smoke test (Windows)

With WinFsp installed (the `WinFsp.Launcher` service runs and
`C:\Program Files (x86)\WinFsp\bin` is on `PATH`):

```powershell
# Read-only: list and read a fixture through a drive letter.
target\debug\crisscrossfs.exe mount --image test-images\xfs-16M.img --mount-point X:
Get-ChildItem X:\
Get-Content X:\hello.txt
# Press Ctrl+C in the console to unmount.

# Writable: use a disposable copy of the fixture (it is reflink-enabled, which
# the writer accepts while refusing shared extents), then
target\debug\crisscrossfs.exe mount --image writable.img --mount-point X: --rw
Set-Content X:\winfsp-created.txt "created through WinFsp"
# Kill the host to simulate a crash, then remount --rw; the file must reappear
# after log replay.
```

## Testing

- Unit tests cover codecs, allocator math, transaction staging, journal
  framing/replay and inode-chunk initialization/accounting.
- Proptests and fuzz targets feed malformed bytes to the superblock, inode,
  log-record and directory decoders; they must never panic.
- `crates/xfs-vfs/tests/write_image.rs` runs against a disposable copy of a
  real image. The bundled fixtures are reflink-enabled: the writer accepts
  them, preserves REFCOUNBT at any depth, and refuses any extent that the
  refcount tree tracks as shared or CoW-staged. RMAPBT allocation records
  are maintained by the allocator, but no RMAPBT fixture exists to validate
  them beyond the synthetic unit tests.
- A real WinFsp mount on Windows has been exercised: read-only listing and
  reads, a writable mount where a file was created and read back, and a
  simulated crash (host killed) followed by a writable remount that replayed
  the log and exposed the file again. A clean Ctrl+C unmount is still manual.
- Still required before release: `xfs_repair -n` after the write suite and a
  Linux mount/verify/unmount round trip. The current workspace has no Linux
  host or WSL distribution, so those must run elsewhere.
