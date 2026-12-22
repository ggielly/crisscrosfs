# CrissCrossFS — XFS filesystem driver for Windows

CrissCrossFS is an experimental XFS filesystem driver for Windows, written in Rust. It uses WinFsp for the kernel-mode filesystem interface and a user-mode Rust VFS for XFS parsing, reads, and transactional writes to regular image files.

> **Status:** experimental. Do not use on production data. Physical disks, partitions, and volumes remain read-only. Writable image mounts use the real XFS internal log, but supported on-disk feature combinations and directory geometries are intentionally bounded.

## Features

- Read access to XFS v4 and v5 filesystems
- Local, extent, and B+tree file reads
- Shortform, block, leaf, and node-directory reads, with hash-directed DA lookup for large directories
- Concurrent inode/directory/extent caches, IOCP-backed positional disk I/O, and asynchronous WinFsp pending responses
- Transactional image-file writes with XFS log-v2 buffer/inode records, dirty bitmaps, tail advancement, group commit, and recovery
- Per-inode locking and bounded delayed allocation with explicit flush-on-close/sync
- POSIX access-ACL to Windows DACL mapping (read-only ACL mutation)
- Local `user.*` extended attributes: list, get, set/replace and remove through the VFS
- BNO/CNT and INOBT/FINOBT allocation, including inode-chunk creation and removal
- Local/extent/B+tree file writes, sparse holes, truncate, and timestamps
- File/directory/symlink creation, hard links, unlink, rename and exchange
- Shortform, block, single-leaf, and multi-level DA-node directories with multiple free-index blocks
- Physical disk, partition, volume, and image-file sources
- WinFsp mount/unmount lifecycle and clean shutdown records
- Property-based parser tests, real-image write regressions, and libFuzzer targets

## Requirements

- Windows 10/11 x64
- Administrator privileges for raw disk access
- [WinFsp](https://winfsp.dev/) 2.1 or newer
- Rust nightly (`rust-toolchain.toml`)
- LLVM/libclang available to `bindgen`; set `LIBCLANG_PATH` to the directory containing `libclang.dll` if Cargo cannot find it

## Build

```powershell
cargo build -p fs-winfsp-glue
```

The executables are written to `target\debug\crisscrossfs.exe` (CLI) and
`target\debug\crisscrossfs-gui.exe` (GUI).

For a release build:

```powershell
cargo build -p fs-winfsp-glue --release
```

## Usage

Run from an elevated terminal.

```powershell
# Mount an XFS partition by drive letter
crisscrossfs.exe mount --partition D: --mount-point X:

# Mount a physical disk
crisscrossfs.exe mount --disk 1 --mount-point X:

# Mount an XFS image file read-only
crisscrossfs.exe mount --image C:\images\disk.img --mount-point X:

# Mount a regular XFS image file read-write (experimental)
crisscrossfs.exe mount --image C:\images\disk.img --mount-point X: --rw

# Mount a Windows volume path
crisscrossfs.exe mount --volume '\\.\HarddiskVolume5' --mount-point X:

# Inspect or list an image
crisscrossfs.exe info --image C:\images\disk.img
crisscrossfs.exe ls --image C:\images\disk.img /

# Scan physical disks
crisscrossfs.exe scan
```

Press `Ctrl+C` to unmount. Writable mounts flush metadata and append a clean unmount record during shutdown. `--rw` is rejected for physical disks, partitions, and Windows volume paths; it is accepted only for regular image files.

Use `--case-insensitive` to accept case-insensitive lookup (ambiguous names are rejected), `--dispatcher-threads N` to tune WinFsp dispatcher concurrency, and `--io-workers N` to size the blocking VFS worker pool used by asynchronous pending responses (`0` keeps the automatic default). The GUI remains native Win32.

### Writable-image limitations

The writer fails closed rather than silently producing incomplete metadata:

- New inode chunks may grow the INOBT/FINOBT by allocating additional tree blocks from the same allocation group; surplus tree blocks are returned to free space when the tree shrinks. The chunk's inode images are written and flushed before the transaction that links them commits, so a crash before that commit leaves inode bytes only in still-free space.
- Realtime or quota-enabled filesystems are rejected.
- RMAPBT owner/offset records and AGF counters are maintained, but only with synthetic tests: no RMAPBT image is available for real validation.
- REFCOUNBT is parsed and rebuilt at any depth; shared and CoW staging extents are rejected, and refcount records are not mutated.
- A transaction larger than one 32 KiB log record is split across records with `XLOG_CONTINUE_TRANS` operations, which both commit and recovery reassemble. Grouped flushes of many dirty inodes are also split into several records, and records wrap to the beginning of the log with a new cycle number when they do not fit.
- WinFsp read/write/readdir callbacks return asynchronously, but the VFS interface itself remains synchronous and executes on a bounded worker pool. Disk completion uses IOCP; IoRing and fully async VFS traits are not implemented.
- Pending async read/write callbacks use owned buffers for request-lifetime safety, so they add one copy compared with the synchronous fast path.
- Dirty data is capped at 4 MiB per file and 16 MiB globally. A file with pending data flushes it when it hits its cap; under heavy parallel writes, a write can still fail with out-of-memory while other files hold the global budget, and succeeds once those writes are flushed (`flush_file`, `sync`, or unmount).
- Extended-attribute mutation supports `user.*` xattrs in the local (shortform) fork and in a single leaf block, including remote values stored in separate blocks and attribute bmbt forks; user, trusted, security and system namespace names are mapped. Existing attribute-fork bytes are preserved when inodes are rewritten, and unlinking an inode with attribute extents is rejected rather than leaking those blocks. A data-fork rebuild recomputes `di_nblocks` from data and BMBT blocks only, so remote attribute-fork blocks are not included.
- Log replay applies regular buffer items only. XFS inode-buffer (`XFS_BLF_INODE_BUF`) next-unlinked handling, the cancel table, and per-item on-disk LSN comparison are not implemented; a valid log that needs them may be rejected instead of replayed. Recovery spans a log wrap: records from the older cycle are replayed from the recorded tail up to the head.
- Several v5 metadata writers still stamp LSN 0 (BMBT, BNO/CNT, IBT/FIBT); crash ordering relies on the log record, not on the metadata LSN.
- WinFsp `create` ignores the caller's security descriptor (ACL mutation is not supported); new files and directories use 0644/0755.
- The async I/O worker pool and its callback queue are bounded; past the queue ceiling the dispatcher runs the work inline, so a burst of pending requests throttles instead of growing memory without limit.
- A pathological 255-byte XFS name made mostly of invalid bytes can expand past Windows' 255 UTF-16-unit component limit and become unreachable through WinFsp.
- Linux `xfs_repair` and Linux mount validation are still required before release. A real WinFsp mount on Windows has been exercised read-only and writable, including a crash followed by log replay.

### Log and crash recovery

- Transactions are appended to the real XFS internal log and replayed by the next writable mount; the tail is checkpointed synchronously, so already-applied records are never replayed over reused data.
- A record whose header frames correctly but is larger than one 32 KiB in-core buffer (Linux `logbsize` can reach 256 KiB) is reported as `NotSupported` instead of being skipped, so a committed transaction is never silently dropped.
- Read-only mounts never replay the log. When the log still holds committed transactions the driver warns that recent changes are not visible, the equivalent of Linux `norecovery`; mount read-write to replay them.
- Writable mounts log a warning: the writer is experimental, so keep a backup of the image and validate it with `xfs_repair` afterwards.

## Desktop GUI

`crisscrossfs-gui.exe` is a native Win32 front-end built directly on the `windows`
crate: it lists the XFS volumes found on the machine plus any image file you
pick, mounts and unmounts them on a free drive letter, and keeps running in the
notification area when the window is closed.

```powershell
# Windowless build, meant for Explorer or a Start-menu shortcut
target\debug\crisscrossfs-gui.exe

# Same UI from a console (handy while developing)
crisscrossfs.exe gui
```

The tray icon offers *Show CrissCrossFS*, *Unmount all*, *Open settings folder*
and *Exit*. The GUI and the CLI share the same mount layer, so a volume mounted
from the GUI behaves exactly like one mounted with `crisscrossfs mount`.

The list shows the source, XFS label, size and mount status of every detected
volume. Selecting a row fills the details pane below it: for image files it
shows the filesystem version, geometry, free space, label, UUID, enabled
features, and whether the experimental writer accepts the volume (the same
feature check a writable mount performs); physical volumes are always
read-only. **Case-insensitive lookup** is passed to the mounted filesystem, and
both checkboxes take effect at mount time.

The GUI remembers its state in `%APPDATA%\CrissCrossFS\gui.toml`: the read-write
and case-insensitive choices, dispatcher/worker counts, and the last image files
opened, which are re-listed (and re-summarized) at the next start. **Start with
Windows** adds or removes the per-user `HKCU\...\CurrentVersion\Run` entry.

A warning icon appears next to the status line when the last mount or unmount
needs attention: a volume that was not cleanly unmounted (its log still needs
replay, or was replayed), a corrupted filesystem that failed to mount, or a
volume that could not be closed cleanly. The affected row is marked with `⚠` and
the **Logs** button opens a window with the full activity log (timestamps,
mount/unmount results, warnings and errors) that can be selected and copied.

With **Read-write** ticked on an image file, the XFS root owner is mapped to
your Windows account: files created on Linux by root become editable from
Explorer, while the POSIX group/world bits still apply to other accounts.

## Windows service

```powershell
crisscrossfs.exe service install
crisscrossfs.exe service start
crisscrossfs.exe service stop
crisscrossfs.exe service uninstall
```

The service is registered as **CrissCrossFS Service** (`CrissCrossFSService`) and runs as `LocalSystem`. Install it only from a protected directory and review the mount-point access policy before exposing volumes to other users.

## POSIX permissions and Windows ACLs

XFS `mode`/`uid`/`gid` are mapped to a protected Windows DACL:

- uid 0 → the account that mounted a **writable** volume, so the person who
  mounted the image gets the POSIX owner class (images are normally created by
  root with 0755/0644 modes, which would otherwise be read-only for everyone);
  read-only mounts map uid 0 to `NT AUTHORITY\SYSTEM`. gid 0 →
  `BUILTIN\Administrators` in both cases.
- Non-root IDs are **not guessed**. They must be listed in an optional
  `XFS_ACL_MAP` TOML file; an unmapped uid gets an empty DACL (fail closed).
- Owner/group/other rights use explicit deny ACEs to reproduce POSIX class
  precedence instead of Windows' usual union of matching allow ACEs.
- Read-only mounts never grant write/delete rights.
- Sticky directories do not receive `FILE_DELETE_CHILD`. Setuid/setgid have no
  Windows ACL equivalent and are ignored.
- When the inode has a `system.posix_acl_access` xattr, its entries and mask are
  mapped instead of the mode bits: owner → named user → owning group → other
  precedence, deny ACEs before allow ACEs, and a named entry whose SID is not
  mapped denies access. A malformed or oversized ACL yields an empty DACL
  (fail closed).
- Default ACLs (`system.posix_acl_default`) are decoded and exposed through the
  VFS, but Windows has no equivalent inheritance, so new files never inherit
  XFS default ACLs. ACLs are read-only: there is no `setxattr` path.

Example `xfs-acl.toml`:

```toml
[uids]
"1000" = "S-1-5-21-100-200-300-1001"
"1001" = "CURRENT_USER"

[gids]
"1000" = "S-1-5-32-545"
```

```powershell
$env:XFS_ACL_MAP = "C:\path\to\xfs-acl.toml"
crisscrossfs.exe mount --image C:\images\disk.img --mount-point X:
```

Without this file only root-owned entries are accessible, and non-root inodes
stay invisible (empty DACL) until they are mapped. This conservative default
prevents an XFS gid from silently granting access to every authenticated
Windows user.

## Tests

```powershell
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

The suite includes real XFS v5 fixtures under `test-images/`, VFS read/readdir regressions, and `crates/xfs-vfs/tests/write_image.rs`, which mutates only a disposable temporary copy. The bundled fixtures use reflink/refcount. REFCOUNBT is parsed and preserved and shared extents are refused, so the writable tests mount them directly; RMAPBT has synthetic allocator coverage only, since no RMAPBT fixture is available. Sparse-inode filesystems are supported. The write suite covers allocation, sparse writes, truncate, BMBT conversion, directory growth, namespace operations, the delalloc backpressure flush, inode-chunk growth after the existing free inodes are exhausted, clean shutdown, and read-only reopen. The driver has also been mounted through WinFsp on Windows (read-only and writable, with a simulated crash and replay). Linux `xfs_repair` and a Linux mount round trip are still required before release.

## Fuzzing

```powershell
cargo install cargo-fuzz --locked
cargo fuzz run superblock_fuzz
cargo fuzz run log_record_fuzz
cargo fuzz run inode_fuzz
cargo fuzz run directory_fuzz
```
The fuzz workspace is checked (`cargo check --manifest-path fuzz/Cargo.toml`), but running libFuzzer needs a sanitizer-capable nightly toolchain; the MSVC nightly used here does not ship the ASan runtime. The same decoders are also exercised by the proptest suite, which runs on every `cargo test`.

## Documentation

Design notes live in `docs/`; start with [`docs/write-path.md`](docs/write-path.md)
for the writable-image transaction, allocator and recovery model.

```powershell
cargo doc --workspace --document-private-items --open
```

## License

GPL-3.0.
