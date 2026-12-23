# CrissCrossFS — XFS filesystem driver for Windows

CrissCrossFS is an experimental XFS filesystem driver for Windows, written in Rust. It uses WinFsp for the kernel-mode filesystem interface and a user-mode Rust VFS for XFS parsing, reads, and transactional writes to regular image files.

> **Status:** experimental. Do not use on production data. Physical disks, partitions, and volumes remain read-only. Writable image mounts use the real XFS internal log, but supported on-disk feature combinations and directory geometries are intentionally bounded.


## Desktop GUI

`crisscrossfs-gui.exe` is a native Win32 front-end built directly on the `windows`
crate: it lists the XFS volumes found on the machine plus any image file you
pick, mounts and unmounts them on a free drive letter, and keeps running in the
notification area when the window is closed.

![CrissCrossFS desktop GUI](docs/screenshots/gui.png)

## Features

**Reading**
- XFS v4 and v5: superblock, AG headers, inodes, directories, extent maps, attributes, ACLs, reverse maps and reference counts
- Local, extent and B+tree file reads; shortform, block, leaf and node directories with hash-directed DA lookup
- POSIX access ACLs exposed as Windows DACLs

**Writing (image files)**
- Transactional writes through the real XFS internal log: log-v2 records, replay with the cancel table, per-item LSN checks, unlinked-list reconciliation and log-wrap recovery
- Bounded delayed allocation, per-inode locks, group commit, and clean shutdown records
- Namespace: create file/directory/symlink, hard links, unlink, rename and exchange
- Data: extents, sparse holes, truncate, partial overwrite, reflink and copy-on-write for simply shared extents
- Extended attributes in local, leaf and bmbt forks with remote values, across the user, trusted, security, system and parent namespaces
- Parent pointers maintained on create/link/rename/exchange/unlink, default-ACL inheritance, and DACL to POSIX mode/ACL translation on create and `SetSecurity`

**Formatter**
- Native `format` (mkfs) for XFS v5 with the `--finobt`, `--rmapbt`, `--sparse`, `--bigtime`, `--nrext64` and `--parent` profiles

**Windows integration**
- WinFsp mount (read-only, or read-write for image files) with asynchronous pending responses over IOCP
- NTFS alternate data streams (`file.txt:stream`) mapped to `user.*` xattrs
- UUID-enrolled automount service with drive-letter takeover and restore
- Native Win32 GUI (no cross-platform toolkit): volume list, details pane, settings, tray icon and activity log

**Command line**
- `mount`, `scan`, `info`, `ls`, `cat`, `check` (`--parents`), `journal`, `parents`, `recover`, `format`
- Offline mutations: `create`, `mkdir`, `pwrite`, `rename`, `link`, `unlink`, `reflink`, `xattr`
- `automount` enrollment, `service` management and `gui`

**Validation**
- Property-based parser tests, real-image read/write regressions, Linux-created fixtures, and libFuzzer targets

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
crisscrossfs.exe cat --image C:\images\disk.img /README.txt

# Walk every directory, inode and data extent without modifying the image
crisscrossfs.exe check --image C:\images\disk.img
# Also cross-check parent-pointer records
crisscrossfs.exe check --image C:\images\disk.img --parents

# Dump the internal log (headers and decoded items) without replaying it
crisscrossfs.exe journal --image C:\images\disk.img

# Offline mutations: each command replays the log, commits through the journal
# and closes the image with a clean unmount record
crisscrossfs.exe create --image C:\images\disk.img /notes.txt
crisscrossfs.exe mkdir  --image C:\images\disk.img /backup
crisscrossfs.exe pwrite --image C:\images\disk.img /notes.txt 0 --text=hello
crisscrossfs.exe rename --image C:\images\disk.img /notes.txt /backup/notes.txt
crisscrossfs.exe link   --image C:\images\disk.img /backup/notes.txt /hard.txt
crisscrossfs.exe unlink --image C:\images\disk.img /hard.txt
crisscrossfs.exe xattr set  --image C:\images\disk.img /backup/notes.txt user.comment --text=hi
crisscrossfs.exe xattr list --image C:\images\disk.img /backup/notes.txt

# Enroll a filesystem for the automount service (read-only unless --rw)
crisscrossfs.exe automount enable 72a91ed8-c178-4b23-a8b9-71d2d336c38a
crisscrossfs.exe automount list
crisscrossfs.exe automount disable 72a91ed8-c178-4b23-a8b9-71d2d336c38a

# Replay a dirty journal and close the image cleanly
crisscrossfs.exe recover --image C:\images\disk.img

# Create a new XFS v5 filesystem (destroys the image content)
crisscrossfs.exe format --image C:\images\new.img --size 300M --yes
# Same, with parent-pointer attributes enabled
crisscrossfs.exe format --image C:\images\new.img --size 300M --parent --yes
# Enable big timestamps and free-inode btrees as well
crisscrossfs.exe format --image C:\images\new.img --size 300M --bigtime --finobt --yes

# Scan physical disks
crisscrossfs.exe scan
```

The automount service only mounts filesystems enrolled by UUID in
`%ProgramData%\CrissCrossFS\automount.toml`; it reloads that file every 30
seconds, so `automount enable`/`disable` take effect without restarting the
service. Enrollments are read-only by default, and physical volumes always mount
read-only in CrissCrossFS. When Windows already assigned a drive letter to the
volume, the service takes it over and restores the original mount point when the
device is removed or the service stops.

Press `Ctrl+C` to unmount. Writable mounts flush metadata and append a clean unmount record during shutdown. `--rw` is rejected for physical disks, partitions, and Windows volume paths; it is accepted only for regular image files.

Use `--case-insensitive` to accept case-insensitive lookup (ambiguous names are rejected), `--dispatcher-threads N` to tune WinFsp dispatcher concurrency, and `--io-workers N` to size the blocking VFS worker pool used by asynchronous pending responses (`0` keeps the automatic default). The GUI remains native Win32.

### Formatter

`format` writes a minimal, self-consistent XFS v5 filesystem: 4 KiB blocks and
512-byte inodes, one allocation group per 4096 blocks, one fully populated
inode chunk in AG 0, an internal log (about an eighth of the image), and an
empty shortform root directory. The baseline profile is deliberately minimal
(`ftype` only); `--parent`, `--bigtime`, `--finobt`, `--rmapbt` and `--sparse`
add parent pointers, big timestamps, free-inode btrees, reverse mappings and a
sparse inode chunk. Formatting is destructive: `--yes` is
required. The result
is verified by the test suite through a read-only reopen and a read-write
reopen that creates, writes and reads back a file (`crates/xfs-vfs/tests/format_image.rs`).
Not implemented yet: secondary superblock copies, AGFL reserve entries,
finobt/rmapbt/reflink/sparse-inode/bigtime/NREXT64 profiles, other block or
inode sizes, and validation with Linux `xfs_repair` (no Linux host is available
in this environment).

### Writable-image limitations

The writer fails closed rather than silently producing incomplete metadata:

- New inode chunks may grow the INOBT/FINOBT by allocating additional tree blocks from the same allocation group; surplus tree blocks are returned to free space when the tree shrinks. The chunk's inode images are written and flushed before the transaction that links them commits, so a crash before that commit leaves inode bytes only in still-free space.
- Realtime or quota-enabled filesystems are rejected.
- RMAPBT owner/offset records and AGF counters are maintained, and `format --rmapbt` produces RMAPBT images that the allocator tests exercise (allocation and release restore the metadata records); Linux `xfs_repair` validation is still missing.
- REFCOUNBT is parsed and rebuilt at any depth. `reflink` and copy-on-write writes support the simple sharing profile only: a range is either untracked or covered exactly by count-2 records. Counts above two, partial overlap, CoW staging extents owned by the Cow fork, and extent ranges that straddle a shared record are refused (fail closed); shared blocks are released by dropping a reference, never by returning them to free space.
- A transaction larger than one 32 KiB log record is split across records with `XLOG_CONTINUE_TRANS` operations, which both commit and recovery reassemble. Grouped flushes of many dirty inodes are also split into several records, and records wrap to the beginning of the log with a new cycle number when they do not fit.
- WinFsp read/write/readdir callbacks return asynchronously, but the VFS interface itself remains synchronous and executes on a bounded worker pool. Disk completion uses IOCP; IoRing and fully async VFS traits are not implemented.
- Pending async read/write callbacks use owned buffers for request-lifetime safety, so they add one copy compared with the synchronous fast path.
- Dirty data is capped at 4 MiB per file and 16 MiB globally. A file with pending data flushes it when it hits its cap; under heavy parallel writes, a write can still fail with out-of-memory while other files hold the global budget, and succeeds once those writes are flushed (`flush_file`, `sync`, or unmount).
- Alternate data streams are only supported on regular files: the mount maps every `user.*` xattr to a stream (`:name`), stream writes update the xattr atomically, and renaming or deleting a stream goes through the stream handle, never the base file. A stream cannot be renamed yet (`rename` on a stream returns `NotSupported`).
- Extended-attribute mutation supports `user.*` xattrs in the local (shortform) fork and in a single leaf block, including remote values stored in separate blocks and attribute bmbt forks; user, trusted, security, system and parent namespace names are mapped. Existing attribute-fork bytes are preserved when inodes are rewritten, and unlinking an inode with attribute extents is rejected rather than leaking those blocks. A data-fork rebuild recomputes `di_nblocks` from data and BMBT blocks only, so remote attribute-fork blocks are not included.
- Parent-pointer attributes (`parent.<dirent name>` holding `{parent inode, generation}`) are read, written and audited by `parents`, and leaf entries use Linux's hash (`dir2 namehash ^ parent ino`). When the filesystem has `XFS_SB_FEAT_INCOMPAT_PARENT` (for example after `format --parent`), create, link, rename, exchange and unlink maintain the records in the same transaction; attribute-fork layouts outside the supported profile fail closed, and no Linux XFS host was available to validate the on-disk result.
- Log replay applies regular buffer items only. XFS inode-buffer (`XFS_BLF_INODE_BUF`) next-unlinked handling, the cancel table, and per-item on-disk LSN comparison are not implemented; a valid log that needs them may be rejected instead of replayed. Recovery spans a log wrap: records from the older cycle are replayed from the recorded tail up to the head.
- Several v5 metadata writers still stamp LSN 0 (BMBT, BNO/CNT, IBT/FIBT); crash ordering relies on the log record, not on the metadata LSN.
- WinFsp `create` translates the caller's DACL into the POSIX mode and a `system.posix_acl_access` xattr applied in the same transaction as the file or directory. Deny ACEs win, inheritance-only ACEs are ignored (default ACL inheritance is not implemented), object ACEs and unrepresentable descriptors fail the create instead of widening access. `SetSecurity` translates a DACL change into one atomic mode + access-ACL update; owner/group identity changes are ignored.
- The async I/O worker pool and its callback queue are bounded; past the queue ceiling the dispatcher runs the work inline, so a burst of pending requests throttles instead of growing memory without limit.
- A pathological 255-byte XFS name made mostly of invalid bytes can expand past Windows' 255 UTF-16-unit component limit and become unreachable through WinFsp.
- Linux `xfs_repair` and Linux mount validation are still required before release. A real WinFsp mount on Windows has been exercised read-only and writable, including a crash followed by log replay.

### Log and crash recovery

- Transactions are appended to the real XFS internal log and replayed by the next writable mount; the tail is checkpointed synchronously, so already-applied records are never replayed over reused data. An empty (freshly formatted) log is treated as clean.
- A record whose header frames correctly but is larger than one 32 KiB in-core buffer (Linux `logbsize` can reach 256 KiB) is reported as `NotSupported` instead of being skipped, so a committed transaction is never silently dropped.
- Read-only mounts never replay the log. When the log still holds committed transactions the driver warns that recent changes are not visible, the equivalent of Linux `norecovery`; mount read-write to replay them.
- Writable mounts log a warning: the writer is experimental, so keep a backup of the image and validate it with `xfs_repair` afterwards.



The **File** menu holds the previous mounts, the configuration file and *Exit*;
**Help → About** shows the version and license.

![About box](docs/screenshots/about.png)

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
mount/unmount results, warnings and errors) that can be selected and copied;
**Save logs...** exports the same text to a file for a bug report.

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
