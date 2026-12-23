//! CrissCrossFS CLI - Mount XFS filesystems on Windows.
//!
//! Usage:
//!   crisscrossfs mount --disk 1 --mount-point X:
//!   crisscrossfs mount --image /path/to/xfs.img --mount-point X:
//!   crisscrossfs mount --partition D: --mount-point X:
//!   crisscrossfs scan

// clap builds every command variant inline; boxing each payload would obscure
// the CLI definition for a stack-size lint that only affects debug builds.
#![allow(clippy::large_unopt_stack_frames)]

use std::{
    path::{Path, PathBuf},
    sync::{mpsc, Arc},
};

use clap::{Parser, Subcommand};
use fs_abstraction::VfsFileSystem;
use fs_winfsp_glue::{
    disk::scan_for_xfs_disks,
    error::Result,
    mount::{parse_partition, validate_mount_point, MountOptions, MountSource},
    service,
    tools,
    winfsp_mount,
    XfsWinfspError,
};
use tracing::{error, info, warn, Level};
use tracing_subscriber::FmtSubscriber;
use xfs_vfs::XfsVfs;

#[global_allocator]
static GLOBAL_ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[derive(Parser)]
#[command(name = "crisscrossfs")]
#[command(author = "CrissCrossFS contributors")]
#[command(version = "0.1.0")]
#[command(about = "CrissCrossFS — mount XFS filesystems on Windows", long_about = None)]
struct Cli {
    /// Enable debug output
    #[arg(short = 'D', long, global = true)]
    debug: bool,

    /// Enable verbose output
    #[arg(short, long, global = true)]
    verbose: bool,

    /// Enable colored output for logs
    #[arg(long, global = true)]
    color: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Mount an XFS filesystem
    #[command(group(clap::ArgGroup::new("source").required(true).multiple(false)))]
    Mount {
        /// Physical disk number (0, 1, 2...)
        #[arg(short, long, group = "source", conflicts_with_all = ["image", "partition", "volume"])]
        disk: Option<u32>,

        /// Path to XFS image file
        #[arg(short, long, group = "source", conflicts_with_all = ["disk", "partition", "volume"])]
        image: Option<PathBuf>,

        /// Partition drive letter (e.g., D:)
        #[arg(short, long, group = "source", conflicts_with_all = ["disk", "image", "volume"])]
        partition: Option<String>,

        /// Volume path (e.g., \\.\HarddiskVolume5)
        #[arg(short = 'V', long, group = "source", conflicts_with_all = ["disk", "image", "partition"])]
        volume: Option<String>,

        /// Mount point (drive letter, e.g., X:)
        #[arg(short, long, required = true)]
        mount_point: String,

        /// Mount a regular XFS image file read-write (experimental)
        #[arg(long)]
        rw: bool,

        /// Resolve names case-insensitively; ambiguous names are rejected
        #[arg(long)]
        case_insensitive: bool,

        /// WinFsp dispatcher threads (0 = automatic)
        #[arg(long, default_value_t = 0)]
        dispatcher_threads: u32,

        /// Blocking VFS workers for async callbacks (0 = automatic)
        #[arg(long, default_value_t = 0)]
        io_workers: u32,

        /// External log device image (for filesystems without an internal log)
        #[arg(long)]
        log: Option<PathBuf>,
    },

    /// Scan for XFS filesystems
    Scan {
        /// Show detailed information
        #[arg(short, long)]
        verbose: bool,
    },

    /// Show information about an XFS filesystem
    #[command(group(clap::ArgGroup::new("source").required(true).multiple(false)))]
    Info {
        /// Physical disk number
        #[arg(short, long, group = "source", conflicts_with = "image")]
        disk: Option<u32>,

        /// Path to XFS image file
        #[arg(short, long, group = "source", conflicts_with = "disk")]
        image: Option<PathBuf>,
    },

    /// List contents of a directory
    #[command(group(clap::ArgGroup::new("source").required(true).multiple(false)))]
    Ls {
        /// Physical disk number
        #[arg(short, long, group = "source", conflicts_with = "image")]
        disk: Option<u32>,

        /// Path to XFS image file
        #[arg(short, long, group = "source", conflicts_with = "disk")]
        image: Option<PathBuf>,

        /// Path within the XFS filesystem
        #[arg(default_value = "/")]
        path: String,
    },

    /// Verify an image or disk without modifying it
    #[command(group(clap::ArgGroup::new("source").required(true).multiple(false)))]
    Check {
        /// Physical disk number
        #[arg(short, long, group = "source", conflicts_with = "image")]
        disk: Option<u32>,

        /// Path to XFS image file
        #[arg(short, long, group = "source", conflicts_with = "disk")]
        image: Option<PathBuf>,

        /// Print every entry while checking
        #[arg(short, long)]
        verbose: bool,

        /// Also cross-check parent-pointer records
        #[arg(long)]
        parents: bool,
    },

    /// Print a file from an XFS filesystem
    #[command(group(clap::ArgGroup::new("source").required(true).multiple(false)))]
    Cat {
        /// Physical disk number
        #[arg(short, long, group = "source", conflicts_with = "image")]
        disk: Option<u32>,

        /// Path to XFS image file
        #[arg(short, long, group = "source", conflicts_with = "disk")]
        image: Option<PathBuf>,

        /// Path within the XFS filesystem
        path: String,

        /// Byte offset to start at
        #[arg(long, default_value_t = 0)]
        offset: u64,

        /// Maximum number of bytes to print
        #[arg(long)]
        length: Option<u64>,
    },

    /// Cross-check parent-pointer records against directory entries
    #[command(group(clap::ArgGroup::new("source").required(true).multiple(false)))]
    Parents {
        /// Physical disk number
        #[arg(short, long, group = "source", conflicts_with = "image")]
        disk: Option<u32>,

        /// Path to XFS image file
        #[arg(short, long, group = "source", conflicts_with = "disk")]
        image: Option<PathBuf>,
    },

    /// Dump the internal log without replaying it
    #[command(group(clap::ArgGroup::new("source").required(true).multiple(false)))]
    Journal {
        /// Physical disk number
        #[arg(short, long, group = "source", conflicts_with = "image")]
        disk: Option<u32>,

        /// Path to XFS image file
        #[arg(short, long, group = "source", conflicts_with = "disk")]
        image: Option<PathBuf>,
    },

    /// Replay a dirty journal and close an image cleanly
    Recover {
        /// Path to XFS image file
        #[arg(short, long)]
        image: PathBuf,
    },

    /// Create a regular file in an image (read-write)
    Create {
        /// Path to XFS image file
        #[arg(short, long)]
        image: PathBuf,

        /// Path of the new file
        path: String,

        /// Octal permission mode
        #[arg(long, default_value = "644")]
        mode: String,
    },

    /// Create a directory in an image (read-write)
    Mkdir {
        /// Path to XFS image file
        #[arg(short, long)]
        image: PathBuf,

        /// Path of the new directory
        path: String,

        /// Octal permission mode
        #[arg(long, default_value = "755")]
        mode: String,
    },

    /// Write bytes into an image file (read-write)
    #[command(group(clap::ArgGroup::new("value").required(true).multiple(false)))]
    Pwrite {
        /// Path to XFS image file
        #[arg(short, long)]
        image: PathBuf,

        /// Path within the XFS filesystem
        path: String,

        /// Byte offset to write at
        offset: u64,

        /// Literal UTF-8 text
        #[arg(long, group = "value")]
        text: Option<String>,

        /// Hexadecimal bytes
        #[arg(long, group = "value")]
        hex: Option<String>,
    },

    /// Rename an entry in an image (read-write)
    Rename {
        /// Path to XFS image file
        #[arg(short, long)]
        image: PathBuf,

        /// Existing path
        from: String,

        /// New path
        to: String,

        /// Replace an existing destination
        #[arg(long)]
        replace: bool,
    },

    /// Create a hard link in an image (read-write)
    Link {
        /// Path to XFS image file
        #[arg(short, long)]
        image: PathBuf,

        /// Existing file
        target: String,

        /// Path of the new link
        link: String,
    },

    /// Remove an entry from an image (read-write)
    Unlink {
        /// Path to XFS image file
        #[arg(short, long)]
        image: PathBuf,

        /// Path to remove
        path: String,
    },

    /// Extended attributes of an inode in an image
    Xattr {
        #[command(subcommand)]
        action: XattrAction,
    },

    /// Create a copy-on-write clone of a file in an image (read-write)
    Reflink {
        /// Path to XFS image file
        #[arg(short, long)]
        image: PathBuf,

        /// Existing file to clone
        source: String,

        /// Path of the clone
        target: String,
    },

    /// Create a new XFS v5 filesystem in an image file
    Format {
        /// Path to the image file (created or truncated)
        #[arg(short, long)]
        image: PathBuf,

        /// Size such as 300M or 2G; defaults to the existing file size
        #[arg(short, long)]
        size: Option<String>,

        /// Volume label (at most 12 bytes)
        #[arg(short, long)]
        label: Option<String>,

        /// Enable parent-pointer attributes
        #[arg(long)]
        parent: bool,

        /// Enable big timestamps
        #[arg(long)]
        bigtime: bool,

        /// Build free-inode btrees (finobt)
        #[arg(long)]
        finobt: bool,

        /// Build reverse-mapping btrees (rmapbt)
        #[arg(long)]
        rmapbt: bool,

        /// Use sparse inode chunks
        #[arg(long)]
        sparse: bool,

        /// Use 64-bit extent counters (nrext64)
        #[arg(long)]
        nrext64: bool,

        /// Confirm that existing data in the image will be destroyed
        #[arg(long)]
        yes: bool,
    },

    /// Manage automatic mounting of enrolled XFS filesystems
    Automount {
        #[command(subcommand)]
        action: AutomountAction,
    },

    /// Service management commands
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },

    /// Launch the graphical interface
    Gui,
}

#[derive(Subcommand)]
enum AutomountAction {
    /// List enrolled filesystems
    List,

    /// Enroll a filesystem UUID for automatic mounting
    Enable {
        /// XFS UUID (see `info` or `scan`)
        uuid: String,

        /// Drive letter such as X: (default: automatic)
        #[arg(long, default_value = "auto")]
        drive: String,

        /// Mount read-write (physical volumes still mount read-only)
        #[arg(long)]
        rw: bool,
    },

    /// Remove an enrollment
    Disable {
        /// XFS UUID
        uuid: String,
    },

    /// Show the enrollment file location and its entries
    Status,
}

#[derive(Subcommand)]
enum ServiceAction {
    /// Install the CrissCrossFS service
    Install,
    /// Uninstall the CrissCrossFS service
    Uninstall,
    /// Start the CrissCrossFS service
    Start,
    /// Stop the CrissCrossFS service
    Stop,
    /// Run as a service (internal use)
    Run,
}

#[derive(Subcommand)]
enum XattrAction {
    /// List attribute names
    List {
        /// Path to XFS image file
        #[arg(short, long)]
        image: PathBuf,

        /// Path within the XFS filesystem
        path: String,
    },

    /// Print one attribute value
    Get {
        /// Path to XFS image file
        #[arg(short, long)]
        image: PathBuf,

        /// Path within the XFS filesystem
        path: String,

        /// Attribute name (for example user.comment)
        name: String,

        /// Print bytes as hexadecimal
        #[arg(long)]
        hex: bool,
    },

    /// Create or replace an attribute
    #[command(group(clap::ArgGroup::new("value").required(true).multiple(false)))]
    Set {
        /// Path to XFS image file
        #[arg(short, long)]
        image: PathBuf,

        /// Path within the XFS filesystem
        path: String,

        /// Attribute name (for example user.comment)
        name: String,

        /// Literal UTF-8 text
        #[arg(long, group = "value")]
        text: Option<String>,

        /// Hexadecimal bytes
        #[arg(long, group = "value")]
        hex: Option<String>,
    },

    /// Remove an attribute
    Remove {
        /// Path to XFS image file
        #[arg(short, long)]
        image: PathBuf,

        /// Path within the XFS filesystem
        path: String,

        /// Attribute name (for example user.comment)
        name: String,
    },
}

fn main() {
    let cli = Cli::parse();

    // Enable Windows ANSI color support if requested
    if cli.color {
        // Enable global colored logging
        fs_winfsp_glue::colored_log::enable_colors();

        #[cfg(windows)]
        {
            use windows::Win32::System::Console::{
                GetStdHandle,
                SetConsoleMode,
                CONSOLE_MODE,
                ENABLE_VIRTUAL_TERMINAL_PROCESSING,
                STD_ERROR_HANDLE,
                STD_OUTPUT_HANDLE,
            };
            unsafe {
                // Enable ANSI for stdout
                if let Ok(handle) = GetStdHandle(STD_OUTPUT_HANDLE) {
                    let mut mode = CONSOLE_MODE(0);
                    if windows::Win32::System::Console::GetConsoleMode(handle, &mut mode).is_ok() {
                        let _ = SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
                    }
                }
                // Enable ANSI for stderr (important for our colored logs)
                if let Ok(handle) = GetStdHandle(STD_ERROR_HANDLE) {
                    let mut mode = CONSOLE_MODE(0);
                    if windows::Win32::System::Console::GetConsoleMode(handle, &mut mode).is_ok() {
                        let _ = SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
                    }
                }
            }
        }
    }

    // Initialize logging based on global debug/verbose flags
    let log_level = if cli.debug {
        Level::TRACE
    } else if cli.verbose {
        Level::DEBUG
    } else {
        Level::INFO
    };

    FmtSubscriber::builder()
        .with_max_level(log_level)
        .with_target(false)
        .with_ansi(cli.color)
        .with_writer(std::io::stderr)
        .init();

    let result = match cli.command {
        Commands::Mount {
            disk,
            image,
            partition,
            volume,
            mount_point,
            rw,
            case_insensitive,
            dispatcher_threads,
            io_workers,
            log,
        } => resolve_mount_source(disk, image, partition, volume).and_then(|source| {
            let options = MountOptions {
                source,
                mount_point: validate_mount_point(&mount_point)?,
                read_only: !rw,
                debug: cli.debug,
                case_insensitive_lookup: case_insensitive,
                dispatcher_threads,
                io_workers,
                log_image: log,
                ..Default::default()
            };
            cmd_mount(options)
        }),

        Commands::Scan { verbose } => cmd_scan(verbose || cli.debug),

        Commands::Info { disk, image } => {
            resolve_read_source(disk, image).and_then(|source| cmd_info(source, cli.debug))
        }

        Commands::Ls { disk, image, path } => {
            resolve_read_source(disk, image).and_then(|source| cmd_ls(source, &path, cli.debug))
        }

        Commands::Check {
            disk,
            image,
            verbose,
            parents,
        } => resolve_read_source(disk, image)
            .and_then(|source| cmd_check(source, verbose || cli.debug, parents)),

        Commands::Cat {
            disk,
            image,
            path,
            offset,
            length,
        } => resolve_read_source(disk, image)
            .and_then(|source| cmd_cat(source, &path, offset, length)),

        Commands::Parents { disk, image } => resolve_read_source(disk, image).and_then(cmd_parents),

        Commands::Journal { disk, image } => resolve_read_source(disk, image).and_then(cmd_journal),

        Commands::Recover { image } => cmd_recover(&image),

        Commands::Create { image, path, mode } => cmd_create(&image, &path, &mode),

        Commands::Mkdir { image, path, mode } => cmd_mkdir(&image, &path, &mode),

        Commands::Pwrite {
            image,
            path,
            offset,
            text,
            hex,
        } => parse_value(&text, &hex).and_then(|bytes| cmd_pwrite(&image, &path, offset, &bytes)),

        Commands::Rename {
            image,
            from,
            to,
            replace,
        } => cmd_rename(&image, &from, &to, replace),

        Commands::Link {
            image,
            target,
            link,
        } => cmd_link(&image, &target, &link),

        Commands::Unlink { image, path } => cmd_unlink(&image, &path),

        Commands::Xattr { action } => cmd_xattr(action),

        Commands::Reflink {
            image,
            source,
            target,
        } => cmd_reflink(&image, &source, &target),

        Commands::Format {
            image,
            size,
            label,
            parent,
            bigtime,
            finobt,
            rmapbt,
            sparse,
            nrext64,
            yes,
        } => cmd_format(
            &image,
            size.as_deref(),
            label.as_deref(),
            parent,
            bigtime,
            finobt,
            rmapbt,
            sparse,
            nrext64,
            yes,
        ),

        Commands::Automount { action } => cmd_automount(action),

        Commands::Service { action } => match action {
            ServiceAction::Install => cmd_service_install(),
            ServiceAction::Uninstall => cmd_service_uninstall(),
            ServiceAction::Start => cmd_service_start(),
            ServiceAction::Stop => cmd_service_stop(),
            ServiceAction::Run => cmd_service_run(),
        },

        Commands::Gui => cmd_gui(cli.debug),
    };

    if let Err(e) = result {
        error!("Error: {}", e);
        std::process::exit(1);
    }
}

fn resolve_mount_source(
    disk: Option<u32>,
    image: Option<PathBuf>,
    partition: Option<String>,
    volume: Option<String>,
) -> Result<MountSource> {
    if let Some(disk_number) = disk {
        Ok(MountSource::DiskNumber(disk_number))
    } else if let Some(path) = image {
        Ok(MountSource::ImageFile(path))
    } else if let Some(value) = partition {
        Ok(MountSource::Partition(parse_partition(&value)?))
    } else if let Some(path) = volume {
        Ok(MountSource::DiskPath(path))
    } else {
        Err(XfsWinfspError::InvalidArgument(
            "Must specify --disk, --image, --partition, or --volume".to_string(),
        ))
    }
}

fn resolve_read_source(disk: Option<u32>, image: Option<PathBuf>) -> Result<MountSource> {
    if let Some(disk_number) = disk {
        Ok(MountSource::DiskNumber(disk_number))
    } else if let Some(path) = image {
        Ok(MountSource::ImageFile(path))
    } else {
        Err(XfsWinfspError::InvalidArgument(
            "Must specify --disk or --image".to_string(),
        ))
    }
}

/// Open a validated source with the requested access mode.
///
/// Writable access is intentionally limited to regular image files. Physical
/// disks and partitions always use the read-only, GPT-aware opener.
fn open_source(
    source: &MountSource,
    read_only: bool,
) -> Result<Arc<dyn fs_abstraction::BlockDevice>> {
    fs_winfsp_glue::source::open_source(source, read_only)
}

/// Mount an XFS filesystem.
fn cmd_mount(options: MountOptions) -> Result<()> {
    info!("Mounting XFS filesystem to {}", options.mount_point);
    tracing::debug!("Mount options: {:?}", options);

    options.validate()?;
    let device = open_source(&options.source, options.read_only)?;

    // Detect and create filesystem
    info!("Detecting filesystem type...");
    let log_device = match &options.log_image {
        Some(path) => Some(open_source(
            &MountSource::ImageFile(path.clone()),
            options.read_only,
        )?),
        None => None,
    };
    let fs =
        fs_winfsp_glue::factory::detect_and_create_with_log(device, log_device, options.read_only)?;

    // Get volume info for display
    let vol_info = fs.get_volume_info()?;
    info!("XFS VFS opened successfully");
    info!("  Label: {:?}", vol_info.volume_label);
    info!("  Total: {} bytes", vol_info.total_bytes);
    info!("  Block size: {} bytes", vol_info.block_size);
    info!("  Read-only: {}", fs.capabilities().read_only);

    fs.set_case_insensitive_lookup(options.case_insensitive_lookup);
    // Start the mount using VFS layer
    let handle: winfsp_mount::MountHandle = winfsp_mount::start_mount_with_config(
        &options.mount_point,
        fs.clone(),
        options.debug,
        winfsp_mount::DispatcherConfig {
            thread_count: options.dispatcher_threads,
            io_workers: options.io_workers,
        },
    )?;

    // Show volume information
    info!("Volume Information:");
    info!("  Label: {:?}", vol_info.volume_label);
    info!("  Total size: {} bytes", vol_info.total_bytes);
    info!("  Free size: {} bytes", vol_info.free_bytes);
    info!("  Read-only: {}", fs.capabilities().read_only);

    info!("Press Ctrl+C to unmount...");

    // Wait for Ctrl+C then stop the mount
    let (sig_tx, sig_rx) = mpsc::channel::<()>();
    ctrlc::set_handler(move || {
        let _ = sig_tx.send(());
    })
    .map_err(|e| XfsWinfspError::IoError(std::io::Error::other(e)))?;

    // Block until signal received
    let _ = sig_rx.recv();

    // Stop the mount
    if let Err(error) = handle.stop() {
        tracing::warn!("Clean unmount failed: {:?}", error);
    }

    Ok(())
}

/// Scan for XFS filesystems.
fn cmd_scan(verbose: bool) -> Result<()> {
    info!("Scanning for XFS filesystems...");

    let disks = scan_for_xfs_disks();

    if disks.is_empty() {
        info!("No XFS filesystems found.");
        return Ok(());
    }

    info!("Found {} XFS filesystem(s):\n", disks.len());

    for (i, disk) in disks.iter().enumerate() {
        info!("{}. {}", i + 1, disk.disk_path);
        if verbose {
            info!("   Size: {} bytes", disk.size);
            info!("   Block size: {} bytes", disk.block_size);
            if !disk.label.is_empty() {
                info!("   Label: {}", disk.label);
            }
            if !disk.uuid.is_empty() {
                info!("   UUID: {}", disk.uuid);
            }
        }
        info!("");
    }

    Ok(())
}

/// Show XFS filesystem information.
fn cmd_info(source: MountSource, debug: bool) -> Result<()> {
    let reader = open_source(&source, true)?;
    let mut sector = vec![0u8; 512];
    fs_abstraction::BlockDevice::read_at(reader.as_ref(), 0, &mut sector)
        .map_err(|error| XfsWinfspError::XfsError(format!("{error:?}")))?;
    let fs = XfsVfs::with_options(reader, true)?;
    let vol_info = fs.get_volume_info()?;

    if debug {
        info!("Debug mode enabled for info command");
    }

    info!("XFS Filesystem Information:");
    info!("  Label: {:?}", vol_info.volume_label);
    info!("  UUID: {:?}", vol_info.uuid);
    info!(
        "  Total size: {} bytes ({:.2} GB)",
        vol_info.total_bytes,
        vol_info.total_bytes as f64 / 1_073_741_824.0
    );
    info!(
        "  Free space: {} bytes ({:.2} GB)",
        vol_info.free_bytes,
        vol_info.free_bytes as f64 / 1_073_741_824.0
    );
    info!("  Block size: {} bytes", vol_info.block_size);
    match fs_winfsp_glue::volume_info::VolumeSummary::from_superblock(fs.superblock(), &sector) {
        Ok(summary) => {
            info!(
                "  Version: {}",
                if summary.v5 { "XFS v5" } else { "XFS v4" }
            );
            info!(
                "  Allocation groups: {} x {} blocks, inode size {} bytes, {} inodes",
                summary.ag_count, summary.ag_blocks, summary.inode_size, summary.inodes
            );
            info!("  UUID string: {}", summary.uuid);
            info!(
                "  Features: {}",
                if summary.features.is_empty() {
                    "none".to_string()
                } else {
                    summary.features.join(", ")
                }
            );
            info!(
                "  Writable mount: {}",
                if summary.writable {
                    "yes".to_string()
                } else {
                    format!("no ({})", summary.writable_blockers.join(", "))
                }
            );
        }
        Err(error) => info!("  Details unavailable: {error:?}"),
    }

    Ok(())
}

/// List directory contents.
fn cmd_ls(source: MountSource, path: &str, debug: bool) -> Result<()> {
    let reader = open_source(&source, true)?;
    let fs = Arc::new(XfsVfs::with_options(reader, true)?);

    if debug {
        info!("Debug mode enabled for ls command");
    }

    let root_ino = fs.resolve_path(path)?;
    let entries = fs.readdir(root_ino)?;

    info!("Contents of {}:", path);
    info!("");

    for entry in entries {
        let type_char = match entry.file_type {
            fs_abstraction::types::VfsFileType::Directory => 'd',
            fs_abstraction::types::VfsFileType::Symlink => 'l',
            fs_abstraction::types::VfsFileType::RegularFile => '-',
            _ => '?',
        };

        info!("{}  {:>10}  {}", type_char, entry.ino, entry.name);
    }

    Ok(())
}

/// Open an image read-write, run one mutation, then always close the log
/// cleanly so the image is left consistent.
fn with_writable_image<T>(
    image: &Path,
    operation: impl FnOnce(&XfsVfs) -> fs_abstraction::FsResult<T>,
) -> Result<T> {
    let fs = tools::open_read_write(image)?;
    let result = operation(&fs);
    let shutdown = fs.shutdown();
    match (result, shutdown) {
        (Ok(value), Ok(())) => Ok(value),
        (Ok(_), Err(error)) => Err(error.into()),
        (Err(error), _) => Err(error.into()),
    }
}

fn parse_mode(text: &str) -> Result<u32> {
    u32::from_str_radix(text.trim_start_matches("0o"), 8)
        .map_err(|_| XfsWinfspError::InvalidArgument(format!("invalid octal mode: {text}")))
}

fn parse_hex(input: &str) -> Result<Vec<u8>> {
    let cleaned: String = input
        .chars()
        .filter(|value| !value.is_whitespace() && *value != '_')
        .collect();
    if !cleaned.len().is_multiple_of(2) {
        return Err(XfsWinfspError::InvalidArgument(
            "hex values need an even number of digits".to_string(),
        ));
    }
    (0..cleaned.len())
        .step_by(2)
        .map(|index| {
            u8::from_str_radix(&cleaned[index..index + 2], 16).map_err(|_| {
                XfsWinfspError::InvalidArgument(format!(
                    "invalid hex byte: {}",
                    &cleaned[index..index + 2]
                ))
            })
        })
        .collect()
}

fn parse_value(text: &Option<String>, hex: &Option<String>) -> Result<Vec<u8>> {
    match (text, hex) {
        (Some(text), _) => Ok(text.as_bytes().to_vec()),
        (None, Some(hex)) => parse_hex(hex),
        (None, None) => Err(XfsWinfspError::InvalidArgument(
            "--text or --hex is required".to_string(),
        )),
    }
}

/// Walk the whole filesystem read-only and report every entry that cannot be
/// parsed or read.
fn cmd_check(source: MountSource, verbose: bool, parents: bool) -> Result<()> {
    let reader = open_source(&source, true)?;
    let fs = XfsVfs::with_options(reader.clone(), true)?;
    let volume = fs.get_volume_info()?;
    info!(
        "Checking XFS filesystem: {} bytes total, {} bytes free, block size {}",
        volume.total_bytes, volume.free_bytes, volume.block_size
    );
    if fs.unclean_unmount() {
        warn!(
            "The log needs replay; run `crisscrossfs recover --image <file>` (or mount \
             read-write) before trusting this check."
        );
    }
    let copies = tools::check_superblock_copies(reader.as_ref(), fs.superblock())?;
    for problem in &copies {
        error!("{problem}");
    }
    let structures = tools::check_allocation_groups(reader.as_ref(), fs.superblock())?;
    for problem in &structures {
        error!("{problem}");
    }
    let report = tools::check_tree(&fs, verbose)?;
    for problem in &report.errors {
        error!("{problem}");
    }
    if report.skipped_errors != 0 {
        error!(
            "... and {} more problem(s) not shown",
            report.skipped_errors
        );
    }
    info!(
        "Checked {} directories, {} files, {} symlinks, {} special entries ({} bytes read).",
        report.directories, report.files, report.symlinks, report.special, report.bytes_read
    );
    let parent_problems = if parents {
        let audit = fs.audit_parent_pointers()?;
        info!(
            "Parent pointers: {} entr{}, {} record(s).",
            audit.entries_checked,
            if audit.entries_checked == 1 {
                "y"
            } else {
                "ies"
            },
            audit.records_checked
        );
        audit.problems
    } else {
        Vec::new()
    };
    for problem in &parent_problems {
        error!("{problem}");
    }
    if report.is_clean() && copies.is_empty() && structures.is_empty() && parent_problems.is_empty()
    {
        info!("No problems found.");
        Ok(())
    } else {
        Err(XfsWinfspError::InvalidArgument(format!(
            "check found {} problem(s)",
            report.errors.len() as u64
                + report.skipped_errors
                + copies.len() as u64
                + structures.len() as u64
                + parent_problems.len() as u64
        )))
    }
}

/// Print a file (or a byte range) to stdout.
fn cmd_cat(source: MountSource, path: &str, offset: u64, length: Option<u64>) -> Result<()> {
    use std::io::Write;

    let reader = open_source(&source, true)?;
    let fs = XfsVfs::with_options(reader, true)?;
    let mut stdout = std::io::stdout().lock();
    tools::cat_file(&fs, path, offset, length, &mut stdout)?;
    stdout.flush()?;
    Ok(())
}

/// Cross-check parent-pointer records against directory entries.
fn cmd_parents(source: MountSource) -> Result<()> {
    /// Problems printed before the report is truncated.
    const SHOWN: usize = 20;

    let reader = open_source(&source, true)?;
    let fs = XfsVfs::with_options(reader, true)?;
    let audit = fs.audit_parent_pointers()?;
    info!(
        "Checked {} directory entr{} and {} parent record(s).",
        audit.entries_checked,
        if audit.entries_checked == 1 {
            "y"
        } else {
            "ies"
        },
        audit.records_checked
    );
    for problem in audit.problems.iter().take(SHOWN) {
        error!("{problem}");
    }
    if audit.problems.len() > SHOWN {
        error!(
            "... and {} more problem(s) not shown",
            audit.problems.len() - SHOWN
        );
    }
    if audit.is_clean() {
        info!("Parent pointers are consistent.");
        Ok(())
    } else {
        Err(XfsWinfspError::InvalidArgument(format!(
            "parent check found {} problem(s)",
            audit.problems.len()
        )))
    }
}

/// Print a read-only structural dump of the internal log.
fn cmd_journal(source: MountSource) -> Result<()> {
    let reader = open_source(&source, true)?;
    let fs = XfsVfs::with_options(reader.clone(), true)?;
    let dump = xfs_vfs::dump_internal_log(reader, fs.superblock().clone())?;
    for line in dump.describe().lines() {
        info!("{line}");
    }
    Ok(())
}

/// Replay the log if needed, then close the image with a clean unmount record.
fn cmd_recover(image: &Path) -> Result<()> {
    let fs = tools::open_read_write(image)?;
    let replayed = fs.unclean_unmount();
    fs.shutdown()?;
    if replayed {
        info!("Journal replayed; the image is now cleanly unmounted.");
    } else {
        info!("No replay was needed; the image is cleanly unmounted.");
    }
    Ok(())
}

fn cmd_create(image: &Path, path: &str, mode: &str) -> Result<()> {
    let mode = parse_mode(mode)?;
    let ino = with_writable_image(image, |fs| tools::create_file(fs, path, mode))?;
    info!("Created {path} (inode {ino}).");
    Ok(())
}

fn cmd_mkdir(image: &Path, path: &str, mode: &str) -> Result<()> {
    let mode = parse_mode(mode)?;
    let ino = with_writable_image(image, |fs| tools::create_directory(fs, path, mode))?;
    info!("Created directory {path} (inode {ino}).");
    Ok(())
}

fn cmd_pwrite(image: &Path, path: &str, offset: u64, data: &[u8]) -> Result<()> {
    let written = with_writable_image(image, |fs| tools::write_file(fs, path, offset, data))?;
    info!("Wrote {written} byte(s) at offset {offset} in {path}.");
    Ok(())
}

fn cmd_rename(image: &Path, from: &str, to: &str, replace: bool) -> Result<()> {
    with_writable_image(image, |fs| tools::rename(fs, from, to, replace))?;
    info!("Renamed {from} to {to}.");
    Ok(())
}

fn cmd_link(image: &Path, target: &str, link_path: &str) -> Result<()> {
    let ino = with_writable_image(image, |fs| tools::link(fs, target, link_path))?;
    info!("Linked {target} as {link_path} (inode {ino}).");
    Ok(())
}

fn cmd_reflink(image: &Path, source: &str, target: &str) -> Result<()> {
    let ino = with_writable_image(image, |fs| tools::reflink(fs, source, target))?;
    info!("Reflinked {source} as {target} (inode {ino}).");
    Ok(())
}

fn cmd_unlink(image: &Path, path: &str) -> Result<()> {
    with_writable_image(image, |fs| tools::unlink(fs, path))?;
    info!("Removed {path}.");
    Ok(())
}

fn cmd_xattr(action: XattrAction) -> Result<()> {
    match action {
        XattrAction::List { image, path } => {
            let fs = tools::open_read_only(&image)?;
            let names = tools::list_xattr(&fs, &path)?;
            if names.is_empty() {
                info!("No extended attributes on {path}.");
            }
            for name in names {
                info!("{name}");
            }
        }
        XattrAction::Get {
            image,
            path,
            name,
            hex,
        } => {
            let fs = tools::open_read_only(&image)?;
            let value = tools::get_xattr(&fs, &path, &name)?;
            if hex {
                info!(
                    "{}",
                    value
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect::<String>()
                );
            } else {
                info!("{}", String::from_utf8_lossy(&value));
            }
        }
        XattrAction::Set {
            image,
            path,
            name,
            text,
            hex,
        } => {
            let value = parse_value(&text, &hex)?;
            with_writable_image(&image, |fs| tools::set_xattr(fs, &path, &name, &value))?;
            info!("Set {name} on {path} ({} bytes).", value.len());
        }
        XattrAction::Remove { image, path, name } => {
            with_writable_image(&image, |fs| tools::remove_xattr(fs, &path, &name))?;
            info!("Removed {name} from {path}.");
        }
    }
    Ok(())
}

/// Parse a byte size such as `300M`, `2G`, or a plain byte count.
fn parse_size(text: &str) -> Result<u64> {
    let text = text.trim();
    let (number, multiplier) = match text.chars().last() {
        Some('K' | 'k') => (&text[..text.len() - 1], 1024u64),
        Some('M' | 'm') => (&text[..text.len() - 1], 1024 * 1024),
        Some('G' | 'g') => (&text[..text.len() - 1], 1024 * 1024 * 1024),
        Some('T' | 't') => (&text[..text.len() - 1], 1024 * 1024 * 1024 * 1024),
        _ => (text, 1),
    };
    let value: u64 = number
        .trim()
        .parse()
        .map_err(|_| XfsWinfspError::InvalidArgument(format!("invalid size: {text}")))?;
    let bytes = value
        .checked_mul(multiplier)
        .ok_or_else(|| XfsWinfspError::InvalidArgument(format!("size overflows: {text}")))?;
    if bytes == 0 {
        return Err(XfsWinfspError::InvalidArgument(
            "size must be greater than zero".to_string(),
        ));
    }
    Ok(bytes)
}

/// Create a fresh XFS v5 filesystem in an image file.
// One parameter per `format` flag keeps the CLI wiring direct.
#[allow(clippy::too_many_arguments)]
#[allow(clippy::fn_params_excessive_bools)]
fn cmd_format(
    image: &Path,
    size: Option<&str>,
    label: Option<&str>,
    parent: bool,
    bigtime: bool,
    finobt: bool,
    rmapbt: bool,
    sparse: bool,
    nrext64: bool,
    confirmed: bool,
) -> Result<()> {
    if !confirmed {
        return Err(XfsWinfspError::InvalidArgument(
            "formatting destroys the image content; pass --yes to continue".to_string(),
        ));
    }
    let size = match size {
        Some(text) => parse_size(text)?,
        None => std::fs::metadata(image)
            .map_err(|_| {
                XfsWinfspError::InvalidArgument(
                    "--size is required when the image does not exist".to_string(),
                )
            })?
            .len(),
    };
    if size == 0 {
        return Err(XfsWinfspError::InvalidArgument(
            "size must be greater than zero".to_string(),
        ));
    }

    // Create or truncate the backing file to the requested size first; the
    // formatter then writes the metadata through the normal overlapped I/O.
    {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(image)?;
        file.set_len(size)?;
    }
    let device = fs_winfsp_glue::disk::open_writable_image(image)?;
    let options = xfs_vfs::format::FormatOptions {
        label: label.unwrap_or("").to_string(),
        parent_pointers: parent,
        bigtime,
        finobt,
        rmapbt,
        sparse,
        nrext64,
        ..Default::default()
    };
    let report = xfs_vfs::format::format_device(device, size, &options)?;
    info!(
        "Formatted {} ({} bytes): {} AG(s) of {} blocks, log at block {} ({} blocks), root inode \
         {}.",
        image.display(),
        size,
        report.ag_count,
        report.ag_blocks,
        report.log_start,
        report.log_blocks,
        report.root_inode,
    );
    info!(
        "{} blocks total, {} free, {} inodes.",
        report.total_blocks, report.free_blocks, report.inode_count
    );
    Ok(())
}

/// Manage the automount enrollment list.
fn cmd_automount(action: AutomountAction) -> Result<()> {
    use fs_winfsp_glue::automount::{AutomountConfig, DriveChoice};

    let path = AutomountConfig::default_path()
        .ok_or_else(|| XfsWinfspError::InvalidArgument("ProgramData is not set".to_string()))?;
    let mut config = AutomountConfig::load_from(&path);
    match action {
        AutomountAction::List | AutomountAction::Status => {
            info!("Enrollment file: {}", path.display());
            if config.enrollments.is_empty() {
                info!("No filesystems are enrolled; the service mounts nothing.");
            }
            for enrollment in &config.enrollments {
                info!(
                    "{}  drive={}  {}",
                    enrollment.uuid,
                    enrollment.drive.describe(),
                    if enrollment.read_only {
                        "read-only"
                    } else {
                        "read-write"
                    }
                );
            }
        }
        AutomountAction::Enable { uuid, drive, rw } => {
            let drive = if drive.eq_ignore_ascii_case("auto") {
                DriveChoice::Auto
            } else {
                DriveChoice::Letter(drive)
            };
            config.enroll(&uuid, drive, !rw)?;
            config.save_to(&path)?;
            info!(
                "Enrolled {uuid}: the service will mount it {} when it appears.",
                if rw {
                    "read-write when possible"
                } else {
                    "read-only"
                }
            );
        }
        AutomountAction::Disable { uuid } => {
            if config.disable(&uuid) {
                config.save_to(&path)?;
                info!("Removed the enrollment for {uuid}.");
            } else {
                warn!("{uuid} is not enrolled.");
            }
        }
    }
    Ok(())
}

/// Turn a service-management error into a message that keeps the Win32 code.
///
/// `windows_service::Error` displays as "IO error in winapi call" and hides
/// the underlying code, which is the only useful part for a user.
fn service_error(error: Box<dyn std::error::Error>) -> XfsWinfspError {
    if let Some(windows_service::Error::Winapi(io)) = error.downcast_ref::<windows_service::Error>()
    {
        if let Some(code) = io.raw_os_error() {
            return XfsWinfspError::WinFspError(format!(
                "Windows service error {code}: {}",
                std::io::Error::from_raw_os_error(code)
            ));
        }
    }
    XfsWinfspError::WinFspError(error.to_string())
}

/// Launch the graphical interface.
fn cmd_gui(debug: bool) -> Result<()> {
    #[cfg(windows)]
    {
        fs_winfsp_glue::gui::run(debug)
    }
    #[cfg(not(windows))]
    {
        let _ = debug;
        Err(XfsWinfspError::InvalidArgument(
            "The GUI is only available on Windows".to_string(),
        ))
    }
}

/// Install the service.
fn cmd_service_install() -> Result<()> {
    #[cfg(windows)]
    {
        fs_winfsp_glue::service::install_service().map_err(service_error)?;
        info!("CrissCrossFS service installed successfully.");
        info!("Start it with: crisscrossfs service start");
    }
    #[cfg(not(windows))]
    {
        info!("Service management is only available on Windows.");
    }
    Ok(())
}

/// Uninstall the service.
fn cmd_service_uninstall() -> Result<()> {
    #[cfg(windows)]
    {
        fs_winfsp_glue::service::uninstall_service().map_err(service_error)?;
        info!("CrissCrossFS service uninstalled successfully.");
    }
    #[cfg(not(windows))]
    {
        info!("Service management is only available on Windows.");
    }
    Ok(())
}

/// Start the service.
fn cmd_service_start() -> Result<()> {
    #[cfg(windows)]
    {
        service::start_service().map_err(service_error)?;
        info!("CrissCrossFS service started.");
    }
    #[cfg(not(windows))]
    {
        info!("Service management is only available on Windows.");
    }
    Ok(())
}

/// Stop the service.
fn cmd_service_stop() -> Result<()> {
    #[cfg(windows)]
    {
        service::stop_service().map_err(service_error)?;
        info!("CrissCrossFS service stopped.");
    }
    #[cfg(not(windows))]
    {
        info!("Service management is only available on Windows.");
    }
    Ok(())
}

/// Run as a service.
fn cmd_service_run() -> Result<()> {
    #[cfg(windows)]
    {
        service::run_as_service().map_err(service_error)?;
    }
    #[cfg(not(windows))]
    {
        info!("Service management is only available on Windows.");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Raw-device write mode is rejected before any device open.
    #[test]
    fn cmd_mount_raw_write_mode_fails_before_device_open() {
        let opts = MountOptions {
            source: MountSource::DiskNumber(u32::MAX), // no such physical disk
            mount_point: "X:".to_string(),
            read_only: false,
            ..MountOptions::default()
        };
        let err = cmd_mount(opts).expect_err("raw --rw must return an error");
        assert!(err.to_string().contains("only for image files"));
    }

    #[test]
    fn partition_source_is_not_truncated_to_its_first_character() {
        assert!(matches!(
            resolve_mount_source(None, None, Some("DD:".to_string()), None),
            Err(XfsWinfspError::InvalidArgument(_))
        ));
        let source = resolve_mount_source(None, None, Some("d:".to_string()), None).unwrap();
        assert!(matches!(source, MountSource::Partition('D')));
    }

    #[test]
    fn cli_uses_the_product_name() {
        use clap::CommandFactory;

        assert_eq!(Cli::command().get_name(), "crisscrossfs");
    }

    #[test]
    fn cli_requires_exactly_one_source() {
        assert!(Cli::try_parse_from(["crisscrossfs", "mount", "--mount-point", "X:"]).is_err());
        assert!(Cli::try_parse_from(["crisscrossfs", "info"]).is_err());
        assert!(Cli::try_parse_from(["crisscrossfs", "ls", "/"]).is_err());
        assert!(Cli::try_parse_from([
            "crisscrossfs",
            "mount",
            "--disk",
            "0",
            "--image",
            "disk.img",
            "--mount-point",
            "X:",
        ])
        .is_err());
    }

    #[test]
    fn service_run_arguments_match_the_cli() {
        let cli = Cli::try_parse_from(["crisscrossfs", "service", "run"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Service {
                action: ServiceAction::Run
            }
        ));
    }

    #[test]
    fn automount_commands_are_parsed() {
        let cli = Cli::try_parse_from([
            "crisscrossfs",
            "automount",
            "enable",
            "72a91ed8-c178-4b23-a8b9-71d2d336c38a",
            "--drive",
            "Y:",
            "--rw",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Commands::Automount {
                action: AutomountAction::Enable { rw: true, .. }
            }
        ));

        let cli = Cli::try_parse_from(["crisscrossfs", "automount", "disable", "abcd"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Automount {
                action: AutomountAction::Disable { .. }
            }
        ));
    }

    #[test]
    fn sizes_accept_binary_suffixes_and_plain_bytes() {
        assert_eq!(parse_size("512").unwrap(), 512);
        assert_eq!(parse_size("16M").unwrap(), 16 * 1024 * 1024);
        assert_eq!(parse_size("1g").unwrap(), 1024 * 1024 * 1024);
        assert_eq!(parse_size(" 2 T ").unwrap(), 2 * 1024 * 1024 * 1024 * 1024);
        assert!(parse_size("0").is_err());
        assert!(parse_size("abc").is_err());
        assert!(parse_size("99999999999999999999T").is_err());
    }

    #[test]
    fn modes_are_parsed_as_octal() {
        assert_eq!(parse_mode("644").unwrap(), 0o644);
        assert_eq!(parse_mode("0o755").unwrap(), 0o755);
        assert!(parse_mode("999").is_err());
        assert!(parse_mode("rw").is_err());
    }

    #[test]
    fn hex_values_accept_separators_and_reject_odd_input() {
        assert_eq!(parse_hex("68 65_6c6c6f").unwrap(), b"hello");
        assert!(parse_hex("abc").is_err());
        assert!(parse_hex("zz").is_err());
    }

    #[test]
    fn journal_command_accepts_an_image() {
        let cli = Cli::try_parse_from(["crisscrossfs", "journal", "--image", "disk.img"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Journal {
                image: Some(_),
                disk: None
            }
        ));
    }

    #[test]
    fn format_is_parsed_with_optional_size_and_label() {
        let cli = Cli::try_parse_from([
            "crisscrossfs",
            "format",
            "--image",
            "disk.img",
            "--size",
            "64M",
            "--label",
            "data",
            "--yes",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Commands::Format {
                size: Some(_),
                label: Some(_),
                yes: true,
                ..
            }
        ));
    }

    #[test]
    fn service_errors_keep_the_win32_code() {
        let error: Box<dyn std::error::Error> = Box::new(windows_service::Error::Winapi(
            std::io::Error::from_raw_os_error(1073),
        ));
        let message = service_error(error).to_string();
        assert!(message.contains("1073"), "{message}");
        assert!(!message.contains("IO error in winapi call"), "{message}");

        let plain: Box<dyn std::error::Error> = "plain failure".into();
        assert!(service_error(plain).to_string().contains("plain failure"));
    }
}
