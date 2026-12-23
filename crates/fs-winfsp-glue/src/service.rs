//! CrissCrossFS Windows service for automatic XFS disk detection and mounting.
//!
//! This module implements a Windows service that:
//! 1. Scans for XFS partitions/disks at startup
//! 2. Automatically mounts detected XFS filesystems
//! 3. Monitors for new disk arrivals (USB, etc.)

use std::{
    ffi::OsString,
    sync::{mpsc, Arc},
    time::Duration,
};

use fs_abstraction::{FsError, FsResult};
use tracing::{error, info, warn};
#[cfg(windows)]
use windows_service::{
    define_windows_service,
    service::{
        ServiceControl,
        ServiceControlAccept,
        ServiceExitCode,
        ServiceState as WinServiceState,
        ServiceStatus,
        ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
};

use crate::{
    automount::{AutomountConfig, AutomountEngine, AutomountHost, VolumeIdentity},
    disk::{scan_for_xfs_disks, PhysicalDiskReader},
    factory::detect_and_create,
    winfsp_mount::{start_mount, MountHandle},
};

/// Service name as registered with Windows.
pub const SERVICE_NAME: &str = "CrissCrossFSService";

/// Service display name.
pub const SERVICE_DISPLAY_NAME: &str = "CrissCrossFS Service";

/// Service description.
pub const SERVICE_DESCRIPTION: &str =
    "CrissCrossFS service for automatic XFS detection and mounting on Windows";

/// Arguments the SCM must pass to the service binary.
pub const SERVICE_LAUNCH_ARGUMENTS: [&str; 2] = ["service", "run"];

#[cfg(windows)]
define_windows_service!(ffi_service_main, service_main);

/// Service main entry point.
#[cfg(windows)]
pub fn service_main(arguments: Vec<OsString>) {
    if let Err(e) = run_service(arguments) {
        error!("Service error: {}", e);
    }
}

/// Real automount host: WinFsp mounts plus Win32 mount-point handling.
#[cfg(windows)]
struct WinFspAutomountHost {
    /// Live mounts keyed by normalized UUID.
    mounts: std::collections::BTreeMap<String, MountHandle>,
}

#[cfg(windows)]
impl WinFspAutomountHost {
    fn new() -> Self {
        Self {
            mounts: std::collections::BTreeMap::new(),
        }
    }
}

#[cfg(windows)]
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
impl AutomountHost for WinFspAutomountHost {
    fn used_drive_letters(&self) -> std::collections::BTreeSet<char> {
        use windows::Win32::Storage::FileSystem::GetLogicalDrives;

        let mask = unsafe { GetLogicalDrives() };
        (0..26u32)
            .filter(|bit| mask & (1 << bit) != 0)
            .filter_map(|bit| u8::try_from(bit).ok().map(|bit| (b'A' + bit) as char))
            .collect()
    }

    fn existing_mount_point(&self, disk_path: &str) -> Option<String> {
        // Only drive-letter device paths have a mount point Windows can hand
        // over; a \\?\Volume{...} path is left alone.
        let rest = disk_path.strip_prefix(r"\\.\")?;
        let bytes = rest.as_bytes();
        if bytes.len() == 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
            Some(rest.to_string())
        } else {
            None
        }
    }

    fn take_over_mount_point(
        &mut self,
        _disk_path: &str,
        mount_point: &str,
    ) -> FsResult<Option<String>> {
        use windows::{
            core::PCWSTR,
            Win32::Storage::FileSystem::{
                DeleteVolumeMountPointW,
                GetVolumeNameForVolumeMountPointW,
            },
        };

        let root = format!("{mount_point}\\");
        let root_wide = wide(&root);
        let mut volume = [0u16; 64];
        unsafe { GetVolumeNameForVolumeMountPointW(PCWSTR(root_wide.as_ptr()), &mut volume) }
            .map_err(|_| FsError::DiskError)?;
        let length = volume.iter().position(|unit| *unit == 0).unwrap_or(0);
        let volume_name = String::from_utf16_lossy(&volume[..length]);
        unsafe { DeleteVolumeMountPointW(PCWSTR(root_wide.as_ptr())) }
            .map_err(|_| FsError::DiskError)?;
        info!("Took over Windows mount point {root} ({volume_name})");
        Ok(Some(volume_name))
    }

    fn mount(
        &mut self,
        volume: &VolumeIdentity,
        mount_point: &str,
        read_only: bool,
    ) -> FsResult<()> {
        if !read_only {
            warn!(
                "{mount_point}: read-write automount is not supported for physical volumes; \
                 mounting read-only"
            );
        }
        let device = Arc::new(
            PhysicalDiskReader::open_by_path(&volume.disk_path).map_err(|_| FsError::DiskError)?,
        );
        let fs = detect_and_create(device, true)?;
        let handle = start_mount(mount_point, fs, false).map_err(|_| FsError::DiskError)?;
        self.mounts
            .insert(volume.uuid.trim().to_ascii_lowercase(), handle);
        Ok(())
    }

    fn unmount(&mut self, uuid: &str) -> FsResult<()> {
        if let Some(handle) = self.mounts.remove(uuid) {
            handle.stop().map_err(|_| FsError::DiskError)?;
        }
        Ok(())
    }

    fn restore_mount_point(&mut self, mount_point: &str, volume_name: &str) -> FsResult<()> {
        use windows::{core::PCWSTR, Win32::Storage::FileSystem::SetVolumeMountPointW};

        let root = wide(&format!("{mount_point}\\"));
        let volume = wide(volume_name);
        unsafe { SetVolumeMountPointW(PCWSTR(root.as_ptr()), PCWSTR(volume.as_ptr())) }
            .map_err(|_| FsError::DiskError)?;
        info!("Restored Windows mount point {mount_point}");
        Ok(())
    }
}

/// Scan the machine and reconcile the automount engine with what is present.
#[cfg(windows)]
fn reconcile(engine: &mut AutomountEngine<WinFspAutomountHost>) {
    let volumes: Vec<VolumeIdentity> = scan_for_xfs_disks()
        .into_iter()
        .map(|info| VolumeIdentity {
            uuid: info.uuid,
            disk_path: info.disk_path,
            size: info.size,
        })
        .collect();
    let report = engine.reconcile(&volumes);
    for mount_point in &report.mounted {
        info!("Automounted {mount_point}");
    }
    for mount_point in &report.unmounted {
        info!("Automatically unmounted {mount_point}");
    }
    for problem in &report.errors {
        error!("{problem}");
    }
}

/// Run the service.
#[cfg(windows)]
fn run_service(_arguments: Vec<OsString>) -> Result<(), Box<dyn std::error::Error>> {
    // Create shutdown channel
    let (shutdown_tx, shutdown_rx) = mpsc::channel::<()>();

    // Clone for the control handler closure; original stays local.
    let shutdown_tx_for_handler = shutdown_tx.clone();

    // Register service control handler
    let status_handle = service_control_handler::register(
        SERVICE_NAME,
        move |control_event| -> ServiceControlHandlerResult {
            match control_event {
                ServiceControl::Stop | ServiceControl::Shutdown => {
                    info!("Received stop signal");
                    let _ = shutdown_tx_for_handler.send(());
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            }
        },
    )?;
    drop(shutdown_tx);

    // Report startup progress before the potentially long initial disk scan.
    status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: WinServiceState::StartPending,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 1,
        wait_hint: Duration::from_secs(30),
        process_id: None,
    })?;

    let path = AutomountConfig::default_path();
    let config = path
        .as_deref()
        .map(AutomountConfig::load_from)
        .unwrap_or_default();
    if config.enrollments.is_empty() {
        info!(
            "No filesystems are enrolled, so nothing will be mounted automatically. Use \
             `crisscrossfs automount enable <uuid>` to enroll one."
        );
    } else {
        info!(
            "{} filesystem(s) enrolled for automount",
            config.enrollments.len()
        );
    }
    let mut engine = AutomountEngine::new(config, WinFspAutomountHost::new());
    reconcile(&mut engine);

    status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: WinServiceState::Running,
        controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    })?;

    info!("CrissCrossFS Service started");

    // Main service loop: poll for device arrivals/removals.
    loop {
        match shutdown_rx.recv_timeout(Duration::from_secs(30)) {
            Ok(()) => {
                info!("Shutdown signal received");
                break;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => reconcile(&mut engine),
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: WinServiceState::StopPending,
        controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 1,
        wait_hint: Duration::from_secs(30),
        process_id: None,
    })?;

    // Unmount all volumes before reporting Stopped.
    let report = engine.shutdown();
    for mount_point in &report.unmounted {
        info!("Unmounted {mount_point}");
    }
    for problem in &report.errors {
        error!("{problem}");
    }

    // Set service status to stopped
    status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: WinServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    })?;

    info!("CrissCrossFS Service stopped");
    Ok(())
}

/// Install the service.
#[cfg(windows)]
pub fn install_service() -> Result<(), Box<dyn std::error::Error>> {
    use std::ffi::OsStr;

    use windows_service::{
        service::{ServiceAccess, ServiceErrorControl, ServiceInfo, ServiceStartType},
        service_manager::{ServiceManager, ServiceManagerAccess},
    };

    let manager = ServiceManager::local_computer(
        None::<&OsStr>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )?;

    let service_binary = std::env::current_exe()?;

    let service_info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(SERVICE_DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: service_binary,
        // Must match the Clap hierarchy in main.rs: `crisscrossfs service run`.
        // The SCM appends these verbatim to the executable path.
        launch_arguments: SERVICE_LAUNCH_ARGUMENTS
            .iter()
            .map(OsString::from)
            .collect(),
        dependencies: vec![],
        account_name: None, // Run as LocalSystem
        account_password: None,
    };

    match manager.create_service(&service_info, ServiceAccess::CHANGE_CONFIG) {
        Ok(_service) => {}
        Err(error) if winapi_code(&error) == Some(1073) => {
            // ERROR_SERVICE_EXISTS
            return Err("the CrissCrossFS service is already installed".into());
        }
        Err(error) if winapi_code(&error) == Some(1072) => {
            // ERROR_SERVICE_MARKED_FOR_DELETE: a previous instance is still
            // shutting down.
            return Err(
                "the previous CrissCrossFS service is still being deleted; wait a few seconds and \
                 retry"
                    .into(),
            );
        }
        Err(error) => return Err(error.into()),
    }

    info!("Service installed successfully");
    Ok(())
}

/// Raw Win32 code of a windows-service error, if any.
#[cfg(windows)]
fn winapi_code(error: &windows_service::Error) -> Option<i32> {
    match error {
        windows_service::Error::Winapi(io) => io.raw_os_error(),
        _ => None,
    }
}

/// Uninstall the service.
#[cfg(windows)]
pub fn uninstall_service() -> Result<(), Box<dyn std::error::Error>> {
    use std::ffi::OsStr;

    use windows_service::{
        service::ServiceAccess,
        service_manager::{ServiceManager, ServiceManagerAccess},
    };

    let manager = ServiceManager::local_computer(None::<&OsStr>, ServiceManagerAccess::CONNECT)?;

    // Delete marks a service for deletion but does not stop it. Attempt a clean
    // stop first; an already-stopped service is harmless and deletion
    // continues.
    let _ = stop_service();

    let service = match manager.open_service(SERVICE_NAME, ServiceAccess::DELETE) {
        Ok(service) => service,
        Err(error) if winapi_code(&error) == Some(1060) => {
            // ERROR_SERVICE_DOES_NOT_EXIST
            info!("Service is not installed");
            return Ok(());
        }
        Err(error) => return Err(error.into()),
    };
    match service.delete() {
        Ok(()) => {}
        Err(error) if winapi_code(&error) == Some(1072) => {
            // ERROR_SERVICE_MARKED_FOR_DELETE: deletion is already pending.
            info!("Service is already marked for deletion");
        }
        Err(error) => return Err(error.into()),
    }

    info!("Service uninstalled successfully");
    Ok(())
}

/// Start the service.
#[cfg(windows)]
pub fn start_service() -> Result<(), Box<dyn std::error::Error>> {
    use std::ffi::OsStr;

    use windows_service::{
        service::ServiceAccess,
        service_manager::{ServiceManager, ServiceManagerAccess},
    };

    let manager = ServiceManager::local_computer(None::<&OsStr>, ServiceManagerAccess::CONNECT)?;

    let service = manager.open_service(SERVICE_NAME, ServiceAccess::START)?;
    service.start(&[] as &[&OsStr])?;

    info!("Service started");
    Ok(())
}

/// Stop the service.
#[cfg(windows)]
pub fn stop_service() -> Result<(), Box<dyn std::error::Error>> {
    use std::ffi::OsStr;

    use windows_service::{
        service::ServiceAccess,
        service_manager::{ServiceManager, ServiceManagerAccess},
    };

    let manager = ServiceManager::local_computer(None::<&OsStr>, ServiceManagerAccess::CONNECT)?;

    let service = manager.open_service(
        SERVICE_NAME,
        ServiceAccess::STOP | ServiceAccess::QUERY_STATUS,
    )?;

    // Right after `service start` the SCM is still in START_PENDING and
    // rejects stop requests ("IO error in winapi call"). Wait for RUNNING.
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        let status = service.query_status()?;
        match wait_step(status.current_state) {
            WaitStep::Done => {
                info!("Service stopped");
                return Ok(());
            }
            WaitStep::Ready => break,
            WaitStep::KeepWaiting => {
                if std::time::Instant::now() >= deadline {
                    return Err("Timed out waiting for the CrissCrossFS service to start".into());
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }

    let status = service.stop()?;
    if status.current_state == WinServiceState::Stopped {
        info!("Service stopped");
        return Ok(());
    }

    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        let status = service.query_status()?;
        if status.current_state == WinServiceState::Stopped {
            info!("Service stopped");
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err("Timed out waiting for CrissCrossFS service to stop".into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// What to do while a service is transitioning between states.
#[cfg(windows)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WaitStep {
    /// Running: control messages are accepted.
    Ready,
    /// Already stopped: nothing to wait for.
    Done,
    /// Starting or stopping: poll again.
    KeepWaiting,
}

/// Classify a service state for [`WaitStep`].
#[cfg(windows)]
fn wait_step(state: WinServiceState) -> WaitStep {
    match state {
        WinServiceState::Running | WinServiceState::Paused => WaitStep::Ready,
        WinServiceState::Stopped => WaitStep::Done,
        _ => WaitStep::KeepWaiting,
    }
}

/// Run the service dispatcher (called from main when running as service).
#[cfg(windows)]
pub fn run_as_service() -> Result<(), Box<dyn std::error::Error>> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{sync::mpsc, time::Duration};

    use super::*;

    #[test]
    fn service_uses_the_product_name() {
        assert_eq!(SERVICE_NAME, "CrissCrossFSService");
        assert_eq!(SERVICE_DISPLAY_NAME, "CrissCrossFS Service");
    }

    #[test]
    fn service_launch_arguments_match_cli() {
        // Regression test for the SCM launch line: Clap expects the
        // `service run` subcommand pair, not a `--service` flag.
        assert_eq!(SERVICE_LAUNCH_ARGUMENTS, ["service", "run"]);
    }

    /// Sending on a cloned Sender delivers to the shared Receiver.
    ///
    /// This is the exact channel pattern used in the Stop/Shutdown SCM
    /// control handler.  A clone of `shutdown_tx` is captured in the
    /// closure; the original goes into `state`.  When the SCM fires the
    /// handler, the clone calls `.send(())`, which must be received by the
    /// `recv_timeout` loop in `run_service`.
    #[test]
    fn cloned_sender_delivers_shutdown_signal() {
        let (tx, rx) = mpsc::channel::<()>();
        let tx_clone = tx.clone();
        // Simulate the handler firing: original tx is alive in state, clone
        // is captured in the closure.
        tx_clone.send(()).unwrap();
        assert!(
            rx.recv_timeout(Duration::from_millis(100)).is_ok(),
            "shutdown signal must be received via the cloned sender"
        );
    }

    /// When all senders are dropped, recv_timeout returns Disconnected, not
    /// Timeout.  The service loop treats both as exit conditions, but this
    /// documents the expected disconnect path (e.g. if the thread panics).
    #[test]
    fn dropped_all_senders_yields_disconnected() {
        let (tx, rx) = mpsc::channel::<()>();
        drop(tx);
        assert!(matches!(
            rx.recv_timeout(Duration::from_millis(1)),
            Err(mpsc::RecvTimeoutError::Disconnected)
        ));
    }

    /// The service only matches enrollments by UUID, never by disk path.
    #[test]
    fn enrollments_are_matched_by_uuid() {
        use crate::automount::{AutomountConfig, DriveChoice};

        let mut config = AutomountConfig::default();
        config.enroll("abcd-1234", DriveChoice::Auto, true).unwrap();
        assert!(config.find("ABCD-1234").is_some());
        assert!(config.find(r"\\.\F:").is_none());
        assert!(config.disable("ABCD-1234"));
        assert!(config.find("abcd-1234").is_none());
    }

    #[test]
    fn service_states_map_to_wait_steps() {
        assert_eq!(wait_step(WinServiceState::Running), WaitStep::Ready);
        assert_eq!(wait_step(WinServiceState::Stopped), WaitStep::Done);
        assert_eq!(
            wait_step(WinServiceState::StartPending),
            WaitStep::KeepWaiting
        );
        assert_eq!(
            wait_step(WinServiceState::StopPending),
            WaitStep::KeepWaiting
        );
    }

    #[test]
    fn winapi_codes_are_extracted_from_service_errors() {
        let error = windows_service::Error::Winapi(std::io::Error::from_raw_os_error(1073));
        assert_eq!(winapi_code(&error), Some(1073));
        assert_eq!(
            winapi_code(&windows_service::Error::LaunchArgumentsNotSupported),
            None
        );
    }
}
