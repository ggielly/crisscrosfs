//! UUID-enrolled automatic mounting of XFS volumes.
//!
//! The engine is platform-independent: the service supplies an
//! [`AutomountHost`] that performs the Win32/WinFsp actions, while tests
//! supply a simulated host and drive the same engine with device-arrival and
//! device-removal events.
//!
//! Enrollment lives in `%ProgramData%\CrissCrossFS\automount.toml`. A volume
//! is only mounted when its UUID is enrolled, and enrollments are read-only
//! unless the user explicitly asks otherwise.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use fs_abstraction::{FsError, FsResult};
use serde::{Deserialize, Serialize};

/// File name of the enrollment list inside the program-data directory.
pub const CONFIG_FILE_NAME: &str = "automount.toml";

fn normalize_uuid(uuid: &str) -> String {
    uuid.trim().to_ascii_lowercase()
}

/// Parse a drive specification such as `X:` or `x` into its letter.
pub fn parse_drive_letter(text: &str) -> Option<char> {
    let mut chars = text.trim().chars();
    let letter = chars.next()?.to_ascii_uppercase();
    if !letter.is_ascii_alphabetic() {
        return None;
    }
    match chars.next() {
        None => Some(letter),
        Some(':') if chars.next().is_none() => Some(letter),
        _ => None,
    }
}

fn drive_letter(mount_point: &str) -> Option<char> {
    parse_drive_letter(mount_point)
}

/// Drive requested for an enrolled volume.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DriveChoice {
    /// First free letter, preferring the letter Windows already assigned.
    #[default]
    Auto,
    /// Exact drive letter such as `X:`.
    Letter(String),
}

impl DriveChoice {
    /// Render for the CLI (`auto` or `X:`).
    pub fn describe(&self) -> String {
        match self {
            Self::Auto => "auto".to_string(),
            Self::Letter(letter) => letter.clone(),
        }
    }
}

/// One enrolled filesystem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Enrollment {
    /// XFS UUID, matched case-insensitively.
    pub uuid: String,
    pub drive: DriveChoice,
    /// Mount read-only. Defaults to true.
    pub read_only: bool,
}

impl Default for Enrollment {
    fn default() -> Self {
        Self {
            uuid: String::new(),
            drive: DriveChoice::Auto,
            read_only: true,
        }
    }
}

/// Persisted enrollment list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AutomountConfig {
    pub enrollments: Vec<Enrollment>,
}

impl AutomountConfig {
    /// `%ProgramData%\CrissCrossFS\automount.toml`, if ProgramData is set.
    pub fn default_path() -> Option<PathBuf> {
        std::env::var_os("ProgramData").map(|base| {
            PathBuf::from(base)
                .join("CrissCrossFS")
                .join(CONFIG_FILE_NAME)
        })
    }

    /// Load the enrollment list; a missing or invalid file is empty.
    pub fn load_from(path: &Path) -> Self {
        let mut config = match std::fs::read_to_string(path) {
            Ok(text) => toml::from_str(&text).unwrap_or_default(),
            Err(_) => Self::default(),
        };
        config.sanitize();
        config
    }

    /// Persist the enrollment list atomically.
    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        let text = toml::to_string(self).map_err(std::io::Error::other)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let temporary = path.with_extension("toml.tmp");
        std::fs::write(&temporary, text)?;
        replace_file(&temporary, path).inspect_err(|_| {
            let _ = std::fs::remove_file(&temporary);
        })
    }

    /// Normalize UUIDs, validate drive letters and drop duplicates.
    pub fn sanitize(&mut self) {
        let mut seen = BTreeSet::new();
        self.enrollments.retain_mut(|enrollment| {
            enrollment.uuid = normalize_uuid(&enrollment.uuid);
            if enrollment.uuid.is_empty() || !seen.insert(enrollment.uuid.clone()) {
                return false;
            }
            if let DriveChoice::Letter(text) = &enrollment.drive {
                let Some(letter) = parse_drive_letter(text) else {
                    return false;
                };
                enrollment.drive = DriveChoice::Letter(format!("{letter}:"));
            }
            true
        });
    }

    /// Add or replace an enrollment.
    pub fn enroll(&mut self, uuid: &str, drive: DriveChoice, read_only: bool) -> FsResult<()> {
        let uuid = normalize_uuid(uuid);
        if uuid.is_empty() {
            return Err(FsError::InvalidArgument);
        }
        if let DriveChoice::Letter(text) = &drive {
            let letter = parse_drive_letter(text).ok_or(FsError::InvalidArgument)?;
            if letter == 'A' || letter == 'B' || letter == 'C' {
                // A and B are floppies, C is the system drive.
                return Err(FsError::InvalidArgument);
            }
        }
        self.enrollments
            .retain(|enrollment| enrollment.uuid != uuid);
        self.enrollments.push(Enrollment {
            uuid,
            drive,
            read_only,
        });
        self.sanitize();
        Ok(())
    }

    /// Remove one enrollment; returns whether it existed.
    pub fn disable(&mut self, uuid: &str) -> bool {
        let uuid = normalize_uuid(uuid);
        let before = self.enrollments.len();
        self.enrollments
            .retain(|enrollment| enrollment.uuid != uuid);
        self.enrollments.len() != before
    }

    /// Enrollment for a UUID, matched case-insensitively.
    pub fn find(&self, uuid: &str) -> Option<&Enrollment> {
        let uuid = normalize_uuid(uuid);
        self.enrollments
            .iter()
            .find(|enrollment| enrollment.uuid == uuid)
    }
}

/// Replace `destination` with `source` in one step.
fn replace_file(source: &Path, destination: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;

    use windows::{
        core::PCWSTR,
        Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_REPLACE_EXISTING},
    };

    let source: Vec<u16> = source
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let destination: Vec<u16> = destination
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: both paths are NUL-terminated wide strings that outlive the call.
    unsafe {
        MoveFileExW(
            PCWSTR(source.as_ptr()),
            PCWSTR(destination.as_ptr()),
            MOVEFILE_REPLACE_EXISTING,
        )
    }
    .map_err(std::io::Error::other)
}

/// One attached XFS volume, as reported by a device scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeIdentity {
    pub uuid: String,
    pub disk_path: String,
    pub size: u64,
}

/// Platform actions the engine needs.
///
/// Implementations perform the Win32/WinFsp work; the engine only decides
/// what to do, which keeps the decision logic testable without devices.
pub trait AutomountHost {
    /// Drive letters currently in use.
    fn used_drive_letters(&self) -> BTreeSet<char>;
    /// Mount point Windows currently assigns to `disk_path`, if any.
    fn existing_mount_point(&self, disk_path: &str) -> Option<String>;
    /// Remove Windows' mount point from the volume, returning the volume GUID
    /// name so it can be restored later.
    fn take_over_mount_point(
        &mut self,
        disk_path: &str,
        mount_point: &str,
    ) -> FsResult<Option<String>>;
    /// Mount the XFS filesystem on `disk_path` at `mount_point`.
    fn mount(
        &mut self,
        volume: &VolumeIdentity,
        mount_point: &str,
        read_only: bool,
    ) -> FsResult<()>;
    /// Unmount the volume mounted for `uuid`.
    fn unmount(&mut self, uuid: &str) -> FsResult<()>;
    /// Recreate the Windows mount point `mount_point` for `volume_name`.
    fn restore_mount_point(&mut self, mount_point: &str, volume_name: &str) -> FsResult<()>;
}

/// One volume mounted by the engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveMount {
    pub uuid: String,
    pub disk_path: String,
    pub mount_point: String,
    pub read_only: bool,
    /// Windows mount point taken over, to restore on unmount.
    pub original_mount_point: Option<String>,
}

/// Outcome of one reconcile pass.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ReconcileReport {
    pub mounted: Vec<String>,
    pub unmounted: Vec<String>,
    pub errors: Vec<String>,
}

/// Enrollment-driven mount state machine.
pub struct AutomountEngine<H: AutomountHost> {
    config: AutomountConfig,
    host: H,
    active: BTreeMap<String, ActiveMount>,
}

impl<H: AutomountHost> AutomountEngine<H> {
    pub fn new(config: AutomountConfig, host: H) -> Self {
        Self {
            config,
            host,
            active: BTreeMap::new(),
        }
    }

    pub fn config(&self) -> &AutomountConfig {
        &self.config
    }

    /// Replace the enrollment list (the service reloads it periodically).
    /// Volumes whose enrollment disappeared are unmounted by the next
    /// [`Self::reconcile`].
    pub fn set_config(&mut self, config: AutomountConfig) {
        self.config = config;
    }

    pub fn host(&self) -> &H {
        &self.host
    }

    /// Active mounts ordered by UUID.
    pub fn active(&self) -> Vec<&ActiveMount> {
        self.active.values().collect()
    }

    /// Mount newly present enrolled volumes and unmount vanished ones.
    pub fn reconcile(&mut self, present: &[VolumeIdentity]) -> ReconcileReport {
        let mut report = ReconcileReport::default();
        let present_uuids: BTreeSet<String> = present
            .iter()
            .map(|volume| normalize_uuid(&volume.uuid))
            .collect();

        let configured: BTreeSet<String> = self
            .config
            .enrollments
            .iter()
            .map(|enrollment| enrollment.uuid.clone())
            .collect();
        let vanished: Vec<String> = self
            .active
            .keys()
            .filter(|uuid| !present_uuids.contains(*uuid) || !configured.contains(*uuid))
            .cloned()
            .collect();
        for uuid in vanished {
            match self.depart(&uuid) {
                Ok(Some(mount)) => report.unmounted.push(mount.mount_point),
                Ok(None) => {}
                Err(error) => report.errors.push(format!("unmount {uuid}: {error:?}")),
            }
        }

        for volume in present {
            match self.arrive(volume) {
                Ok(Some(mount)) => report.mounted.push(mount.mount_point),
                Ok(None) => {}
                Err(error) => report
                    .errors
                    .push(format!("mount {}: {error:?}", volume.disk_path)),
            }
        }
        report
    }

    /// Handle one device-arrival event.
    pub fn arrive(&mut self, volume: &VolumeIdentity) -> FsResult<Option<ActiveMount>> {
        let uuid = normalize_uuid(&volume.uuid);
        if uuid.is_empty() || self.active.contains_key(&uuid) {
            return Ok(None);
        }
        let enrollment = match self.config.find(&uuid) {
            Some(enrollment) => enrollment.clone(),
            None => return Ok(None),
        };
        let used = self.used_letters();
        let mount_point = self
            .choose_mount_point(&enrollment, volume, &used)
            .ok_or(FsError::NoSpace)?;

        let existing = self.host.existing_mount_point(&volume.disk_path);
        let original = if existing.as_deref() == Some(mount_point.as_str()) {
            self.host
                .take_over_mount_point(&volume.disk_path, &mount_point)?
        } else {
            None
        };
        if let Err(error) = self.host.mount(volume, &mount_point, enrollment.read_only) {
            if let Some(original) = &original {
                let _ = self.host.restore_mount_point(&mount_point, original);
            }
            return Err(error);
        }
        let mount = ActiveMount {
            uuid: uuid.clone(),
            disk_path: volume.disk_path.clone(),
            mount_point,
            read_only: enrollment.read_only,
            original_mount_point: original,
        };
        self.active.insert(uuid, mount.clone());
        Ok(Some(mount))
    }

    /// Handle one device-removal event.
    pub fn depart(&mut self, uuid: &str) -> FsResult<Option<ActiveMount>> {
        let Some(mount) = self.active.remove(&normalize_uuid(uuid)) else {
            return Ok(None);
        };
        self.host.unmount(&mount.uuid)?;
        if let Some(original) = &mount.original_mount_point {
            self.host
                .restore_mount_point(&mount.mount_point, original)?;
        }
        Ok(Some(mount))
    }

    /// Unmount everything (service stop).
    pub fn shutdown(&mut self) -> ReconcileReport {
        self.reconcile(&[])
    }

    fn used_letters(&self) -> BTreeSet<char> {
        let mut used = self.host.used_drive_letters();
        for mount in self.active.values() {
            if let Some(letter) = drive_letter(&mount.mount_point) {
                used.insert(letter);
            }
        }
        used
    }

    fn choose_mount_point(
        &self,
        enrollment: &Enrollment,
        volume: &VolumeIdentity,
        used: &BTreeSet<char>,
    ) -> Option<String> {
        match &enrollment.drive {
            DriveChoice::Letter(text) => {
                let letter = parse_drive_letter(text)?;
                (!used.contains(&letter)).then(|| format!("{letter}:"))
            }
            DriveChoice::Auto => {
                // Windows may already have assigned a letter to this volume
                // (a RAW XFS volume shows the "you need to format" prompt):
                // take that letter over instead of adding a second one.
                if let Some(letter) = self
                    .host
                    .existing_mount_point(&volume.disk_path)
                    .as_deref()
                    .and_then(drive_letter)
                {
                    return Some(format!("{letter}:"));
                }
                ('D'..='Z')
                    .find(|letter| !used.contains(letter))
                    .map(|letter| format!("{letter}:"))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct SimulatedHost {
        used: BTreeSet<char>,
        /// disk path -> Windows mount point
        existing: BTreeMap<String, String>,
        /// volume GUID names returned by take-over, keyed by mount point.
        taken: BTreeMap<String, String>,
        calls: Vec<String>,
        /// Drive letter held by each mounted UUID.
        letters: BTreeMap<String, char>,
        fail_mount: bool,
    }

    impl AutomountHost for SimulatedHost {
        fn used_drive_letters(&self) -> BTreeSet<char> {
            self.used.clone()
        }

        fn existing_mount_point(&self, disk_path: &str) -> Option<String> {
            self.existing.get(disk_path).cloned()
        }

        fn take_over_mount_point(
            &mut self,
            disk_path: &str,
            mount_point: &str,
        ) -> FsResult<Option<String>> {
            self.calls.push(format!("take-over:{mount_point}"));
            self.existing.remove(disk_path);
            if let Some(letter) = drive_letter(mount_point) {
                self.used.remove(&letter);
            }
            let volume = self
                .taken
                .get(mount_point)
                .cloned()
                .unwrap_or_else(|| format!("\\\\?\\Volume{{{mount_point}}}\\"));
            Ok(Some(volume))
        }

        fn mount(
            &mut self,
            volume: &VolumeIdentity,
            mount_point: &str,
            read_only: bool,
        ) -> FsResult<()> {
            self.calls
                .push(format!("mount:{}:{mount_point}:{read_only}", volume.uuid));
            if self.fail_mount {
                return Err(FsError::DiskError);
            }
            if let Some(letter) = drive_letter(mount_point) {
                self.used.insert(letter);
                self.letters.insert(volume.uuid.clone(), letter);
            }
            Ok(())
        }

        fn unmount(&mut self, uuid: &str) -> FsResult<()> {
            self.calls.push(format!("unmount:{uuid}"));
            if let Some(letter) = self.letters.remove(uuid) {
                self.used.remove(&letter);
            }
            Ok(())
        }

        fn restore_mount_point(&mut self, mount_point: &str, volume_name: &str) -> FsResult<()> {
            self.calls
                .push(format!("restore:{mount_point}:{volume_name}"));
            if let Some(letter) = drive_letter(mount_point) {
                self.used.insert(letter);
            }
            Ok(())
        }
    }

    fn volume(uuid: &str, disk_path: &str) -> VolumeIdentity {
        VolumeIdentity {
            uuid: uuid.to_string(),
            disk_path: disk_path.to_string(),
            size: 64 * 1024 * 1024,
        }
    }

    fn enrolled(uuid: &str) -> AutomountConfig {
        let mut config = AutomountConfig::default();
        config.enroll(uuid, DriveChoice::Auto, true).unwrap();
        config
    }

    #[test]
    fn enrollment_config_round_trips_and_normalizes() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("nested").join(CONFIG_FILE_NAME);
        let mut config = AutomountConfig::default();
        config
            .enroll(
                "72A91ED8-C178-4B23-A8B9-71D2D336C38A",
                DriveChoice::Auto,
                true,
            )
            .unwrap();
        config
            .enroll(
                "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                DriveChoice::Letter("x:".into()),
                false,
            )
            .unwrap();
        config.save_to(&path).unwrap();

        let loaded = AutomountConfig::load_from(&path);
        assert_eq!(loaded, config);
        assert_eq!(
            loaded.enrollments[0].uuid,
            "72a91ed8-c178-4b23-a8b9-71d2d336c38a"
        );
        assert!(loaded.enrollments[0].read_only);
        assert_eq!(
            loaded.enrollments[1].drive,
            DriveChoice::Letter("X:".into())
        );
        assert!(!loaded.enrollments[1].read_only);
        assert!(loaded
            .find("72A91ED8-c178-4b23-a8b9-71d2d336c38a")
            .is_some());

        // Defaults keep missing read_only fields read-only.
        let parsed: AutomountConfig = toml::from_str("[[enrollments]]\nuuid = \"abcd\"\n").unwrap();
        assert!(parsed.enrollments[0].read_only);
        assert_eq!(parsed.enrollments[0].drive, DriveChoice::Auto);
    }

    #[test]
    fn invalid_enrollments_are_rejected_or_dropped() {
        let mut config = AutomountConfig {
            enrollments: vec![
                Enrollment {
                    uuid: "AA".into(),
                    drive: DriveChoice::Letter("not-a-drive".into()),
                    read_only: true,
                },
                Enrollment {
                    uuid: "aa".into(),
                    drive: DriveChoice::Auto,
                    read_only: true,
                },
                Enrollment {
                    uuid: "".into(),
                    drive: DriveChoice::Auto,
                    read_only: true,
                },
            ],
        };
        config.sanitize();
        // The invalid drive drops the first entry; the duplicate and the
        // empty UUID are dropped too.
        assert!(config.enrollments.is_empty());

        assert!(AutomountConfig::default()
            .enroll("ab", DriveChoice::Letter("C:".into()), true)
            .is_err());
        assert!(AutomountConfig::default()
            .enroll("ab", DriveChoice::Letter("Q:".into()), true)
            .is_ok());
        assert!(AutomountConfig::default()
            .enroll("", DriveChoice::Auto, true)
            .is_err());
    }

    #[test]
    fn arrival_takes_over_the_windows_letter_of_an_enrolled_volume() {
        let mut host = SimulatedHost::default();
        host.used.extend(['C', 'F']);
        host.existing
            .insert(r"\\.\F:".to_string(), "F:".to_string());
        host.taken
            .insert("F:".to_string(), r"\\?\Volume{deadbeef}\".to_string());
        let mut engine = AutomountEngine::new(enrolled("72a9"), host);

        let report = engine.reconcile(&[volume("72A9", r"\\.\F:")]);
        assert_eq!(report.mounted, vec!["F:"]);
        assert!(report.errors.is_empty());
        let active = engine.active();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].mount_point, "F:");
        assert!(active[0].read_only);
        assert_eq!(
            active[0].original_mount_point.as_deref(),
            Some(r"\\?\Volume{deadbeef}\")
        );
        assert_eq!(
            engine.host().calls,
            vec!["take-over:F:", "mount:72A9:F::true"]
        );

        // A second reconcile does not mount it twice.
        let report = engine.reconcile(&[volume("72A9", r"\\.\F:")]);
        assert!(report.mounted.is_empty());
        assert_eq!(engine.host().calls.len(), 2);
    }

    #[test]
    fn removal_unmounts_and_restores_the_original_mount_point() {
        let mut host = SimulatedHost::default();
        host.used.extend(['C', 'F']);
        host.existing
            .insert(r"\\.\F:".to_string(), "F:".to_string());
        host.taken
            .insert("F:".to_string(), r"\\?\Volume{deadbeef}\".to_string());
        let mut engine = AutomountEngine::new(enrolled("72a9"), host);
        engine.reconcile(&[volume("72a9", r"\\.\F:")]);

        let report = engine.reconcile(&[]);
        assert_eq!(report.unmounted, vec!["F:"]);
        assert!(engine.active().is_empty());
        assert_eq!(
            engine.host().calls.last().unwrap(),
            r"restore:F::\\?\Volume{deadbeef}\"
        );
        assert!(engine.host().used.contains(&'F'));
    }

    #[test]
    fn unenrolled_volumes_are_left_alone() {
        let mut engine = AutomountEngine::new(AutomountConfig::default(), SimulatedHost::default());
        let report = engine.reconcile(&[volume("1111", r"\\.\F:")]);
        assert!(report.mounted.is_empty());
        assert!(report.unmounted.is_empty());
        assert!(report.errors.is_empty());
        assert!(engine.host().calls.is_empty());
        assert!(engine.active().is_empty());
    }

    #[test]
    fn fixed_letter_is_used_when_free_and_refused_when_busy() {
        let mut config = AutomountConfig::default();
        config
            .enroll("aaaa", DriveChoice::Letter("Y:".into()), false)
            .unwrap();
        let mut host = SimulatedHost::default();
        host.used.extend(['C', 'Y']);
        let mut engine = AutomountEngine::new(config, host);
        let report = engine.reconcile(&[volume("aaaa", r"\\.\G:")]);
        assert_eq!(report.errors.len(), 1);
        assert!(engine.active().is_empty());

        // Freeing Y: lets the next pass mount.
        engine.host.used.remove(&'Y');
        let report = engine.reconcile(&[volume("aaaa", r"\\.\G:")]);
        assert_eq!(report.mounted, vec!["Y:"]);
        assert!(!engine.active()[0].read_only);
    }

    #[test]
    fn failed_mount_restores_the_taken_mount_point() {
        let mut host = SimulatedHost {
            fail_mount: true,
            ..SimulatedHost::default()
        };
        host.used.extend(['C', 'F']);
        host.existing
            .insert(r"\\.\F:".to_string(), "F:".to_string());
        let mut engine = AutomountEngine::new(enrolled("72a9"), host);
        let report = engine.reconcile(&[volume("72a9", r"\\.\F:")]);
        assert_eq!(report.errors.len(), 1);
        assert!(engine.active().is_empty());
        assert_eq!(
            engine.host().calls,
            vec![
                "take-over:F:",
                "mount:72a9:F::true",
                r"restore:F::\\?\Volume{F:}\"
            ]
        );
    }

    #[test]
    fn disabling_an_enrollment_unmounts_on_the_next_pass() {
        let mut host = SimulatedHost::default();
        host.used.insert('C');
        let mut engine = AutomountEngine::new(enrolled("abcd"), host);
        let present = [volume("abcd", r"\\.\E:")];
        assert_eq!(engine.reconcile(&present).mounted, vec!["D:"]);

        engine.set_config(AutomountConfig::default());
        let report = engine.reconcile(&present);
        assert_eq!(report.unmounted, vec!["D:"]);
        assert!(engine.active().is_empty());
    }

    #[test]
    fn device_arrival_and_removal_events_drive_mounting() {
        // Full event sequence: plug in, unplug, plug in again.
        let mut host = SimulatedHost::default();
        host.used.insert('C');
        let mut engine = AutomountEngine::new(enrolled("abcd"), host);

        let mut present = Vec::new();
        present.push(volume("abcd", r"\\.\E:"));
        assert_eq!(engine.reconcile(&present).mounted, vec!["D:"]);

        present.clear();
        assert_eq!(engine.reconcile(&present).unmounted, vec!["D:"]);

        present.push(volume("abcd", r"\\.\E:"));
        assert_eq!(engine.reconcile(&present).mounted, vec!["D:"]);

        let report = engine.shutdown();
        assert_eq!(report.unmounted, vec!["D:"]);
        assert!(engine.active().is_empty());
    }
}
