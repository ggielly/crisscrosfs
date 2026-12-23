//! Persisted GUI preferences.
//!
//! Settings live in `%APPDATA%\CrissCrossFS\gui.toml`. Loading is
//! best-effort: a missing or malformed file falls back to conservative
//! defaults instead of preventing the GUI from starting.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Maximum number of recently used image files remembered.
const MAX_RECENT_IMAGES: usize = 8;
/// Upper bound accepted for thread/worker counts from the config file.
const MAX_WORKERS: u32 = 256;
/// Entries kept in the mount history.
const MAX_MOUNT_HISTORY: usize = 20;

/// User-tunable GUI state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Mount image files read-write instead of read-only.
    pub read_write: bool,
    /// Resolve names case-insensitively, rejecting ambiguous matches.
    pub case_insensitive: bool,
    /// WinFsp dispatcher threads (`0` = WinFsp default).
    pub dispatcher_threads: u32,
    /// Blocking VFS workers for async callbacks (`0` = built-in default).
    pub io_workers: u32,
    /// Verbose WinFsp debug logging.
    pub debug: bool,
    /// Image files opened recently, most recent first.
    pub recent_images: Vec<String>,
    /// Drive letter (for example `X:`) used by the last successful mount.
    pub last_drive: String,
    /// Previous successful mounts, most recent first ("X:  <-  source").
    pub mount_history: Vec<String>,
}

impl Settings {
    /// Location of the settings file, if the process has an APPDATA.
    pub fn config_path() -> Option<PathBuf> {
        std::env::var_os("APPDATA")
            .map(|base| PathBuf::from(base).join("CrissCrossFS").join("gui.toml"))
    }

    /// Load settings, never failing: unreadable or invalid files yield
    /// defaults.
    pub fn load_from(path: &Path) -> Self {
        let mut settings = match std::fs::read_to_string(path) {
            Ok(text) => toml::from_str(&text).unwrap_or_default(),
            Err(_) => Self::default(),
        };
        settings.sanitize();
        settings
    }

    /// Persist settings atomically (temp file + replace).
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

    /// Clamp values a hand-edited file could set absurdly, and drop stale
    /// duplicates from the recent list.
    pub fn sanitize(&mut self) {
        self.dispatcher_threads = self.dispatcher_threads.min(MAX_WORKERS);
        self.io_workers = self.io_workers.min(MAX_WORKERS);
        let mut seen = std::collections::BTreeSet::new();
        self.recent_images
            .retain(|image| !image.is_empty() && seen.insert(image.clone()));
        self.recent_images.truncate(MAX_RECENT_IMAGES);
        self.mount_history.retain(|entry| !entry.is_empty());
        self.mount_history.truncate(MAX_MOUNT_HISTORY);
        // Accept only a plain drive letter such as "X:".
        let bytes = self.last_drive.as_bytes();
        if !(bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':') {
            self.last_drive.clear();
        } else {
            self.last_drive.make_ascii_uppercase();
        }
    }

    /// Record one image as most recently used.
    pub fn remember_image(&mut self, image: &Path) {
        let image = image.to_string_lossy().into_owned();
        self.recent_images.retain(|existing| *existing != image);
        self.recent_images.insert(0, image);
        self.recent_images.truncate(MAX_RECENT_IMAGES);
    }

    /// Record one successful mount, most recent first.
    pub fn remember_mount(&mut self, entry: String) {
        if entry.is_empty() {
            return;
        }
        self.mount_history.retain(|existing| *existing != entry);
        self.mount_history.insert(0, entry);
        self.mount_history.truncate(MAX_MOUNT_HISTORY);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_conservative() {
        let settings = Settings::default();
        assert!(!settings.read_write);
        assert!(!settings.case_insensitive);
        assert_eq!(settings.dispatcher_threads, 0);
        assert_eq!(settings.io_workers, 0);
        assert!(settings.recent_images.is_empty());
    }

    #[test]
    fn toml_round_trip_preserves_every_field() {
        let settings = Settings {
            read_write: true,
            case_insensitive: true,
            dispatcher_threads: 8,
            io_workers: 12,
            debug: true,
            recent_images: vec!["C:\\images\\a.img".to_string()],
            last_drive: "X:".to_string(),
            mount_history: vec!["X:  <-  C:\\images\\a.img".to_string()],
        };
        let text = toml::to_string(&settings).unwrap();
        assert_eq!(toml::from_str::<Settings>(&text).unwrap(), settings);
    }

    #[test]
    fn missing_and_unknown_fields_fall_back_to_defaults() {
        let parsed: Settings = toml::from_str("read_write = true\nunknown = 1\n").unwrap();
        assert!(parsed.read_write);
        assert!(!parsed.case_insensitive);
        assert_eq!(parsed.io_workers, 0);
    }

    #[test]
    fn sanitize_clamps_workers_and_dedupes_images() {
        let mut settings = Settings {
            dispatcher_threads: u32::MAX,
            io_workers: 1000,
            recent_images: vec![
                "a.img".to_string(),
                String::new(),
                "a.img".to_string(),
                "b.img".to_string(),
            ],
            ..Settings::default()
        };
        settings.sanitize();
        assert_eq!(settings.dispatcher_threads, MAX_WORKERS);
        assert_eq!(settings.io_workers, MAX_WORKERS);
        assert_eq!(settings.recent_images, vec!["a.img", "b.img"]);
    }

    #[test]
    fn mount_history_keeps_the_most_recent_entries() {
        let mut settings = Settings::default();
        for index in 0..(MAX_MOUNT_HISTORY + 3) {
            settings.remember_mount(format!("X:  <-  image{index}.img"));
        }
        assert_eq!(settings.mount_history.len(), MAX_MOUNT_HISTORY);
        assert_eq!(
            settings.mount_history[0],
            format!("X:  <-  image{}.img", MAX_MOUNT_HISTORY + 2)
        );
        settings.remember_mount("X:  <-  image5.img".to_string());
        assert_eq!(settings.mount_history[0], "X:  <-  image5.img");
        assert_eq!(
            settings
                .mount_history
                .iter()
                .filter(|entry| *entry == "X:  <-  image5.img")
                .count(),
            1
        );
        settings.remember_mount(String::new());
        assert_eq!(settings.mount_history.len(), MAX_MOUNT_HISTORY);
    }

    #[test]
    fn last_drive_is_normalized_or_dropped() {
        let mut settings = Settings {
            last_drive: "x:".to_string(),
            ..Settings::default()
        };
        settings.sanitize();
        assert_eq!(settings.last_drive, "X:");

        for invalid in ["", "X", "X:\\", "1:", "XY:"] {
            settings.last_drive = invalid.to_string();
            settings.sanitize();
            assert!(settings.last_drive.is_empty(), "{invalid:?}");
        }
    }

    #[test]
    fn remember_image_moves_to_front_and_caps_the_list() {
        let mut settings = Settings::default();
        for index in 0..(MAX_RECENT_IMAGES + 4) {
            settings.remember_image(Path::new(&format!("image{index}.img")));
        }
        assert_eq!(settings.recent_images.len(), MAX_RECENT_IMAGES);
        assert_eq!(
            settings.recent_images[0],
            format!("image{}.img", MAX_RECENT_IMAGES + 3)
        );
        settings.remember_image(Path::new("image5.img"));
        assert_eq!(settings.recent_images[0], "image5.img");
        assert_eq!(
            settings
                .recent_images
                .iter()
                .filter(|image| *image == "image5.img")
                .count(),
            1
        );
    }

    #[test]
    fn save_and_load_round_trip_through_the_real_file() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("nested").join("gui.toml");
        let settings = Settings {
            read_write: true,
            case_insensitive: true,
            io_workers: 3,
            recent_images: vec!["C:\\images\\disk.img".to_string()],
            ..Settings::default()
        };
        settings.save_to(&path).unwrap();
        assert_eq!(Settings::load_from(&path), settings);

        // Overwriting an existing file must also work (MoveFileEx replace).
        let updated = Settings {
            dispatcher_threads: 6,
            ..settings
        };
        updated.save_to(&path).unwrap();
        assert_eq!(Settings::load_from(&path), updated);
    }

    #[test]
    fn corrupt_or_missing_files_yield_defaults() {
        let directory = tempfile::tempdir().unwrap();
        let missing = directory.path().join("absent.toml");
        assert_eq!(Settings::load_from(&missing), Settings::default());

        let corrupt = directory.path().join("corrupt.toml");
        std::fs::write(&corrupt, "read_write = [not, a, bool]").unwrap();
        assert_eq!(Settings::load_from(&corrupt), Settings::default());
    }
}
