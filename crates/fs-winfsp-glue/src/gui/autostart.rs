//! "Start with Windows" support through the per-user Run key.
//!
//! The value is written under `HKCU\Software\Microsoft\Windows\CurrentVersion\
//! Run`, so it needs no elevation and only affects the current account.

use std::path::Path;

use windows::{
    core::PCWSTR,
    Win32::{
        Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS},
        System::Registry::{
            RegCloseKey,
            RegDeleteValueW,
            RegOpenKeyExW,
            RegQueryValueExW,
            RegSetValueExW,
            HKEY,
            HKEY_CURRENT_USER,
            KEY_QUERY_VALUE,
            KEY_SET_VALUE,
            REG_SAM_FLAGS,
            REG_SZ,
        },
    },
};

const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const VALUE_NAME: &str = "CrissCrossFS";

/// Command line registered for autostart.
///
/// The windowless `crisscrossfs-gui.exe` starts the GUI by itself, while the
/// console binary needs its `gui` subcommand.
pub fn command_for(exe: &Path) -> String {
    let is_gui_binary = exe
        .file_stem()
        .and_then(|stem| stem.to_str())
        .is_some_and(|stem| stem.eq_ignore_ascii_case("crisscrossfs-gui"));
    if is_gui_binary {
        format!("\"{}\"", exe.display())
    } else {
        format!("\"{}\" gui", exe.display())
    }
}

/// Whether the Run value exists for this user.
pub fn is_enabled() -> bool {
    let Some(key) = open(KEY_QUERY_VALUE) else {
        return false;
    };
    let name = wide(VALUE_NAME);
    let mut size = 0u32;
    // SAFETY: `key` is open, the name is NUL-terminated, and a null data
    // pointer with a size pointer is the documented query-size form.
    let status = unsafe {
        RegQueryValueExW(
            key,
            PCWSTR(name.as_ptr()),
            None,
            None,
            None,
            Some(&mut size),
        )
    };
    // SAFETY: the handle was opened by `open` and is not used afterwards.
    unsafe {
        let _ = RegCloseKey(key);
    }
    status == ERROR_SUCCESS
}

/// Add or remove the Run value. Returns whether the registry reflects the
/// requested state afterwards.
pub fn set_enabled(enabled: bool) -> bool {
    let Some(key) = open(KEY_SET_VALUE) else {
        return false;
    };
    let name = wide(VALUE_NAME);
    let status = if enabled {
        let Ok(exe) = std::env::current_exe() else {
            // SAFETY: as above.
            unsafe {
                let _ = RegCloseKey(key);
            }
            return false;
        };
        let command = command_for(&exe);
        let data: Vec<u16> = command.encode_utf16().chain(std::iter::once(0)).collect();
        let bytes =
            unsafe { std::slice::from_raw_parts(data.as_ptr().cast::<u8>(), data.len() * 2) };
        // SAFETY: `key` is open for writing and `bytes` is the UTF-16 buffer,
        // terminator included, described by REG_SZ.
        unsafe { RegSetValueExW(key, PCWSTR(name.as_ptr()), 0, REG_SZ, Some(bytes)) }
    } else {
        // SAFETY: `key` is open for writing and the name is NUL-terminated.
        let status = unsafe { RegDeleteValueW(key, PCWSTR(name.as_ptr())) };
        if status == ERROR_FILE_NOT_FOUND {
            return true;
        }
        status
    };
    // SAFETY: the handle was opened by `open` and is closed exactly once.
    unsafe {
        let _ = RegCloseKey(key);
    }
    status == ERROR_SUCCESS
}

fn open(access: REG_SAM_FLAGS) -> Option<HKEY> {
    let path = wide(RUN_KEY);
    let mut key = HKEY::default();
    // SAFETY: the path is NUL-terminated and `key` is a valid output slot.
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(path.as_ptr()),
            0,
            access,
            &mut key,
        )
    };
    (status == ERROR_SUCCESS).then_some(key)
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gui_binary_runs_without_arguments() {
        let command = command_for(Path::new(r"C:\Tools\CrissCrossFS\crisscrossfs-gui.exe"));
        assert_eq!(command, r#""C:\Tools\CrissCrossFS\crisscrossfs-gui.exe""#);
    }

    #[test]
    fn console_binary_is_registered_with_the_gui_subcommand() {
        let command = command_for(Path::new(r"C:\Tools\CrissCrossFS\crisscrossfs.exe"));
        assert_eq!(command, r#""C:\Tools\CrissCrossFS\crisscrossfs.exe" gui"#);
    }
}
