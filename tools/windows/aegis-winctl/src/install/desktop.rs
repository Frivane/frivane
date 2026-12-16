//! Remove only this version's current-user tray registration.
//!
//! People start the tray from the unpacked kit: the installed copy is readable
//! by administrators only. So the copy beside the running aegis-winctl counts
//! too, once the service it controlled is gone.
use super::WinctlError;
use std::{
    io,
    path::{Path, PathBuf},
    ptr,
};
use windows_sys::Win32::{Foundation::ERROR_FILE_NOT_FOUND, System::Registry::*};
#[path = "../tray/autostart.rs"]
mod autostart;

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

fn owns(value: &str, installed: &Path) -> bool {
    if autostart::is_ours(value, installed) {
        return true;
    }
    let Some(path) = value
        .trim()
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix("\" --autostart"))
    else {
        return false;
    };
    if path.contains(['"', '\0']) {
        return false;
    }
    let path = Path::new(path);
    if !path.is_absolute() || aegis_core::windows_file::reject_reparse_ancestry(path).is_err() {
        return false;
    }
    match (path.canonicalize(), installed.canonicalize()) {
        (Ok(actual), Ok(expected)) => actual
            .to_string_lossy()
            .eq_ignore_ascii_case(&expected.to_string_lossy()),
        _ => false,
    }
}

/// The tray copies whose registration ends with this uninstall.
fn programs(root: &Path, running: Option<&Path>, service_removed: bool) -> Vec<PathBuf> {
    let installed = root.join("bin/aegis-tray.exe");
    let beside = running
        .filter(|_| service_removed)
        .and_then(Path::parent)
        .map(|directory| directory.join("aegis-tray.exe"));
    std::iter::once(installed).chain(beside).collect()
}

pub(super) fn remove_autostart(root: &Path, service_removed: bool) -> Result<bool, WinctlError> {
    let mut raw = ptr::null_mut();
    // SAFETY: strings are terminated, the output points to live storage.
    let code = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            wide(autostart::RUN_KEY).as_ptr(),
            0,
            KEY_QUERY_VALUE | KEY_SET_VALUE,
            &mut raw,
        )
    };
    if code == ERROR_FILE_NOT_FOUND {
        return Ok(false);
    }
    if code != 0 {
        return Err(io::Error::from_raw_os_error(code as i32).into());
    }
    struct Key(HKEY);
    impl Drop for Key {
        fn drop(&mut self) {
            // SAFETY: this guard owns the successfully opened key.
            unsafe { RegCloseKey(self.0) };
        }
    }
    let key = Key(raw);
    let name = wide(autostart::VALUE_NAME);
    let mut kind = 0;
    let mut length = 0;
    // SAFETY: size query only; all output pointers are writable.
    let code = unsafe {
        RegQueryValueExW(
            key.0,
            name.as_ptr(),
            ptr::null(),
            &mut kind,
            ptr::null_mut(),
            &mut length,
        )
    };
    if code == ERROR_FILE_NOT_FOUND {
        return Ok(false);
    }
    if code != 0 || kind != REG_SZ || length == 0 || length > 65536 || !length.is_multiple_of(2) {
        return Ok(false);
    }
    let mut data = vec![0u16; length as usize / 2];
    // SAFETY: the buffer has exactly the announced byte capacity; the API
    // refuses a concurrently enlarged value instead of writing past it.
    let code = unsafe {
        RegQueryValueExW(
            key.0,
            name.as_ptr(),
            ptr::null(),
            &mut kind,
            data.as_mut_ptr().cast(),
            &mut length,
        )
    };
    if code != 0 {
        return Err(io::Error::from_raw_os_error(code as i32).into());
    }
    if kind != REG_SZ || !length.is_multiple_of(2) {
        return Ok(false);
    }
    let value = String::from_utf16(&data[..length as usize / 2])
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
    let running = std::env::current_exe().ok();
    if !programs(root, running.as_deref(), service_removed)
        .iter()
        .any(|program| owns(value.trim_end_matches('\0'), program))
    {
        return Ok(false);
    }
    // SAFETY: the handle is live and name is a terminated string. HKCU
    // belongs to the invoking user; other users' hives are never opened.
    let code = unsafe { RegDeleteValueW(key.0, name.as_ptr()) };
    if code != 0 && code != ERROR_FILE_NOT_FOUND {
        return Err(io::Error::from_raw_os_error(code as i32).into());
    }
    Ok(code == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn another_version_or_extra_command_is_not_owned() {
        let exe = Path::new(r"C:\AEGIS\v1\bin\aegis-tray.exe");
        assert!(owns(r#""C:\AEGIS\v1\bin\aegis-tray.exe" --autostart"#, exe));
        assert!(!owns(
            r#""C:\AEGIS\v2\bin\aegis-tray.exe" --autostart"#,
            exe
        ));
        assert!(!owns(
            r#""C:\AEGIS\v1\bin\aegis-tray.exe" --autostart --other"#,
            exe
        ));
    }

    #[test]
    fn the_kit_copy_is_ours_only_after_its_service_is_gone() {
        let root = Path::new(r"C:\ProgramData\AEGIS-v1");
        let winctl = Path::new(r"C:\Kit\aegis-winctl.exe");
        let value = r#""C:\Kit\aegis-tray.exe" --autostart"#;
        let ours = |removed| {
            programs(root, Some(winctl), removed)
                .iter()
                .any(|program| owns(value, program))
        };
        assert!(ours(true));
        assert!(!ours(false), "another version still serves this tray");
        assert_eq!(programs(root, None, true).len(), 1);
    }
}
