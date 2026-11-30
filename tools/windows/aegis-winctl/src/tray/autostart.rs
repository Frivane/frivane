//! Per-user autostart: one value under
//! `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`. No administrator
//! rights, no service, no scheduled task; removing the value turns it off.

use std::path::Path;

pub(crate) const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
pub(crate) const VALUE_NAME: &str = "AEGIS";
/// The flag the app is started with at sign-in (no window, icon only).
pub(crate) const FLAG: &str = "--autostart";

/// `"C:\...\aegis-tray.exe" --autostart`. A path with a quote cannot be
/// written safely and refuses.
pub(crate) fn run_value(exe: &Path) -> Option<String> {
    let text = exe.to_str()?;
    if text.is_empty() || text.contains(['"', '\0']) || !exe.is_absolute_windows() {
        return None;
    }
    Some(format!("\"{text}\" {FLAG}"))
}

/// The value starts this very executable (case-insensitive, as Windows
/// paths are). A value that names another program is not "on".
pub(crate) fn is_ours(value: &str, exe: &Path) -> bool {
    match run_value(exe) {
        Some(expected) => value.trim().eq_ignore_ascii_case(&expected),
        None => false,
    }
}

/// Windows absolute paths, also when tests run on Linux or macOS.
trait WindowsAbsolute {
    fn is_absolute_windows(&self) -> bool;
}

impl WindowsAbsolute for Path {
    fn is_absolute_windows(&self) -> bool {
        let Some(text) = self.to_str() else {
            return false;
        };
        let bytes = text.as_bytes();
        (bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/'))
            || text.starts_with(r"\\")
    }
}
