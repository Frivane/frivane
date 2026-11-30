//! aegis-tray.exe: the AEGIS notification-area app for Windows.
//!
//! A second binary of the aegis-winctl crate, so the own-server window runs
//! the very module behind `aegis-winctl own-server install` (`own_server`),
//! not a copy. The logic is in `tray` (its tests run in this binary's test
//! target on Linux, macOS and Windows); `tray_win` is the thin Win32 layer. The app never runs
//! the tunnel: Connect and Disconnect start the installed `aegis-winctl
//! client connect|disconnect` through UAC, and the AEGIS service does the
//! rest.

#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]
// Off Windows this binary only says so; the shared modules stay unused.
#![cfg_attr(not(windows), allow(dead_code, unused_imports))]

// The CLI entry points of `own_server` (`run`, the exit-code reporting) are
// not used by the app, which calls `own_server::execute` with its window as
// the console.
#[allow(dead_code)]
mod own_server;
mod tray;
#[cfg(windows)]
mod tray_win;

/// The CLI's error type, which `own_server::run` names. The app never
/// constructs it.
#[derive(Debug)]
enum WinctlError {}

#[cfg(windows)]
fn is_elevated() -> bool {
    use windows::Win32::UI::Shell::IsUserAnAdmin;
    unsafe { IsUserAnAdmin().as_bool() }
}

#[cfg(not(windows))]
fn is_elevated() -> bool {
    false
}

#[cfg(windows)]
fn main() {
    std::process::exit(tray_win::run());
}

#[cfg(not(windows))]
fn main() {
    eprintln!("aegis-tray runs on Windows only / aegis-tray работает только в Windows");
    std::process::exit(2);
}
