//! aegis-tray, the Windows notification-area app: phase 2 of
//! `docs/platforms/windows/own-server.md`.
//!
//! Every decision lives here, in plain Rust whose tests (`cargo test -p
//! aegis-winctl --bin aegis-tray`) run on Linux, macOS and Windows: the
//! status the icon shows, which menu items are on, the own-server window's
//! steps, form checks, the elevated commands and their exit codes, the
//! invitation file, the shared report and secret wiping. `tray_win` only
//! draws what these modules decide and calls Win32.
//!
//! The app never runs the tunnel. Connect and Disconnect are the installed
//! `aegis-winctl client connect|disconnect --root`, started through UAC; the
//! own-server window calls `own_server::execute`, the code of
//! `aegis-winctl own-server install`, with this window as its console.

pub(crate) mod autostart;
pub(crate) mod command;
pub(crate) mod export;
pub(crate) mod failure;
pub(crate) mod form;
pub(crate) mod gui_console;
pub(crate) mod icon;
pub(crate) mod invite;
pub(crate) mod l10n;
pub(crate) mod layout;
#[cfg(test)]
mod link_tests;
pub(crate) mod maintenance;
pub(crate) mod menu;
pub(crate) mod report;
mod report_codes;
#[cfg(test)]
mod safety_tests;
pub(crate) mod screen;
mod spanish;
pub(crate) mod status;
pub(crate) mod watch;
#[cfg(test)]
mod window_tests;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod joined_tests;

#[cfg(test)]
mod lifecycle_tests;
