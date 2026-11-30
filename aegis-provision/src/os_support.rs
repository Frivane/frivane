//! The server systems the own-server install admits.
//!
//! Exact `ID` and `VERSION_ID` from the server's `/etc/os-release`. `ID_LIKE`
//! is never read: a derivative is not its base. An interim Ubuntu, a future
//! release, and Debian testing or sid (no `VERSION_ID`) are not in the list.
//! The user-facing list in `text.rs` names the same systems; a test keeps the
//! two together.

const SUPPORTED: &[(&str, &str)] = &[
    ("ubuntu", "22.04"),
    ("ubuntu", "24.04"),
    ("ubuntu", "26.04"),
    ("debian", "12"),
    ("debian", "13"),
];

pub fn supported_os(id: &str, version: &str) -> bool {
    SUPPORTED.contains(&(id, version))
}
