pub mod action;
#[path = "../../aegis-client/src/connection/wire.rs"]
pub mod connection;
pub mod distro;
pub mod invitation;
pub mod model;
#[cfg(unix)]
pub mod privileged;
#[cfg(unix)]
pub mod secure;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

pub const HELPER: &str = "/usr/libexec/aegis-desktop-helper";
pub const CLIENT_PACKAGES: &str = "/usr/share/aegis-desktop/packages";
pub const RELEASE: &str = "/var/lib/aegis-desktop/release";
pub const STATE: &str = "/var/lib/aegis-desktop";
pub const BUNDLE: &str = "/var/lib/aegis-desktop/public-bundle";
pub const IDENTITY: &str = "/var/lib/aegis-identity/client";
pub const RECOVERY: &str = "/usr/lib/aegis-desktop-recovery";
pub const RECOVERY_HELPER: &str = "/usr/lib/aegis-desktop-recovery/aegis-desktop-helper";

/// `aegis-desktop --version`: printed without a display or the helper.
pub fn version_line() -> &'static str {
    concat!(
        "aegis-desktop ",
        env!("CARGO_PKG_VERSION"),
        " (git ",
        env!("AEGIS_BUILD_GIT_SHA"),
        ", target ",
        env!("AEGIS_BUILD_TARGET"),
        ")"
    )
}

pub fn provenance() -> &'static str {
    concat!(
        "aegis-desktop ",
        env!("AEGIS_BUILD_GIT_SHA"),
        " ",
        env!("AEGIS_BUILD_TARGET"),
        " none ",
        env!("AEGIS_CARGO_LOCK_SHA256")
    )
}
