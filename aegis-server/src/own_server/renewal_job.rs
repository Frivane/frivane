//! Root-local installed-binary job. Same lock as install/update/remove.
use super::{certificate_publish, installed};
use aegis_core::secure_channel::{leaf_renewal, registry};
use anyhow::{ensure, Context, Result};
use rand::RngCore;
use std::{
    fs::{self, File, OpenOptions},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
};

const CERT: &str = "/etc/aegis-own/server.pem";
const CA: &str = "/etc/aegis-own/ca.pem";
const CA_KEY: &str = "/etc/aegis-own/ca-key.pem";

pub(super) fn run(recover: bool) -> Result<serde_json::Value> {
    let _lock = lock()?;
    let installed = installed::load()?;
    validate_layout(&installed)?;
    let ca = installed::read(Path::new(CA), 65536)?;
    let key = zeroize::Zeroizing::new(installed::read(Path::new(CA_KEY), 65536)?);
    ensure!(
        fs::metadata(CA_KEY)?.mode() & 0o077 == 0,
        "CA key must remain root-private"
    );
    let leaf = installed::read(Path::new(CERT), 65536)?;
    let now = registry::unix_now()?;
    let mut serial = [0; 20];
    rand::rngs::OsRng.fill_bytes(&mut serial);
    serial[0] = (serial[0] & 0x3f) | 0x40;
    let mode = if recover {
        leaf_renewal::Mode::RecoverExpired
    } else {
        leaf_renewal::Mode::Scheduled
    };
    let next = leaf_renewal::renew(&ca, std::str::from_utf8(&key)?, &leaf, now, serial, mode)?;
    if let Some(next) = &next {
        certificate_publish::publish(Path::new(CERT), &leaf, next)?;
    }
    Ok(
        serde_json::json!({"schema":"aegis.own-server.leaf-renewal.v1",
        "action":"renew-leaf","renewed":next.is_some(),"recovery":recover,
        "certificate_time_policy":aegis_own_server_policy::certificate_time::POLICY,
        "observed_at_unix_secs":now,"installed_acceptance":false}),
    )
}

pub(super) fn validate_layout(installed: &installed::Installed) -> Result<()> {
    ensure!(
        installed.relay_certificate == Path::new(CERT)
            && installed.authority.outer_cert == Path::new(CERT)
            && installed.authority.inner_tls.cert == Path::new(CERT)
            && installed.authority.issuer.ca_cert == Path::new(CA)
            && installed.authority.issuer.ca_key == Path::new(CA_KEY),
        "automatic renewal requires common public-cert layout; split roles need explicit migration"
    );
    let relay: toml::Value = toml::from_str(std::str::from_utf8(&installed::read(
        Path::new("/etc/aegis-own/server.toml"),
        65536,
    )?)?)?;
    ensure!(
        relay
            .get("transport")
            .and_then(|v| v.get("inner_tls"))
            .and_then(|v| v.get("cert"))
            .and_then(toml::Value::as_str)
            == Some(CERT),
        "relay inner public-cert layout differs"
    );
    Ok(())
}

pub(super) fn lock() -> Result<File> {
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "own-server renewal requires root"
    );
    let path = Path::new("/run/aegis-own.lock");
    aegis_core::secret_file::trusted_parent(path)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    let info = file.metadata()?;
    ensure!(
        info.is_file() && info.uid() == 0 && info.nlink() == 1 && info.mode() & 0o077 == 0,
        "own-server operation lock custody refused"
    );
    ensure!(
        unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
        "own-server install/update/remove/renewal already active"
    );
    let named = fs::symlink_metadata(path).context("own-server lock path vanished")?;
    ensure!(
        (named.dev(), named.ino()) == (info.dev(), info.ino()),
        "own-server lock generation changed"
    );
    Ok(file)
}
