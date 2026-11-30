//! When the barrier may open.

use super::host::Host;
use super::refused;
use super::{rules, GUARD_LOCK, GUARD_STATE};
use aegis_boot_policy::custody::{guard_armed, Root};
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;

const CLIENT: &str = "/usr/local/bin/aegis-client";
const GUARD_UNIT: &str = "/etc/systemd/system/aegis-device-egress-guard.service";

pub(crate) enum Decision {
    Hold,
    /// The client is gone, or the guard protects again. The held guard lock
    /// keeps that second fact true until the barrier is gone.
    Open(Option<File>),
}

pub(crate) fn decide(root: &Root, host: &mut impl Host) -> io::Result<Decision> {
    if root.absent(CLIENT)? && !installed(host)? {
        return Ok(Decision::Open(None));
    }
    Ok(match rearmed(root, host)? {
        Some(lock) => Decision::Open(Some(lock)),
        None => Decision::Hold,
    })
}

/// A package database that cannot answer is an error, never an absence.
fn installed(host: &mut impl Host) -> io::Result<bool> {
    if host.exists("/usr/bin/dpkg-query") {
        let answer = host.run(
            "/usr/bin/dpkg-query",
            &["-W", "-f=${db:Status-Status}", "aegis-client"],
        )?;
        return match (answer.code, answer.stdout.as_slice()) {
            (0, b"not-installed" | b"config-files") => Ok(false),
            (0, state) if !state.is_empty() => Ok(true),
            (1, b"") if answer.stderr.starts_with(b"dpkg-query: no packages found") => Ok(false),
            _ => Err(refused()),
        };
    }
    if host.exists("/usr/bin/rpm") {
        let answer = host.run("/usr/bin/rpm", &["-q", "aegis-client"])?;
        return match (answer.code, answer.stdout.as_slice()) {
            (0, name) if name.starts_with(b"aegis-client-") => Ok(true),
            (1, b"package aegis-client is not installed\n") => Ok(false),
            _ => Err(refused()),
        };
    }
    Ok(false)
}

/// The same lock that covers a recovery, so a running recovery is never seen
/// as a guard that protects again.
fn rearmed(root: &Root, host: &mut impl Host) -> io::Result<Option<File>> {
    if root.absent(GUARD_STATE)? || root.absent(GUARD_UNIT)? {
        return Ok(None);
    }
    let lock = root.open(GUARD_LOCK)?;
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Ok(None);
    }
    if !guard_armed(&root.read(GUARD_STATE, 16384)?)? {
        return Ok(None);
    }
    let listing = host.run(
        "/usr/sbin/nft",
        &["list", "table", "inet", "aegis_device_guard"],
    )?;
    let text = String::from_utf8_lossy(&listing.stdout).into_owned();
    let blocking = listing.code == 0 && rules::drops_by_default(&text);
    let enabled = host
        .run(
            "/usr/bin/systemctl",
            &["is-enabled", "aegis-device-egress-guard.service"],
        )?
        .stdout;
    Ok((blocking && enabled == b"enabled\n").then_some(lock))
}
