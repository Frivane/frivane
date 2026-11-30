//! Rendered systemd text for the F20 owner and worker.
//!
//! The templates are the shipped `packaging/systemd` files, embedded at build
//! time, so every installer (source tree, release bundle, package resume)
//! renders from the client binary it is installing. The owner's
//! `--exclude-v6` pins are exactly [`literal_ipv6_excludes`] of the configured
//! relay and MASQUE endpoints: the same function produces the worker's
//! required pins, so a grant never lacks one the worker needs.

use crate::cli::valid_user;
use crate::wire::valid_pinned;
use crate::MAX_PINNED;
use std::fmt;
use std::net::{Ipv6Addr, SocketAddr};

pub const OWNER_TEMPLATE: &str =
    include_str!("../../packaging/systemd/aegis-client-capture.service");
pub const WORKER_TEMPLATE: &str =
    include_str!("../../packaging/systemd/aegis-client-privsep-worker.conf");
const OWNER_IFNAME: &str = "--ifname aegis-tun0\n";
const MAX_PATH: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnitError {
    WorkerUser,
    Path,
    Excludes,
    Template,
}

impl fmt::Display for UnitError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::WorkerUser => "F20 worker account refused",
            Self::Path => "F20 unit path refused",
            Self::Excludes => "F20 IPv6 relay excludes refused",
            Self::Template => "F20 unit template changed",
        })
    }
}

impl std::error::Error for UnitError {}

/// The routable literal IPv6 addresses among relay/MASQUE endpoint strings,
/// in first-seen order without duplicates. Names are never resolved;
/// loopback and IPv4-mapped literals need no pin (local table, mapped pin).
pub fn literal_ipv6_excludes<'a>(endpoints: impl IntoIterator<Item = &'a str>) -> Vec<Ipv6Addr> {
    let mut out = Vec::new();
    for endpoint in endpoints {
        if let Ok(SocketAddr::V6(address)) = endpoint.trim().parse::<SocketAddr>() {
            let ip = *address.ip();
            if valid_pinned(&ip) && !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    out
}

#[derive(Clone, Copy, Debug)]
pub struct UnitInputs<'a> {
    pub client_bin: &'a str,
    pub worker_user: &'a str,
    pub state_dir: &'a str,
    pub events_dir: &'a str,
    pub excludes: &'a [Ipv6Addr],
}

/// An absolute path systemd reads verbatim: no whitespace, quoting,
/// specifiers, control characters or dot components.
fn plain_path(path: &str) -> bool {
    path.len() <= MAX_PATH
        && path.starts_with('/')
        && path.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'_' | b'-' | b'+')
        })
        && !path
            .split('/')
            .any(|component| matches!(component, "." | ".."))
}

fn validate(inputs: &UnitInputs<'_>) -> Result<(), UnitError> {
    if !valid_user(inputs.worker_user) {
        return Err(UnitError::WorkerUser);
    }
    if ![inputs.client_bin, inputs.state_dir, inputs.events_dir]
        .iter()
        .all(|path| plain_path(path))
    {
        return Err(UnitError::Path);
    }
    if inputs.excludes.len() > MAX_PINNED
        || inputs.excludes.iter().enumerate().any(|(index, address)| {
            !valid_pinned(address) || inputs.excludes[..index].contains(address)
        })
    {
        return Err(UnitError::Excludes);
    }
    Ok(())
}

fn finish(text: String) -> Result<String, UnitError> {
    if text.contains("__AEGIS_") {
        Err(UnitError::Template)
    } else {
        Ok(text)
    }
}

pub fn render_owner_unit(inputs: &UnitInputs<'_>) -> Result<String, UnitError> {
    validate(inputs)?;
    if OWNER_TEMPLATE.matches(OWNER_IFNAME).count() != 1 {
        return Err(UnitError::Template);
    }
    let mut pins = String::from("--ifname aegis-tun0");
    for address in inputs.excludes {
        pins.push_str(" --exclude-v6 ");
        pins.push_str(&address.to_string());
    }
    pins.push('\n');
    finish(
        OWNER_TEMPLATE
            .replacen(OWNER_IFNAME, &pins, 1)
            .replace("__AEGIS_CLIENT_BIN__", inputs.client_bin)
            .replace("__AEGIS_CAPTURE_WORKER_USER__", inputs.worker_user)
            .replace("__AEGIS_CAPTURE_WORKER_GROUP__", inputs.worker_user),
    )
}

pub fn render_worker_dropin(inputs: &UnitInputs<'_>) -> Result<String, UnitError> {
    validate(inputs)?;
    finish(
        WORKER_TEMPLATE
            .replace("__AEGIS_CAPTURE_WORKER_USER__", inputs.worker_user)
            .replace("__AEGIS_CAPTURE_WORKER_GROUP__", inputs.worker_user)
            .replace("__AEGIS_CLIENT_STATE_DIR__", inputs.state_dir)
            .replace("__AEGIS_CLIENT_EVENTS_DIR__", inputs.events_dir),
    )
}
