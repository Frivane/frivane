//! Closed argument grammar of `aegis-client capture-helper`.
//!
//! `serve --worker-user <account> [--ifname <name>] [--exclude-v6 <addr>]...`
//! The account is a system user name; literal IPv6 relay excludes are
//! rendered by the installer from the trusted configuration, never from the
//! worker.

use crate::wire::{valid_pinned, IfName};
use crate::{DEFAULT_IFNAME, MAX_PINNED};
use std::ffi::OsString;
use std::net::Ipv6Addr;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServeArgs {
    pub worker_user: String,
    pub ifname: IfName,
    pub excludes: Vec<Ipv6Addr>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HelperCommand {
    Serve(ServeArgs),
}

pub(crate) fn valid_user(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 32
        && name != "root"
        && (bytes[0].is_ascii_lowercase() || bytes[0] == b'_')
        && bytes[1..].iter().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
        })
}

pub fn parse(args: &[OsString]) -> Result<HelperCommand, String> {
    let mut words = Vec::with_capacity(args.len());
    for arg in args {
        words.push(
            arg.to_str()
                .ok_or_else(|| "capture-helper arguments must be UTF-8".to_owned())?,
        );
    }
    let Some((&"serve", rest)) = words.split_first() else {
        return Err("usage: capture-helper serve --worker-user <account> [--ifname <name>] [--exclude-v6 <address>]...".to_owned());
    };
    let mut worker_user = None;
    let mut ifname = None;
    let mut excludes: Vec<Ipv6Addr> = Vec::new();
    let mut index = 0;
    while index < rest.len() {
        let flag = rest[index];
        let value = *rest
            .get(index + 1)
            .ok_or_else(|| format!("capture-helper {flag} requires a value"))?;
        match flag {
            "--worker-user" if worker_user.is_none() => {
                if !valid_user(value) {
                    return Err("capture-helper worker account refused".to_owned());
                }
                worker_user = Some(value.to_owned());
            }
            "--ifname" if ifname.is_none() => {
                ifname = Some(
                    IfName::new(value)
                        .map_err(|_| "capture-helper interface name refused".to_owned())?,
                );
            }
            "--exclude-v6" => {
                let address: Ipv6Addr = value
                    .parse()
                    .map_err(|_| "capture-helper exclude is not an IPv6 address".to_owned())?;
                if !valid_pinned(&address) {
                    return Err("capture-helper exclude address refused".to_owned());
                }
                if !excludes.contains(&address) {
                    excludes.push(address);
                }
                if excludes.len() > MAX_PINNED {
                    return Err("capture-helper accepts at most eight IPv6 excludes".to_owned());
                }
            }
            _ => return Err(format!("capture-helper argument refused: {flag}")),
        }
        index += 2;
    }
    let worker_user =
        worker_user.ok_or_else(|| "capture-helper serve requires --worker-user".to_owned())?;
    let ifname = match ifname {
        Some(name) => name,
        None => IfName::new(DEFAULT_IFNAME).map_err(|error| error.to_string())?,
    };
    Ok(HelperCommand::Serve(ServeArgs {
        worker_user,
        ifname,
        excludes,
    }))
}
