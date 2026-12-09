//! Is there any packet filter in this kernel? Asked before apt, on a server
//! without the nft command. The kernel answers for every owner of a ruleset:
//! a tool that is not installed proves nothing. Read only.
use anyhow::{bail, ensure, Result};
use std::{fs, io, path::Path};

pub(super) const SCHEMA: &str = "aegis.own-server.host-firewall.v1";

#[cfg(any(target_os = "linux", test))]
const SUBSYSTEM_NFTABLES: u16 = 10;
#[cfg(any(target_os = "linux", test))]
const NEW_TABLE: u16 = SUBSYSTEM_NFTABLES << 8;
#[cfg(target_os = "linux")]
const GET_TABLE: u16 = NEW_TABLE | 1;
#[cfg(any(target_os = "linux", test))]
const HEADER: usize = 16;
#[cfg(any(target_os = "linux", test))]
const ERROR: u16 = 2;
#[cfg(any(target_os = "linux", test))]
const DONE: u16 = 3;
#[cfg(any(target_os = "linux", test))]
const MULTIPART: u16 = 0x2;
#[cfg(any(target_os = "linux", test))]
const INTERRUPTED: u16 = 0x10;

pub(super) fn run() -> Result<serde_json::Value> {
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "host firewall probe requires root"
    );
    let native = native_tables()?;
    let legacy = legacy_tables(Path::new("/proc"), Path::new("/lib/modules"))?;
    Ok(
        serde_json::json!({"schema": SCHEMA, "native_tables": native,
        "legacy_tables": legacy, "empty": native == 0 && legacy == 0}),
    )
}

#[cfg(any(target_os = "linux", test))]
fn word(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

#[cfg(any(target_os = "linux", test))]
fn half(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

/// One datagram of the dump: tables in it, and whether the dump ended.
/// Every byte is accounted for; anything but whole tables and one clean end
/// is refused.
#[cfg(any(target_os = "linux", test))]
fn tables_in(datagram: &[u8], sequence: u32) -> Result<(usize, bool)> {
    let (mut rest, mut tables) = (datagram, 0);
    ensure!(!rest.is_empty(), "empty netlink answer");
    while !rest.is_empty() {
        let (Some(length), Some(kind), Some(flags), Some(answer)) =
            (word(rest, 0), half(rest, 4), half(rest, 6), word(rest, 8))
        else {
            bail!("short netlink header")
        };
        let length = length as usize;
        ensure!(
            length >= HEADER + 4 && length <= rest.len() && answer == sequence,
            "netlink answer does not belong to this dump"
        );
        ensure!(
            flags & MULTIPART != 0 && flags & INTERRUPTED == 0,
            "ruleset changed during the dump"
        );
        let body = &rest[HEADER..length];
        let next = rest.get(length.div_ceil(4) * 4..).unwrap_or_default();
        match kind {
            NEW_TABLE => tables += 1,
            DONE => {
                ensure!(
                    word(body, 0) == Some(0) && next.is_empty(),
                    "nftables dump failed"
                );
                return Ok((tables, true));
            }
            ERROR => bail!("kernel refused the nftables dump"),
            _ => bail!("unexpected netlink answer"),
        }
        rest = next;
    }
    Ok((tables, false))
}

#[cfg(target_os = "linux")]
fn native_tables() -> Result<usize> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    const SEQUENCE: u32 = 0x4145_4749;
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_NETFILTER,
        )
    };
    ensure!(raw >= 0, io::Error::last_os_error());
    let socket = unsafe { OwnedFd::from_raw_fd(raw) };
    let limit = libc::timeval {
        tv_sec: 5,
        tv_usec: 0,
    };
    let set = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            std::ptr::from_ref(&limit).cast(),
            size_of::<libc::timeval>() as libc::socklen_t,
        )
    };
    ensure!(set == 0, io::Error::last_os_error());
    // nlmsghdr (length, type, request|dump, sequence, port) and nfgenmsg.
    let mut request = Vec::with_capacity(HEADER + 4);
    request.extend_from_slice(&((HEADER + 4) as u32).to_ne_bytes());
    request.extend_from_slice(&GET_TABLE.to_ne_bytes());
    request.extend_from_slice(&0x0301_u16.to_ne_bytes());
    request.extend_from_slice(&SEQUENCE.to_ne_bytes());
    request.extend_from_slice(&[0; 8]);
    let sent = unsafe {
        libc::send(
            socket.as_raw_fd(),
            request.as_ptr().cast(),
            request.len(),
            0,
        )
    };
    ensure!(sent == request.len() as isize, io::Error::last_os_error());
    let mut buffer = vec![0u8; 256 * 1024];
    let mut tables = 0;
    for _ in 0..1024 {
        let mut from: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        let mut size = size_of::<libc::sockaddr_nl>() as libc::socklen_t;
        let got = unsafe {
            libc::recvfrom(
                socket.as_raw_fd(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                libc::MSG_TRUNC,
                std::ptr::from_mut(&mut from).cast(),
                &mut size,
            )
        };
        ensure!(got > 0, io::Error::last_os_error());
        ensure!(got as usize <= buffer.len(), "netlink answer truncated");
        ensure!(
            size as usize == size_of::<libc::sockaddr_nl>() && from.nl_pid == 0,
            "netlink answer is not from the kernel"
        );
        let (found, done) = tables_in(&buffer[..got as usize], SEQUENCE)?;
        tables += found;
        if done {
            return Ok(tables);
        }
    }
    bail!("nftables dump did not end")
}

#[cfg(not(target_os = "linux"))]
fn native_tables() -> Result<usize> {
    bail!("host firewall probe is Linux only")
}

/// Tables of the legacy xtables and ebtables modules. An absent names file
/// means the module is not loaded; an unreadable one proves nothing. ebtables
/// has no names file: its tables are modules, loaded or built into the kernel.
fn legacy_tables(proc: &Path, modules: &Path) -> Result<usize> {
    let read = |path: &Path| match fs::read_to_string(path) {
        Ok(text) => Ok(text),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        Err(error) => Err(error),
    };
    let mut found = 0;
    for name in ["ip_tables_names", "ip6_tables_names", "arp_tables_names"] {
        found += read(&proc.join("net").join(name))?
            .split_whitespace()
            .count();
    }
    let release = fs::read_to_string(proc.join("sys/kernel/osrelease"))?;
    let release = release.trim();
    ensure!(
        !release.is_empty() && !release.contains('/') && !release.starts_with('.'),
        "kernel release unreadable"
    );
    let loaded = fs::read_to_string(proc.join("modules"))?;
    let builtin = fs::read_to_string(modules.join(release).join("modules.builtin"))?;
    ensure!(!builtin.trim().is_empty(), "built-in module list is empty");
    let names = loaded
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .chain(builtin.lines().filter_map(|line| {
            let file = line.trim().rsplit('/').next()?;
            file.split(".ko").next()
        }));
    found += names
        .filter(|name| name.replace('-', "_").starts_with("ebtable_"))
        .count();
    Ok(found)
}

#[cfg(test)]
mod tests;
