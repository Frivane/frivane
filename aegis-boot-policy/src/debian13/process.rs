//! PID1 и облачные процессы: без сохранения аргументов, адресов и имён машины.
use super::error::{need, refuse, Result};
use super::host::Host;
use super::sources::digest;
use std::fs::File;
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;

pub(crate) fn namespace() -> Result<Vec<File>> {
    let mut held = Vec::new();
    for kind in ["pid", "mnt", "net", "user"] {
        let ours =
            File::open(format!("/proc/self/ns/{kind}")).map_err(|_| refuse("pid1_unproved"))?;
        let init = File::open(format!("/proc/1/ns/{kind}")).map_err(|_| refuse("pid1_unproved"))?;
        let (left, right) = (
            ours.metadata().map_err(|_| refuse("pid1_unproved"))?,
            init.metadata().map_err(|_| refuse("pid1_unproved"))?,
        );
        let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
        need(
            unsafe { libc::fstatfs(ours.as_raw_fd(), &mut fs) } == 0
                && fs.f_type == 0x6e736673
                && left.ino() == right.ino()
                && left.dev() == right.dev(),
            "pid1_unproved",
        )?;
        held.push(ours);
        held.push(init);
    }
    Ok(held)
}

pub(crate) fn revalidate_namespace(held: &[File]) -> Result<()> {
    let now = namespace()?;
    need(now.len() == held.len(), "pid1_unproved")?;
    for (before, after) in held.iter().zip(&now) {
        let left = before.metadata().map_err(|_| refuse("pid1_unproved"))?;
        let right = after.metadata().map_err(|_| refuse("pid1_unproved"))?;
        need(
            left.dev() == right.dev() && left.ino() == right.ino(),
            "pid1_unproved",
        )?;
    }
    Ok(())
}

fn cloud_processes() -> Result<()> {
    let entries = std::fs::read_dir("/proc").map_err(|_| refuse("pid1_unproved"))?;
    let mut count = 0;
    for entry in entries {
        let entry = entry.map_err(|_| refuse("pid1_unproved"))?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            return Err(refuse("pid1_unproved"));
        };
        if !name.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        count += 1;
        need(count <= 32768, "pid1_unproved")?;
        let mut file =
            File::open(entry.path().join("cmdline")).map_err(|_| refuse("pid1_unproved"))?;
        let mut bytes = Vec::new();
        file.by_ref()
            .take(65537)
            .read_to_end(&mut bytes)
            .map_err(|_| refuse("pid1_unproved"))?;
        need(bytes.len() <= 65536, "pid1_unproved")?;
        for marker in [
            b"cloud-init".as_slice(),
            b"cloudinit",
            b"ds-identify",
            b"hook-hotplug",
        ] {
            need(
                !bytes.windows(marker.len()).any(|part| part == marker),
                "cloud_init_present",
            )?;
        }
    }
    Ok(())
}

pub(crate) fn manager(host: &mut Host) -> Result<()> {
    let expected = host.source("/usr/lib/systemd/systemd")?;
    let mut file = File::open("/proc/1/exe").map_err(|_| refuse("pid1_unproved"))?;
    let mut bytes = Vec::new();
    file.by_ref()
        .take(32 << 20)
        .read_to_end(&mut bytes)
        .map_err(|_| refuse("pid1_unproved"))?;
    need(digest(&bytes) == digest(&expected), "pid1_unproved")?;
    for command in ["list-units", "list-unit-files"] {
        let args = [
            command,
            "--all",
            "--no-legend",
            "--plain",
            "--no-pager",
            "--no-ask-password",
        ];
        let raw = super::tool::run(host, "systemctl", &args, &[], 1 << 20)?;
        manager_inventory(&raw)?;
    }
    cloud_processes()
}

pub(crate) fn quiet_network() -> Result<()> {
    let mut first: *mut libc::ifaddrs = std::ptr::null_mut();
    need(
        unsafe { libc::getifaddrs(&mut first) } == 0,
        "early_network_unproved",
    )?;
    struct Addresses(*mut libc::ifaddrs);
    impl Drop for Addresses {
        fn drop(&mut self) {
            unsafe { libc::freeifaddrs(self.0) };
        }
    }
    let _held = Addresses(first);
    let mut next = first;
    let mut count = 0;
    while !next.is_null() {
        count += 1;
        need(count <= 1024, "early_network_unproved")?;
        let interface = unsafe { &*next };
        let loopback = interface.ifa_flags & libc::IFF_LOOPBACK as u32 != 0;
        need(
            loopback || interface.ifa_flags & libc::IFF_UP as u32 == 0,
            "early_network_unproved",
        )?;
        if !interface.ifa_addr.is_null() {
            let family = unsafe { (*interface.ifa_addr).sa_family as i32 };
            need(
                loopback || !matches!(family, libc::AF_INET | libc::AF_INET6),
                "early_network_unproved",
            )?;
        }
        next = interface.ifa_next;
    }
    Ok(())
}

// Query the complete inventory: systemctl returns 1 for an unmatched filtered
// list-unit-files query. An error or an empty inventory is never absence proof.
fn manager_inventory(raw: &[u8]) -> Result<()> {
    let text = std::str::from_utf8(raw).map_err(|_| refuse("pid1_unproved"))?;
    need(!text.trim().is_empty(), "pid1_unproved")?;
    for (index, line) in text.lines().enumerate() {
        need(index < 32768, "pid1_unproved")?;
        let unit = line
            .split_whitespace()
            .next()
            .ok_or_else(|| refuse("pid1_unproved"))?;
        need(
            unit.len() <= 256 && unit.contains('.') && !unit.contains('/'),
            "pid1_unproved",
        )?;
        let unit = unit.to_ascii_lowercase();
        need(
            !unit.contains("cloud-init")
                && !unit.contains("cloudinit")
                && !unit.starts_with("cloud-config")
                && !unit.starts_with("cloud-final")
                && !unit.contains("ds-identify")
                && !unit.contains("hook-hotplug"),
            "cloud_init_present",
        )?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "tests/process_tests.rs"]
mod tests;
