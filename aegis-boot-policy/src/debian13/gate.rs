//! Родитель init вызывает только эти две проверки. Ошибка остаётся в hold родителя.
use super::archive::{self, ImageIdentity};
use super::error::{need, refuse, Result};
use super::{host, process, publisher, reader::Reader, sources::digest};

pub(crate) fn cmdline() -> Result<()> {
    super::cmdline::verify(&host::proc_read("/proc/cmdline", 8192)?)
}

pub(crate) fn early() -> Result<()> {
    cmdline()?;
    process::quiet_network()
}

fn mounted_root(raw: &[u8]) -> Result<()> {
    let text = std::str::from_utf8(raw).map_err(|_| refuse("root_mount_unproved"))?;
    let mut found = false;
    for line in text.lines() {
        let (left, right) = line
            .split_once(" - ")
            .ok_or_else(|| refuse("root_mount_unproved"))?;
        let fields: Vec<_> = left.split_ascii_whitespace().collect();
        let filesystem: Vec<_> = right.split_ascii_whitespace().collect();
        need(
            fields.len() >= 6 && filesystem.len() >= 3,
            "root_mount_unproved",
        )?;
        if fields[4] != "/root" {
            continue;
        }
        need(
            !found
                && matches!(
                    filesystem[0],
                    "ext2" | "ext3" | "ext4" | "xfs" | "btrfs" | "f2fs"
                )
                && filesystem[1].starts_with("/dev/")
                && !fields[2].starts_with("0:"),
            "root_mount_unproved",
        )?;
        found = true;
    }
    need(found, "root_mount_unproved")
}

pub(crate) fn late(nonce: &str) -> Result<()> {
    archive::generation(nonce)?;
    cmdline()?;
    let namespaces = process::namespace()?;
    process::quiet_network()?;
    mounted_root(&host::proc_read("/proc/self/mountinfo", 4 << 20)?)?;
    let mut reader = Reader::boot()?;
    let raw = reader.read(&format!("/{}", archive::IDENTITY), 65536, 0o644)?;
    let identity: ImageIdentity =
        serde_json::from_slice(&raw).map_err(|_| refuse("archive_identity"))?;
    need(
        identity.schema == host::PROTOCOL
            && identity.profile == super::PROFILE
            && identity.generation == nonce
            && identity.kernel == host::kernel()?
            && identity.publisher_release_sha256 == publisher::catalog().release_sha256
            && identity.publisher_security_release_sha256
                == publisher::catalog().security_release_sha256
            && identity.publisher_editions_sha256 == publisher::catalog().editions_sha256,
        "archive_identity",
    )?;
    let program = reader.read(&format!("/{}", archive::GATE), 32 << 20, 0o755)?;
    need(digest(&program) == identity.gate_sha256, "archive_identity")?;
    let mut installed = host::Host::open("/root", identity.gate_sha256)?;
    installed.cloud_absent()?;
    installed.init_target()?;
    installed.framework()?;
    installed.kernel_sources()?;
    let continuation = super::policy::boot_check(&mut installed, nonce)?;
    installed.finish()?;
    reader.revalidate()?;
    process::revalidate_namespace(&namespaces)?;
    // Незавершённая фаза своего владельца продолжает загрузку без маркера:
    // verify --boot отказывает. Нарушенная тишина сети по-прежнему удерживает.
    process::quiet_network()?;
    if continuation == super::policy::BootContinuation::Publish {
        super::policy::publish_boot_identity(nonce)?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "tests/gate_tests.rs"]
mod tests;
