//! Source-owned files. A mutable owner record never defines their authority.
use super::{io, need, Result};
use crate::debian13::sources::digest;
use std::collections::BTreeMap;

pub(crate) const DIRECTORY: &str = "/usr/lib/aegis/initrd-policy";
pub(crate) const PROGRAM: &str = "/usr/lib/aegis/initrd-policy/aegis-debian13";
/// The program outlives its own removal here: a later release has other bytes
/// and cannot finish an inverse that it did not start.
pub(crate) const RETAINED: &str = "/var/lib/aegis-install/boot-backup/aegis-debian13";
pub(crate) const BUILD_HOOK: &str = "/etc/initramfs-tools/hooks/zz-aegis-classic-network-policy";
pub(super) const STAMP: &str = "/var/lib/aegis-install/initrd-classic-source.json";
pub(crate) const PATHS: &[&str] = &[
    "/usr/lib/aegis/initrd-policy/aegis_initrd_policy.py",
    "/usr/lib/aegis/initrd-policy/aegis_initrd_classic.py",
    "/usr/lib/aegis/initrd-policy/aegis_auto_foreign_policy.py",
    "/usr/lib/aegis/initrd-policy/aegis_auto_ufw_pins.json",
    BUILD_HOOK,
    STAMP,
    "/etc/kernel/postinst.d/zy-aegis-initrd-assess",
    "/etc/kernel/postinst.d/00-aegis-initrd-space",
    PROGRAM,
];
const BLOCK: &[u8] = b"#!/bin/sh\n# AEGIS Debian13: keep the verified image until explicit inverse.\ncase \"${1:-}\" in prereqs) exit 0;; esac\nprintf '%s\\n' 'AEGIS: rollback/uninstall the Debian 13 boot policy before kernel/initramfs updates.' >&2\nexit 78\n";
const SOURCES: [(&str, &[u8]); 4] = [
    (
        PATHS[0],
        include_bytes!("../../../../scripts/lib/aegis_initrd_policy.py"),
    ),
    (
        PATHS[1],
        include_bytes!("../../../../scripts/lib/aegis_initrd_classic.py"),
    ),
    (
        PATHS[2],
        include_bytes!("../../../../scripts/lib/aegis_auto_foreign_policy.py"),
    ),
    (
        PATHS[3],
        include_bytes!("../../../../scripts/lib/aegis_auto_ufw_pins.json"),
    ),
];

pub(super) fn metadata(program_hash: &str) -> Result<BTreeMap<String, (Vec<u8>, u32)>> {
    super::super::archive::generation(program_hash)?;
    let mut files: BTreeMap<_, _> = SOURCES
        .iter()
        .map(|(name, bytes)| (name.to_string(), (bytes.to_vec(), 0o755)))
        .collect();
    for name in [BUILD_HOOK, PATHS[6], PATHS[7]] {
        files.insert(name.into(), (BLOCK.to_vec(), 0o755));
    }
    let value = serde_json::json!({"schema":"aegis_debian13_source_v1", "profile":super::super::PROFILE,
        "program_sha256":program_hash});
    files.insert(
        STAMP.into(),
        (io(serde_json::to_vec(&value), "policy_encoding")?, 0o600),
    );
    Ok(files)
}

pub(super) fn hashes(program_hash: &str) -> Result<BTreeMap<String, String>> {
    let mut result: BTreeMap<_, _> = metadata(program_hash)?
        .into_iter()
        .map(|(name, (bytes, _))| (name, digest(&bytes)))
        .collect();
    result.insert(PROGRAM.into(), program_hash.into());
    Ok(result)
}

pub(super) fn payloads(program: &[u8]) -> Result<BTreeMap<String, (Vec<u8>, u32)>> {
    let mut result = metadata(&digest(program))?;
    result.insert(PROGRAM.into(), (program.to_vec(), 0o755));
    need(result.len() == PATHS.len(), "policy_source_set")?;
    Ok(result)
}

pub(super) fn mode(path: &str) -> Result<u32> {
    need(PATHS.contains(&path), "policy_source_set")?;
    Ok(if path == STAMP { 0o600 } else { 0o755 })
}
