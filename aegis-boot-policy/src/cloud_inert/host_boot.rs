//! Consume a fixed boot marker only against a caller's independently verified
//! whole-image identity. The marker never supplies its own expected bindings.
use super::{boot, collect, need, Receipt, Result};
use crate::debian13::{process, reader::Reader};
use serde::Serialize;
use std::os::fd::AsRawFd;

#[derive(Serialize)]
pub(super) struct Verified {
    pub schema: &'static str,
    pub boot_id: String,
    pub image_nonce: String,
    pub closure_sha256: String,
    pub receipt: Receipt,
    pub whole_image_verified: bool,
    pub host_admission: bool,
}

pub(super) fn current_boot() -> Result<String> {
    let raw = collect::proc_read("/proc/sys/kernel/random/boot_id", 37)?;
    let value = std::str::from_utf8(&raw).map_err(|_| "boot_identity")?;
    let value = value.strip_suffix('\n').ok_or("boot_identity")?;
    need(crate::lexical::uuid(value), "boot_identity")?;
    Ok(value.into())
}

pub(super) fn verify(nonce: &str, closure: &str, previous: &str) -> Result<Verified> {
    need(
        boot::hex(nonce) && boot::hex(closure) && crate::lexical::uuid(previous),
        "boot_binding",
    )?;
    let namespace = process::namespace().map_err(|_| "host_boot_namespace")?;
    let boot = current_boot()?;
    let mut reader = Reader::boot().map_err(|_| "host_boot_read")?;
    let raw = reader
        .read(boot::MARKER, 1 << 20, 0o600)
        .map_err(|_| "host_boot_read")?;
    let file = reader
        .checked_file(boot::MARKER, 0o600)
        .map_err(|_| "host_boot_read")?;
    let mut filesystem: libc::statfs = unsafe { std::mem::zeroed() };
    need(
        unsafe { libc::fstatfs(file.as_raw_fd(), &mut filesystem) } == 0
            && filesystem.f_type == 0x01021994,
        "host_boot_tmpfs",
    )?;
    let marker: boot::Marker = super::decode(&raw)?;
    marker.validate(&boot, previous, nonce, closure)?;
    let receipt = super::inspect_host();
    same_observation(&marker.observation, &receipt)?;
    // Repeat the effective manager and disk proof after the marker comparison.
    let repeated = super::inspect_host();
    need(receipt == repeated, "host_boot_changed")?;
    reader.revalidate().map_err(|_| "host_boot_changed")?;
    process::revalidate_namespace(&namespace).map_err(|_| "host_boot_namespace")?;
    need(current_boot()? == boot, "boot_identity")?;
    // Supplied expected values are compared, not authenticated here. Only a
    // future independently verified whole-image caller may grant admission.
    Ok(Verified {
        schema: "aegis_cloud_inert_host_boot_v1",
        boot_id: boot,
        image_nonce: nonce.into(),
        closure_sha256: closure.into(),
        receipt,
        whole_image_verified: false,
        host_admission: false,
    })
}

fn same_observation(mounted: &Receipt, host: &Receipt) -> Result<()> {
    need(
        host.proven_inert
            && host.evidence.rechecked
            && !host.evidence.recurring_barrier
            && host.evidence.stage == "host"
            && host.evidence.schema == super::SCHEMA
            && host.evidence.source_sha256 == mounted.evidence.source_sha256
            && host.evidence.package_states == mounted.evidence.package_states
            && host.evidence.fragments == mounted.evidence.fragments
            && host.evidence.configuration == mounted.evidence.configuration
            && host.evidence.absent_paths == mounted.evidence.absent_paths
            && host.evidence.blocked_dependency_roots == mounted.evidence.blocked_dependency_roots
            && host.evidence.reason == mounted.evidence.reason,
        "host_boot_observation",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn current_host_proof_must_match_boot_disk_facts() {
        let mut mounted = Receipt {
            proven_inert: true,
            evidence: super::super::Evidence::new("mounted_root"),
        };
        mounted.evidence.rechecked = true;
        let mut host = mounted.clone();
        host.evidence.stage = "host".into();
        assert!(same_observation(&mounted, &host).is_ok());
        for kind in 0..7 {
            let mut changed = host.clone();
            match kind {
                0 => changed.proven_inert = false,
                1 => changed.evidence.rechecked = false,
                2 => changed.evidence.recurring_barrier = true,
                3 => {
                    changed
                        .evidence
                        .fragments
                        .insert("changed".into(), "a".repeat(64));
                }
                4 => {
                    changed
                        .evidence
                        .configuration
                        .insert("changed".into(), "a".repeat(64));
                }
                5 => changed.evidence.absent_paths.push("changed".into()),
                _ => {
                    changed
                        .evidence
                        .package_states
                        .insert("cloud-init".into(), "present".into());
                }
            }
            assert!(same_observation(&mounted, &changed).is_err());
        }
    }
}
