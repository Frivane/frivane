//! A late-gate marker is boot-bound data, never a self-authenticating grant.
//! Host admission still needs the independently verified whole image/owner.
use super::{need, Receipt};
use serde::{Deserialize, Serialize};

#[cfg(target_os = "linux")]
pub(super) const MARKER: &str = "/run/aegis-cloud-inert-boot.json";

pub(super) fn hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Marker {
    pub schema: String,
    pub boot_id: String,
    pub image_nonce: String,
    pub closure_sha256: String,
    pub observation: Receipt,
}

impl Marker {
    pub fn new(
        boot_id: &str,
        nonce: &str,
        closure: &str,
        observation: Receipt,
    ) -> std::result::Result<Self, &'static str> {
        need(
            crate::lexical::uuid(boot_id) && hex(nonce) && hex(closure),
            "boot_identity",
        )?;
        super::need(
            observation.evidence.schema == super::SCHEMA
                && super::PACKAGES
                    .iter()
                    .all(|name| observation.evidence.package_states.contains_key(*name))
                && observation.evidence.package_states.len() == 2
                && observation.evidence.package_states.values().all(|state| {
                    state == "absent_record"
                        || ["unknown", "install", "deinstall", "purge"]
                            .iter()
                            .any(|want| state == &format!("{want} ok not-installed"))
                })
                && observation.evidence.closed_units.is_empty()
                && [
                    "/var/lib/cloud",
                    "/run/cloud-init",
                    "/var/log/cloud-init.log",
                    "/var/log/cloud-init-output.log",
                    "/usr/lib/cloud-init",
                    "/usr/local/lib/cloud-init",
                ]
                .iter()
                .all(|path| {
                    observation
                        .evidence
                        .absent_paths
                        .iter()
                        .any(|name| name == path)
                })
                && observation
                    .evidence
                    .fragments
                    .values()
                    .chain(observation.evidence.configuration.values())
                    .all(|value| hex(value))
                && ((observation.evidence.reason == "structurally_absent")
                    == (observation.evidence.fragments.is_empty()
                        && observation.evidence.configuration.is_empty()
                        && observation.evidence.blocked_dependency_roots.is_empty())),
            "boot_observation_structure",
        )?;
        need(
            observation.proven_inert
                && observation.evidence.stage == "mounted_root"
                && observation.evidence.rechecked
                && !observation.evidence.recurring_barrier
                && hex(&observation.evidence.graph_sha256)
                && hex(&observation.evidence.generation_sha256)
                && observation.evidence.source_sha256 == super::source_digest()
                && matches!(
                    observation.evidence.reason.as_str(),
                    "structurally_inert" | "structurally_absent"
                ),
            "boot_observation",
        )?;
        Ok(Self {
            schema: "aegis_cloud_inert_boot_v1".into(),
            boot_id: boot_id.into(),
            image_nonce: nonce.into(),
            closure_sha256: closure.into(),
            observation,
        })
    }

    /// Validate against facts supplied by the verified image owner. This function
    /// does not obtain those facts from the marker or set recurring_barrier=true.
    pub fn validate(
        &self,
        boot: &str,
        previous: &str,
        nonce: &str,
        closure: &str,
    ) -> std::result::Result<(), &'static str> {
        need(
            self.schema == "aegis_cloud_inert_boot_v1"
                && crate::lexical::uuid(previous)
                && boot != previous
                && self.boot_id == boot
                && self.image_nonce == nonce
                && self.closure_sha256 == closure,
            "boot_binding",
        )?;
        Self::new(boot, nonce, closure, self.observation.clone()).map(|_| ())
    }
}

#[cfg(target_os = "linux")]
pub(super) fn publish(marker: &Marker) -> super::Result<()> {
    use std::io::Write;
    use std::os::fd::{AsRawFd, FromRawFd};
    let mut reader = crate::debian13::reader::Reader::boot().map_err(|_| "boot_marker_path")?;
    // Hold /run and require the fixed marker path to be absent. create_new
    // repeats no-clobber atomically; symlinks are never followed.
    need(
        reader
            .names("/run")
            .map_err(|_| "boot_marker_path")?
            .is_some(),
        "boot_marker_path",
    )?;
    need(
        reader.absent(MARKER).map_err(|_| "boot_marker_path")?,
        "boot_marker_exists",
    )?;
    reader.revalidate().map_err(|_| "boot_marker_path")?;
    let raw = serde_json::to_vec(marker).map_err(|_| "boot_marker_encoding")?;
    let root = crate::files::Root::system().map_err(|_| "boot_marker_path")?;
    let (parent, leaf) = root.parent(MARKER).map_err(|_| "boot_marker_path")?;
    let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
    need(
        unsafe { libc::fstatfs(parent.as_raw_fd(), &mut fs) } == 0 && fs.f_type == 0x01021994,
        "boot_marker_tmpfs",
    )?;
    let leaf = std::ffi::CString::new(leaf).map_err(|_| "boot_marker_path")?;
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            leaf.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    need(fd >= 0, "boot_marker_write")?;
    let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
    // A partial write is a permanent refusal on this boot. Never delete or
    // overwrite a competing/stale marker to manufacture success.
    file.write_all(&raw)
        .and_then(|_| file.sync_all())
        .map_err(|_| "boot_marker_write")?;
    parent.sync_all().map_err(|_| "boot_marker_write")?;
    let mut after = crate::debian13::reader::Reader::boot().map_err(|_| "boot_marker_path")?;
    need(
        after
            .read(MARKER, 1 << 20, 0o600)
            .map_err(|_| "boot_marker_write")?
            == raw,
        "boot_marker_changed",
    )?;
    let (named, _) = root.parent(MARKER).map_err(|_| "boot_marker_path")?;
    need(
        crate::files::identity(&named.metadata().map_err(|_| "boot_marker_path")?)
            == crate::files::identity(&parent.metadata().map_err(|_| "boot_marker_path")?),
        "boot_marker_path",
    )?;
    after.revalidate().map_err(|_| "boot_marker_changed")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cloud_inert::Evidence;
    fn observation() -> Receipt {
        let mut evidence = Evidence::new("mounted_root");
        evidence.rechecked = true;
        evidence.graph_sha256 = "a".repeat(64);
        evidence.generation_sha256 = "b".repeat(64);
        evidence.reason = "structurally_inert".into();
        evidence.configuration.insert(
            "/etc/cloud/cloud.cfg.d/90-installer-network.cfg".into(),
            "a".repeat(64),
        );
        evidence.package_states = super::super::PACKAGES
            .iter()
            .map(|name| (name.to_string(), "absent_record".to_owned()))
            .collect();
        evidence.absent_paths = [
            "/var/lib/cloud",
            "/run/cloud-init",
            "/var/log/cloud-init.log",
            "/var/log/cloud-init-output.log",
            "/usr/lib/cloud-init",
            "/usr/local/lib/cloud-init",
        ]
        .map(String::from)
        .to_vec();
        Receipt {
            proven_inert: true,
            evidence,
        }
    }
    #[test]
    fn markers_require_structural_negative_facts_not_just_success_flags() {
        let boot = "22222222-2222-4222-8222-222222222222";
        for kind in 0..6 {
            let mut value = observation();
            match kind {
                0 => value.evidence.package_states.clear(),
                1 => {
                    value
                        .evidence
                        .package_states
                        .insert("cloud-init".into(), "deinstall ok config-files".into());
                }
                2 => value.evidence.absent_paths.clear(),
                3 => value.evidence.schema = "other".into(),
                4 => {
                    value.evidence.fragments.insert(
                        "/etc/systemd/system/cloud-init.service".into(),
                        "bad".into(),
                    );
                }
                _ => {
                    value.evidence.reason = "structurally_absent".into();
                    value.evidence.configuration.insert(
                        "/etc/cloud/cloud.cfg.d/90-installer-network.cfg".into(),
                        "a".repeat(64),
                    );
                }
            }
            assert!(Marker::new(boot, &"c".repeat(64), &"d".repeat(64), value).is_err());
        }
    }
    #[test]
    fn changed_boot_requires_a_new_marker_and_exact_owner_bindings() {
        let previous = "11111111-1111-4111-8111-111111111111";
        let current = "22222222-2222-4222-8222-222222222222";
        let next = "33333333-3333-4333-8333-333333333333";
        let nonce = "c".repeat(64);
        let closure = "d".repeat(64);
        let marker = Marker::new(current, &nonce, &closure, observation()).unwrap();
        assert!(marker.validate(current, previous, &nonce, &closure).is_ok());
        for (boot, old, image, elf) in [
            (current, current, nonce.as_str(), closure.as_str()),
            (next, current, nonce.as_str(), closure.as_str()),
            (current, previous, closure.as_str(), closure.as_str()),
            (current, previous, nonce.as_str(), nonce.as_str()),
        ] {
            assert!(marker.validate(boot, old, image, elf).is_err());
        }
        let repeated = Marker::new(next, &nonce, &closure, observation()).unwrap();
        assert!(repeated.validate(next, current, &nonce, &closure).is_ok());
        let mut wrong = observation();
        wrong.proven_inert = false;
        assert!(Marker::new(current, &nonce, &closure, wrong).is_err());
        let mut wrong = observation();
        wrong.evidence.recurring_barrier = true;
        assert!(Marker::new(current, &nonce, &closure, wrong).is_err());
        let mut wrong = observation();
        wrong.evidence.stage = "host".into();
        assert!(Marker::new(current, &nonce, &closure, wrong).is_err());
        let mut value = serde_json::to_value(marker).unwrap();
        value["grant"] = true.into();
        assert!(serde_json::from_value::<Marker>(value).is_err());
    }
}
