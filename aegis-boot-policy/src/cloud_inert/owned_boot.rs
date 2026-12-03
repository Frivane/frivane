//! Join point for the trusted closed whole-image caller. This command never
//! substitutes for that caller: product admission must execute the complete
//! archive/provenance/parent verifier first, and may not import a saved result.
//! Independently bind its result to the fixed owner/current image and marker.
use super::{boot, collect, digest, host_boot, need, Result};
use crate::debian13::reader::Reader;
use serde::{Deserialize, Serialize};

const OWNER: &str = "/var/lib/aegis-install/boot-backup/manifest.json";
const PROFILE: &str = "initramfs-tools-0.142ubuntu25.8-amd64-local-v1";

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Binding {
    pub image_profile_verified: bool,
    pub boot_identity_verified: bool,
    pub boot_profile: String,
    pub kernel: String,
    pub initrd_sha256: String,
    pub build_nonce: String,
    pub cloud_closure_sha256: String,
    pub archive_projection_sha256: String,
    pub public_source_sha256: String,
    pub checked_policy_files: usize,
}

#[derive(Serialize)]
pub(super) struct Bound {
    pub schema: &'static str,
    pub binding: Binding,
    pub comparison: host_boot::Verified,
    pub whole_image_caller_required: bool,
}

impl Binding {
    fn validate(&self, running: &str) -> Result<()> {
        need(
            self.image_profile_verified
                && self.boot_identity_verified
                && self.boot_profile == PROFILE
                && self.kernel == running
                && !self.kernel.is_empty()
                && self.kernel.len() <= 128
                && self
                    .kernel
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.+-".contains(&b))
                && (1..=100000).contains(&self.checked_policy_files)
                && [
                    &self.initrd_sha256,
                    &self.build_nonce,
                    &self.cloud_closure_sha256,
                    &self.archive_projection_sha256,
                    &self.public_source_sha256,
                ]
                .iter()
                .all(|v| boot::hex(v)),
            "owned_boot_binding",
        )
    }
}

fn owner(reader: &mut Reader, binding: &Binding, running: &str, boot_id: &str) -> Result<String> {
    binding.validate(running)?;
    let raw = reader
        .read(OWNER, 1 << 20, 0o600)
        .map_err(|_| "owned_boot_read")?;
    let owner: serde_json::Value = super::decode(&raw)?;
    let previous = owner["applied_boot_id"]
        .as_str()
        .ok_or("owned_boot_owner")?;
    need(
        owner["schema"] == "aegis_initrd_policy_owner_v1"
            && owner["boot_profile"] == PROFILE
            && matches!(owner["phase"].as_str(), Some("active" | "awaiting_reboot"))
            && (owner.get("deny_reason").is_none() || owner["deny_reason"].is_null())
            && crate::lexical::uuid(previous)
            && crate::lexical::uuid(boot_id)
            && previous != boot_id
            && owner["images"][running]["nonce"] == binding.build_nonce
            && owner["images"][running]["sha256"] == binding.initrd_sha256,
        "owned_boot_owner",
    )?;
    let files = owner["owned"].as_object().ok_or("owned_boot_owner")?;
    need(!files.is_empty() && files.len() <= 128, "owned_boot_owner")?;
    // Existing caller verifies these hashes against the current source recipe;
    // retain the same files here through the marker/PID1 comparison as well.
    for (path, hash) in files {
        let hash = hash.as_str().ok_or("owned_boot_owner")?;
        need(boot::hex(hash), "owned_boot_owner")?;
        let raw = reader
            .read_any_mode(path, crate::profile::limit(path))
            .map_err(|_| "owned_boot_read")?
            .0;
        need(digest(&raw) == hash, "owned_boot_source")?;
    }
    let image = format!("/boot/initrd.img-{running}");
    let bytes = reader
        .read_any_mode(&image, 256 << 20)
        .map_err(|_| "owned_boot_read")?
        .0;
    need(digest(&bytes) == binding.initrd_sha256, "owned_boot_image")?;
    reader.revalidate().map_err(|_| "owned_boot_changed")?;
    Ok(previous.into())
}

pub(super) fn bind(binding: Binding) -> Result<Bound> {
    let raw = collect::proc_read("/proc/sys/kernel/osrelease", 129)?;
    let running = std::str::from_utf8(&raw)
        .map_err(|_| "owned_boot_kernel")?
        .strip_suffix('\n')
        .ok_or("owned_boot_kernel")?;
    let boot_id = host_boot::current_boot()?;
    let mut reader = Reader::boot().map_err(|_| "owned_boot_read")?;
    let previous = owner(&mut reader, &binding, running, &boot_id)?;
    let mut comparison = host_boot::verify(
        &binding.build_nonce,
        &binding.cloud_closure_sha256,
        &previous,
    )?;
    need(comparison.boot_id == boot_id, "owned_boot_changed")?;
    reader.revalidate().map_err(|_| "owned_boot_changed")?;
    need(host_boot::current_boot()? == boot_id, "owned_boot_changed")?;
    // This is a recurring comparison joined inside the whole-image caller,
    // never standalone image authentication or permission to admit a host.
    comparison.receipt.evidence.recurring_barrier = true;
    Ok(Bound {
        schema: "aegis_cloud_inert_owned_boot_v1",
        binding,
        comparison,
        whole_image_caller_required: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::{fs, path::Path};
    const PREVIOUS: &str = "11111111-1111-4111-8111-111111111111";
    const CURRENT: &str = "22222222-2222-4222-8222-222222222222";
    fn put(root: &Path, name: &str, bytes: &[u8], mode: u32) {
        let path = root.join(name.trim_start_matches('/'));
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        if path.exists() {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }
    #[test]
    fn caller_bindings_cannot_replace_owner_image_changed_boot_or_source_custody() {
        let temp = tempfile::tempdir().unwrap();
        let binding = Binding {
            image_profile_verified: true,
            boot_identity_verified: true,
            boot_profile: PROFILE.into(),
            kernel: "fixture".into(),
            initrd_sha256: digest(b"image"),
            build_nonce: "a".repeat(64),
            cloud_closure_sha256: "b".repeat(64),
            archive_projection_sha256: "c".repeat(64),
            public_source_sha256: "d".repeat(64),
            checked_policy_files: 10,
        };
        let original = serde_json::json!({"schema":"aegis_initrd_policy_owner_v1", "boot_profile":PROFILE,
            "phase":"awaiting_reboot", "applied_boot_id":PREVIOUS,
            "owned": {"/usr/lib/aegis/initrd-policy/helper":digest(b"source")},
            "images":{"fixture":{"sha256":binding.initrd_sha256,"nonce":binding.build_nonce}}});
        put(
            temp.path(),
            "/usr/lib/aegis/initrd-policy/helper",
            b"source",
            0o500,
        );
        put(temp.path(), "/boot/initrd.img-fixture", b"image", 0o600);
        put(
            temp.path(),
            OWNER,
            &serde_json::to_vec(&original).unwrap(),
            0o600,
        );
        assert_eq!(
            owner(
                &mut Reader::fixture(temp.path()),
                &binding,
                "fixture",
                CURRENT
            )
            .unwrap(),
            PREVIOUS
        );
        for field in 0..10 {
            let mut changed = binding.clone();
            match field {
                0 => changed.image_profile_verified = false,
                1 => changed.boot_identity_verified = false,
                2 => changed.boot_profile = "foreign".into(),
                3 => changed.kernel = "../image".into(),
                4 => changed.initrd_sha256 = "f".repeat(64),
                5 => changed.build_nonce = "f".repeat(64),
                6 => changed.cloud_closure_sha256.clear(),
                7 => changed.public_source_sha256.clear(),
                8 => changed.archive_projection_sha256.clear(),
                _ => changed.checked_policy_files = 0,
            }
            assert!(owner(
                &mut Reader::fixture(temp.path()),
                &changed,
                "fixture",
                CURRENT
            )
            .is_err());
        }
        assert!(owner(
            &mut Reader::fixture(temp.path()),
            &binding,
            "other",
            CURRENT
        )
        .is_err());
        assert!(owner(
            &mut Reader::fixture(temp.path()),
            &binding,
            "fixture",
            PREVIOUS
        )
        .is_err());
        for (key, value) in [
            ("phase", "removed"),
            ("boot_profile", "foreign"),
            ("deny_reason", "held"),
            ("applied_boot_id", CURRENT),
        ] {
            let mut changed = original.clone();
            changed[key] = value.into();
            put(
                temp.path(),
                OWNER,
                &serde_json::to_vec(&changed).unwrap(),
                0o600,
            );
            assert!(owner(
                &mut Reader::fixture(temp.path()),
                &binding,
                "fixture",
                CURRENT
            )
            .is_err());
        }
        put(
            temp.path(),
            OWNER,
            &serde_json::to_vec(&original).unwrap(),
            0o600,
        );
        let mut reader = Reader::fixture(temp.path());
        owner(&mut reader, &binding, "fixture", CURRENT).unwrap();
        put(temp.path(), "/boot/initrd.img-fixture", b"changed", 0o600);
        assert!(reader.revalidate().is_err());
        assert!(owner(
            &mut Reader::fixture(temp.path()),
            &binding,
            "fixture",
            CURRENT
        )
        .is_err());
        put(temp.path(), "/boot/initrd.img-fixture", b"image", 0o600);
        put(
            temp.path(),
            "/usr/lib/aegis/initrd-policy/helper",
            b"changed",
            0o500,
        );
        assert!(owner(
            &mut Reader::fixture(temp.path()),
            &binding,
            "fixture",
            CURRENT
        )
        .is_err());
    }
}
