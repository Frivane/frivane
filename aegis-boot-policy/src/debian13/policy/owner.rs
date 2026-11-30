//! Durable ownership, with source-known files and bounded typed recovery plans.
use super::{
    error, io, need, owned,
    store::{Stamp, Store},
    Result,
};
use crate::debian13::{archive, host, sources::digest, PROFILE};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub(super) const MANIFEST: &str = "/var/lib/aegis-install/boot-backup/manifest.json";
pub(super) const BACKUP: &str = "/var/lib/aegis-install/boot-backup";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Image {
    pub nonce: String,
    pub sha256: String,
    pub original_sha256: String,
    pub archive_projection_sha256: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Backup {
    pub path: String,
    pub sha256: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    pub stamp: Stamp,
    pub sha256: String,
    pub mode: u32,
}
impl Record {
    pub(super) fn of(proof: &super::store::Proof) -> Self {
        Self {
            stamp: proof.stamp,
            sha256: proof.hash.clone(),
            mode: proof.mode,
        }
    }
    pub(super) fn matches(&self, proof: &super::store::Proof) -> bool {
        self.stamp == proof.stamp && self.sha256 == proof.hash && self.mode == proof.mode
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub(super) enum Pending {
    Image {
        kernel: String,
        temporary: String,
        old: Record,
        new: Record,
    },
    Unlink {
        path: String,
        temporary: String,
        old: Record,
    },
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Owner {
    pub schema: String,
    pub boot_profile: String,
    pub phase: String,
    pub applied_boot_id: String,
    pub detector: serde_json::Value,
    pub before: BTreeMap<String, String>,
    pub owned: BTreeMap<String, String>,
    pub backups: BTreeMap<String, Backup>,
    pub images: BTreeMap<String, Image>,
    pub program_sha256: String,
    pub kernel: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<Pending>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removal_runtime: Option<serde_json::Value>,
    #[serde(default)]
    pub uninstall_images: BTreeMap<String, String>,
}

pub(super) fn backup_path(kernel: &str) -> Result<String> {
    crate::debian13::modules::prefix(kernel)?;
    Ok(format!("{BACKUP}/{kernel}.initrd"))
}

impl Owner {
    pub(super) fn parse(raw: &[u8]) -> Result<Self> {
        let value = io(crate::runtime::unique_owner_json(raw), "policy_owner")?;
        let owner: Self = io(serde_json::from_value(value), "policy_owner")?;
        owner.validate()?;
        Ok(owner)
    }
    pub(super) fn load(store: &Store) -> Result<Option<Self>> {
        if store.absent(MANIFEST)? {
            return Ok(None);
        }
        Ok(Some(Self::parse(
            &store.read(MANIFEST, 4 << 20, Some(0o600))?.bytes,
        )?))
    }
    pub(super) fn validate(&self) -> Result<()> {
        need(
            self.schema == "aegis_initrd_policy_owner_v1"
                && self.boot_profile == PROFILE
                && matches!(
                    self.phase.as_str(),
                    "building"
                        | "awaiting_reboot"
                        | "active"
                        | "uninstalling"
                        | "rolling_back"
                        | "removed"
                        | "rolled_back"
                )
                && crate::lexical::uuid(&self.applied_boot_id)
                && self.detector.is_object(),
            "policy_owner",
        )?;
        archive::generation(&self.program_sha256)?;
        let original = self.validate_inputs()?;
        self.validate_sources(original)?;
        self.validate_pending(original)
    }
    fn validate_inputs(&self) -> Result<&str> {
        let fixed = [
            "kernel inventory".to_owned(),
            "grub.d inventory".into(),
            "/etc/default/grub".into(),
            "/boot/grub/grub.cfg".into(),
            "/etc/fstab".into(),
            "/etc/crypttab".into(),
            format!("/boot/vmlinuz-{}", self.kernel),
            format!("/boot/initrd.img-{}", self.kernel),
        ];
        need(
            fixed.iter().all(|path| self.before.contains_key(path)) && self.before.len() <= 72,
            "policy_owner",
        )?;
        for (path, hash) in &self.before {
            need(
                fixed.contains(path)
                    || path
                        .strip_prefix("/etc/default/grub.d/")
                        .is_some_and(|leaf| {
                            !leaf.is_empty() && !leaf.contains('/') && !matches!(leaf, "." | "..")
                        }),
                "policy_owner",
            )?;
            if hash != "absent" {
                archive::generation(hash)?;
            }
        }
        let original = self
            .before
            .get(&format!("/boot/initrd.img-{}", self.kernel))
            .ok_or_else(|| error("policy_owner"))?;
        archive::generation(original)?;
        for key in [
            "kernel inventory".to_owned(),
            "grub.d inventory".into(),
            "/boot/grub/grub.cfg".into(),
            format!("/boot/vmlinuz-{}", self.kernel),
        ] {
            archive::generation(self.before.get(&key).ok_or_else(|| error("policy_owner"))?)?;
        }
        Ok(original)
    }
    fn validate_sources(&self, original: &str) -> Result<()> {
        crate::debian13::modules::prefix(&self.kernel)?;
        need(
            self.owned == owned::hashes(&self.program_sha256)?
                && self.backups.len() <= 1
                && self.images.len() <= 1,
            "policy_owner",
        )?;
        for (kernel, record) in &self.backups {
            need(
                kernel == &self.kernel && record.path == backup_path(kernel)?,
                "policy_owner",
            )?;
            archive::generation(&record.sha256)?;
            need(record.sha256 == original, "policy_owner")?;
        }
        for (kernel, image) in &self.images {
            need(
                kernel == &self.kernel
                    && self
                        .backups
                        .get(kernel)
                        .is_some_and(|backup| backup.sha256 == image.original_sha256),
                "policy_owner",
            )?;
            archive::generation(&image.nonce)?;
            archive::generation(&image.sha256)?;
            need(
                image.archive_projection_sha256 == image.sha256,
                "policy_owner",
            )?;
        }
        need(
            self.uninstall_images.len() <= 1
                && self
                    .uninstall_images
                    .iter()
                    .all(|(kernel, hash)| kernel == &self.kernel && hash == original),
            "policy_owner",
        )?;
        if matches!(self.phase.as_str(), "awaiting_reboot" | "active") {
            need(
                self.images.len() == 1 && self.backups.len() == 1 && self.pending.is_none(),
                "policy_owner",
            )?;
        }
        Ok(())
    }
    fn validate_pending(&self, original: &str) -> Result<()> {
        if let Some(pending) = &self.pending {
            let (temporary, records) = match pending {
                Pending::Image {
                    kernel,
                    temporary,
                    old,
                    new,
                } => {
                    need(
                        matches!(
                            self.phase.as_str(),
                            "building" | "uninstalling" | "rolling_back"
                        ) && kernel == &self.kernel
                            && temporary.len() == "/boot/.aegis-d13-image-".len() + 64
                            && temporary.starts_with("/boot/.aegis-d13-image-"),
                        "policy_owner",
                    )?;
                    let image = self
                        .images
                        .get(kernel)
                        .ok_or_else(|| error("policy_owner"))?;
                    need(
                        old.stamp != new.stamp
                            && old.mode == 0o644
                            && new.mode == 0o644
                            && (old.sha256 == original || old.sha256 == image.sha256)
                            && new.sha256.as_str()
                                == if self.phase == "building" {
                                    image.sha256.as_str()
                                } else {
                                    original
                                },
                        "policy_owner",
                    )?;
                    (temporary, vec![old, new])
                }
                Pending::Unlink {
                    path,
                    temporary,
                    old,
                } => {
                    let prefix = format!(
                        "{}/.d13-unlink-",
                        path.rsplit_once('/')
                            .ok_or_else(|| error("policy_owner"))?
                            .0
                    );
                    need(
                        matches!(self.phase.as_str(), "uninstalling" | "rolling_back")
                            && owned::PATHS.contains(&path.as_str())
                            && temporary.starts_with(&prefix)
                            && temporary.len() == prefix.len() + 64
                            && self.owned.get(path) == Some(&old.sha256)
                            && old.mode == owned::mode(path)?,
                        "policy_owner",
                    )?;
                    (temporary, vec![old])
                }
            };
            archive::generation(
                temporary
                    .rsplit('-')
                    .next()
                    .ok_or_else(|| error("policy_owner"))?,
            )?;
            for record in records {
                archive::generation(&record.sha256)?;
                need(
                    record.stamp.inode > 0 && matches!(record.mode, 0o600 | 0o644 | 0o755),
                    "policy_owner",
                )?;
            }
        }
        Ok(())
    }
    pub(super) fn save(
        &self,
        store: &Store,
        authority: &impl super::authority::Check,
    ) -> Result<()> {
        self.validate()?;
        let previous = if store.absent(MANIFEST)? {
            None
        } else {
            Some(store.read(MANIFEST, 4 << 20, Some(0o600))?)
        };
        let raw = io(serde_json::to_vec(self), "policy_encoding")?;
        store.atomic(
            MANIFEST,
            &raw,
            0o600,
            previous.as_ref().map(|proof| proof.hash.as_str()),
            authority,
        )
    }
    pub(super) fn create(
        program: &[u8],
        kernel: &str,
        before: BTreeMap<String, String>,
    ) -> Result<Self> {
        let program_sha256 = digest(program);
        Ok(Self {
            schema: "aegis_initrd_policy_owner_v1".into(),
            boot_profile: PROFILE.into(),
            phase: "building".into(),
            applied_boot_id: host::boot_id()?,
            detector: serde_json::json!({"class":"local_provable","profile":PROFILE}),
            before,
            owned: owned::hashes(&program_sha256)?,
            backups: BTreeMap::new(),
            images: BTreeMap::new(),
            program_sha256,
            kernel: kernel.into(),
            pending: None,
            removal_runtime: None,
            uninstall_images: BTreeMap::new(),
        })
    }
}

pub(crate) fn identity(
    value: &serde_json::Value,
) -> std::io::Result<(String, BTreeMap<String, String>)> {
    crate::need(std::env::consts::ARCH == "x86_64")?;
    let owner: Owner = serde_json::from_value(value.clone()).map_err(|_| crate::refused())?;
    owner.validate().map_err(|_| crate::refused())?;
    let binding = digest(&serde_json::to_vec(&(
        "aegis_boot_policy_runtime_owner_v1",
        &value["boot_profile"],
        owner.applied_boot_id,
        &owner.owned,
        &owner.before,
        &owner.backups,
        &owner.images,
    ))?);
    Ok((binding, owner.owned))
}

pub(crate) fn completed(root: &crate::files::Root, raw: &[u8]) -> std::io::Result<()> {
    let owner = Owner::parse(raw).map_err(|_| crate::refused())?;
    crate::need(
        matches!(owner.phase.as_str(), "removed" | "rolled_back") && owner.pending.is_none(),
    )?;
    for path in owned::PATHS {
        crate::need(root.absent(path)?)?;
    }
    crate::need(root.absent(owned::DIRECTORY)?)?;
    let path = format!("/boot/initrd.img-{}", owner.kernel);
    let original = owner.before.get(&path).ok_or_else(crate::refused)?;
    let image = root.read_mode(&path, 128 << 20, 0o644)?;
    crate::need(digest(&image) == *original)?;
    Ok(())
}
