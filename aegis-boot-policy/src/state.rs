use crate::{files::Root, guard, need, refused};
use serde::Deserialize;
use std::io;

pub(crate) const GUARD: &str = "/var/lib/aegis-install/client/device-guard.conf";
pub(crate) const MANIFEST: &str = "/var/lib/aegis-install/boot-backup/manifest.json";
pub(crate) const AUTO_GLOBS: &[&str] = &[
    "auto-guardian-install-passive-*.json",
    "auto-terminal-registration-pending-*.json",
];
pub(crate) const AUTO_PATHS: &[&str] = &[
    "/var/lib/aegis-auto/control",
    "/var/lib/aegis-auto/fresh-passive-abort-current.json",
    "/var/lib/aegis-install/auto-client",
    "/var/lib/aegis-install/client/auto-guardian-install.json",
    "/var/lib/aegis-install/client/auto-guardian-policy.json",
    "/var/lib/aegis-install/client/auto-guard-first-arm.json",
    "/var/lib/aegis-install/client/auto-stop-intent.json",
    "/var/lib/aegis-install/client/auto-stage-owner.json",
    "/var/lib/aegis-install/client/auto-device-guard-stage.json",
    "/var/lib/aegis-install/client/auto-watchdog-pending.json",
    "/var/lib/aegis-install/client/auto-guard-rotation-intent.json",
    "/var/lib/aegis-install/client/auto-guard-rotation-denied.json",
    "/var/lib/aegis-install/client/auto-guard-rotation-actor-intent.json",
    "/var/lib/aegis-install/client/auto-guard-rotation-retired.json",
    "/var/lib/aegis-install/client/auto-guard-rotation-assessment.conf",
    "/var/lib/aegis-install/client/auto-guard-rotation-state-handoff.json",
    "/var/lib/aegis-install/client/auto-capture-relay-install.json",
    "/var/lib/aegis-install/client/auto-terminal-configure-intent.json",
    "/var/lib/aegis-install/client/auto-terminal-configured.json",
    "/var/lib/aegis-install/client/terminal-migrations",
    "/etc/aegis-auto-terminal-source.json",
    "/etc/aegis-auto-terminal-store.json",
    "/usr/lib/systemd/system-shutdown/aegis-auto-terminal-hook",
    "/etc/systemd/system/NetworkManager.service.d/31-aegis-auto-terminal-transition.conf",
    "/etc/systemd/system/systemd-networkd.service.d/31-aegis-auto-terminal-transition.conf",
    "/etc/systemd/system/networking.service.d/31-aegis-auto-terminal-transition.conf",
    "/etc/systemd/system/aegis-auto-guardian.service.d/31-aegis-auto-terminal-transition.conf",
    "/var/lib/aegis-auto-uninstall",
];
pub(crate) const CLASSIC_FILES: &[&str] = &[
    "/usr/lib/aegis/initrd-policy/aegis_initrd_policy.py",
    "/usr/lib/aegis/initrd-policy/aegis_initrd_classic.py",
    "/usr/lib/aegis/initrd-policy/aegis_auto_foreign_policy.py",
    "/usr/lib/aegis/initrd-policy/aegis_auto_ufw_pins.json",
    "/etc/initramfs-tools/hooks/zz-aegis-classic-network-policy",
    "/var/lib/aegis-install/initrd-classic-source.json",
    "/etc/kernel/postinst.d/zy-aegis-initrd-assess",
    "/etc/kernel/postinst.d/00-aegis-initrd-space",
];

pub(crate) const CLASSIC_NATIVE_FILES: &[&str] = &[
    "/usr/lib/aegis/initrd-policy/aegis-debian13",
    "/usr/lib/aegis/initrd-policy/aegis_initrd_policy.py",
    "/usr/lib/aegis/initrd-policy/aegis_initrd_classic.py",
    "/usr/lib/aegis/initrd-policy/aegis_initrd_classic_editions.json",
    "/usr/lib/aegis/initrd-policy/aegis_auto_foreign_policy.py",
    "/usr/lib/aegis/initrd-policy/aegis_auto_ufw_pins.json",
    "/etc/initramfs-tools/hooks/zz-aegis-classic-network-policy",
    "/var/lib/aegis-install/initrd-classic-source.json",
    "/etc/kernel/postinst.d/zy-aegis-initrd-assess",
    "/etc/kernel/postinst.d/00-aegis-initrd-space",
];

#[derive(Deserialize)]
struct Manifest {
    schema: String,
    boot_profile: Option<String>,
    phase: String,
}

fn completed(root: &Root) -> io::Result<Vec<u8>> {
    let raw = root.read(MANIFEST, 4 << 20)?;
    let value: Manifest = serde_json::from_slice(&raw).map_err(|_| refused())?;
    let files = crate::profile::completed_files(value.boot_profile.as_deref())?;
    if value.boot_profile.as_deref() == Some(crate::debian13::PROFILE) {
        crate::debian13::policy::completed(root, &raw)?;
    }
    need(
        value.schema == "aegis_initrd_policy_owner_v1"
            && matches!(value.phase.as_str(), "removed" | "rolled_back"),
    )?;
    for path in files {
        need(root.absent(path)?)?;
    }
    Ok(raw)
}

#[derive(Debug, PartialEq)]
pub(crate) struct Snapshot {
    pub(crate) guard: Vec<u8>,
    split: Option<Vec<u8>>,
    completed: Option<Vec<u8>>,
}

pub(crate) fn snapshot(root: &Root) -> io::Result<Snapshot> {
    let guard = root.read(GUARD, 16384)?;
    let completed = if guard::parse(&guard)? {
        None
    } else {
        Some(completed(root)?)
    };
    let split_path = format!("{GUARD}.auto-lease-split");
    let split = if root.absent(&split_path)? {
        None
    } else {
        let raw = root.read(&split_path, 64)?;
        need(raw == b"capture-recovery-in-progress-v1\n")?;
        Some(raw)
    };
    auto_clear(root)?;
    Ok(Snapshot {
        guard,
        split,
        completed,
    })
}

pub(crate) fn auto_clear(root: &Root) -> io::Result<()> {
    for path in AUTO_PATHS {
        need(root.absent(path)?)?;
    }
    for name in root.names("/var/lib/aegis-install/client")? {
        need(!AUTO_GLOBS.iter().any(|pattern| {
            let prefix = pattern
                .strip_suffix("*.json")
                .expect("literal authority glob");
            name.starts_with(prefix) && name.ends_with(".json")
        }))?;
    }
    Ok(())
}
