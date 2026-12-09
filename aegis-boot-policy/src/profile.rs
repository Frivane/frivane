//! Closed policy footprints. A legacy dracut owner omitted boot_profile.
use crate::{need, refused, runtime::elf::Abi, state};
use serde_json::Value;
use std::io;

pub(crate) const DRACUT_FILES: &[&str] = &[
    "/usr/lib/aegis/initrd-policy/aegis_initrd_policy.py",
    "/usr/lib/aegis/initrd-policy/aegis_initrd_classic.py",
    "/usr/lib/aegis/initrd-policy/aegis_initrd_classic_editions.json",
    "/usr/lib/aegis/initrd-policy/aegis_auto_foreign_policy.py",
    "/usr/lib/aegis/initrd-policy/aegis_auto_ufw_pins.json",
    "/etc/dracut.conf.d/99-aegis-no-initrd-network.conf",
    "/usr/lib/dracut/modules.d/99aegis-initrd-gate/module-setup.sh",
    "/usr/lib/dracut/modules.d/99aegis-initrd-gate/aegis-initrd-id.service",
    "/usr/lib/dracut/modules.d/99aegis-initrd-gate/initrd-cloud-check.sh",
    "/usr/lib/dracut/modules.d/99aegis-initrd-gate/switch-root-target.conf",
    "/usr/lib/dracut/modules.d/99aegis-initrd-gate/switch-root-service.conf",
    "/etc/kernel/postinst.d/zy-aegis-initrd-assess",
    "/etc/kernel/postinst.d/00-aegis-initrd-space",
];

pub(crate) fn files(value: &Value) -> io::Result<&'static [&'static str]> {
    match value.get("boot_profile") {
        Some(Value::String(profile)) if profile == crate::debian13::PROFILE => {
            Ok(crate::debian13::policy::PATHS)
        }
        None => Ok(DRACUT_FILES),
        Some(Value::String(profile)) if profile == "dracut-110-deb-local-v1" => Ok(DRACUT_FILES),
        Some(Value::String(profile)) => {
            need(
                profile
                    == match Abi::host()? {
                        Abi::LinuxGnuAarch64 => "initramfs-tools-0.142ubuntu25.8-arm64-local-v1",
                        Abi::LinuxGnuX86_64 => "initramfs-tools-0.142ubuntu25.8-amd64-local-v1",
                    },
            )?;
            if value["owned"]
                .get(crate::debian13::policy::PROGRAM)
                .is_some()
            {
                Ok(state::CLASSIC_NATIVE_FILES)
            } else {
                Ok(state::CLASSIC_FILES)
            }
        }
        _ => Err(refused()),
    }
}

pub(crate) fn mode(files: &[&str], path: &str) -> u32 {
    if files == DRACUT_FILES {
        if path.ends_with("/module-setup.sh") || path.starts_with("/etc/kernel/postinst.d/") {
            0o755
        } else {
            0o644
        }
    } else if path.ends_with("/initrd-classic-source.json") {
        0o600
    } else {
        0o755
    }
}

pub(crate) fn completed_files(profile: Option<&str>) -> io::Result<&'static [&'static str]> {
    match profile {
        Some(crate::debian13::PROFILE) => Ok(crate::debian13::policy::PATHS),
        None | Some("dracut-110-deb-local-v1") => Ok(DRACUT_FILES),
        Some(
            "initramfs-tools-0.142ubuntu25.8-arm64-local-v1"
            | "initramfs-tools-0.142ubuntu25.8-amd64-local-v1",
        ) => Ok(state::CLASSIC_NATIVE_FILES),
        _ => Err(refused()),
    }
}

pub(crate) fn limit(path: &str) -> u64 {
    if path == crate::debian13::policy::PROGRAM {
        32 << 20
    } else {
        4 << 20
    }
}
