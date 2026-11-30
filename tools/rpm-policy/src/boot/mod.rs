//! Профиль локальной загрузки: неизвестный образ не разрешается по одному 057.
#[cfg(target_os = "linux")]
mod baseline;
#[cfg(target_os = "linux")]
mod bls;
pub mod cpio;
#[cfg(target_os = "linux")]
mod curate;
#[cfg(target_os = "linux")]
mod fault;
#[cfg(target_os = "linux")]
mod fsops;
#[cfg(target_os = "linux")]
mod host;
#[cfg(target_os = "linux")]
mod journal;
#[cfg(target_os = "linux")]
mod marker;
#[cfg(target_os = "linux")]
mod module_index;
#[cfg(target_os = "linux")]
mod module_meta;
#[cfg(target_os = "linux")]
pub mod native;
#[cfg(target_os = "linux")]
mod native_util;
pub mod pack;
#[cfg(target_os = "linux")]
mod recipe_config;
#[cfg(target_os = "linux")]
mod recipe_paths;
use crate::{package::VerifiedPackage, sha256, Error, Result};
use std::collections::BTreeSet;

pub const PROFILE: &str = "rhel-dracut-rpm-v1";
pub const ALMA_PRIMARY: &str = "bf18ac2876178908d6e71267d36cb86cb86b3716";
pub const DROP_IN: &str="hostonly=\"yes\"\nhostonly_cmdline=\"no\"\nomit_dracutmodules+=\" network network-manager network-legacy kernel-network-modules qemu-net nfs iscsi nbd cifs ssh-client \"\n";
const MODULES: &[&str] = &[
    "bash",
    "systemd",
    "systemd-initrd",
    "dracut-systemd",
    "nss-softokn",
    "i18n",
    "kernel-modules",
    "kernel-modules-extra",
    "kernel-network-modules",
    "crypt",
    "dm",
    "lvm",
    "mdraid",
    "multipath",
    "qemu",
    "qemu-net",
    "resume",
    "rootfs-block",
    "udev-rules",
    "usrmount",
    "base",
    "fs-lib",
    "shutdown",
    "terminfo",
    "dmraid",
    "btrfs",
    "prefixdevname",
    "fips",
];

#[derive(Debug, Clone)]
pub struct HostFacts {
    pub os_id: String,
    pub version_id: String,
    pub arch: String,
    pub kernel: String,
    pub cmdline: String,
    pub root_fstype: String,
    pub root_source: String,
    pub cloud_indicators: Vec<String>,
    pub active_cloud_units: Vec<String>,
    pub boot_id: String,
}

#[derive(Debug)]
pub struct Plan {
    kernel: String,
    original_sha256: String,
    original_boot_id: String,
}
impl Plan {
    pub fn drop_in(&self) -> &'static str {
        DROP_IN
    }
    pub fn kernel(&self) -> &str {
        &self.kernel
    }
    pub fn original_sha256(&self) -> &str {
        &self.original_sha256
    }
    /// Только сопоставление доверенных наблюдений. Факт выбранного образа читает адаптер загрузки.
    pub fn check_boot_observation(
        &self,
        boot_id: &str,
        kernel: &str,
        bytes: &[u8],
        proof: &ArchiveProof,
    ) -> Result<()> {
        if boot_id == self.original_boot_id
            || !uuid(boot_id)
            || kernel != self.kernel
            || sha256(bytes) != proof.sha256()
        {
            return Err(Error::Boot);
        }
        Ok(())
    }
}

fn uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

fn root_argument(value: &str) -> bool {
    if let Some(value) = value.strip_prefix("UUID=") {
        uuid(value)
    } else {
        value.starts_with("/dev/mapper/")
            && value.len() < 128
            && value
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"/-_.".contains(&c))
    }
}

fn cmdline_value(key: &str, value: &str) -> bool {
    match key {
        "root" => root_argument(value),
        "ro" | "rw" | "quiet" | "rhgb" | "no_timer_check" => value.is_empty(),
        "BOOT_IMAGE" => value.starts_with("(hd") || value.starts_with("/vmlinuz-"),
        "rd.lvm.lv" => {
            !value.is_empty()
                && value
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"/_.-".contains(&c))
        }
        "console" => matches!(value, "tty0" | "ttyS0" | "ttyS0,115200" | "ttyS0,115200n8"),
        "biosdevname" | "net.ifnames" => value == "0",
        "rd.shell" => value == "0",
        "rd.emergency" => value == "reboot",
        "aegis.nonce" => value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()),
        "crashkernel" => value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b":,-".contains(&c)),
        "selinux" | "enforcing" => value == "1",
        _ => false,
    }
}

pub fn local_cmdline(cmdline: &str) -> Result<()> {
    if cmdline.len() > 8192 || cmdline.contains(['\n', '\r', '\0']) {
        return Err(Error::Boot);
    }
    let mut seen = BTreeSet::new();
    let mut consoles = BTreeSet::new();
    for token in cmdline.split_whitespace() {
        let (key, value) = token.split_once('=').unwrap_or((token, ""));
        if !cmdline_value(key, value) {
            return Err(Error::Boot);
        }
        if key == "console" {
            let device = value.split(',').next().ok_or(Error::Boot)?;
            if !consoles.insert(device) || consoles.len() > 2 {
                return Err(Error::Boot);
            }
        } else if !seen.insert(key) {
            return Err(Error::Boot);
        }
    }
    if !seen.contains("root") || (seen.contains("ro") && seen.contains("rw")) {
        return Err(Error::Boot);
    }
    Ok(())
}

pub fn plan(
    host: &HostFacts,
    original: &[u8],
    dracut: &VerifiedPackage,
    reviewed_dracut_sha256: &str,
) -> Result<Plan> {
    if host.os_id != "almalinux"
        || host.version_id != "9.8"
        || host.arch != "x86_64"
        || !matches!(host.root_fstype.as_str(), "xfs" | "ext4")
        || !host.root_source.starts_with("/dev/")
        || host.root_source == "/dev/nfs"
        || !host.cloud_indicators.is_empty()
        || !host.active_cloud_units.is_empty()
        || !uuid(&host.boot_id)
        || host.kernel.is_empty()
        || host.kernel.len() > 128
        || !host
            .kernel
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-+".contains(&c))
        || dracut.identity().name != "dracut"
        || dracut.identity().version != "057"
        || dracut.identity().arch != "x86_64"
        || dracut.signer() != ALMA_PRIMARY
        || dracut.artifact_sha256() != reviewed_dracut_sha256
    {
        return Err(Error::Boot);
    }
    local_cmdline(&host.cmdline)?;
    if original.is_empty() || original.len() > 128 << 20 {
        return Err(Error::Limit);
    }
    Ok(Plan {
        kernel: host.kernel.clone(),
        original_sha256: sha256(original),
        original_boot_id: host.boot_id.clone(),
    })
}

mod archive;
pub(crate) use archive::entry_rejections;
pub use archive::{verify_archive, ArchiveProof};
