//! Закрытая грамматика загрузки локального корня. Значения в квитанцию не попадают.
use super::error::{need, Result};

const NETWORK: &[&str] = &[
    "ip",
    "ip6",
    "nfsroot",
    "BOOTIF",
    "BOOTIF_DEFAULT",
    "vlan",
    "rd.neednet",
    "rd.iscsi.initiator",
    "ISCSI_AUTO",
    "ISCSI_INITIATOR",
    "iscsi",
    "fetch",
    "url",
    "overlayroot",
    "overlayroot_cfgdisk",
    "netroot",
    "rd.znet",
    "ifname",
    "bond",
    "bridge",
    "rd.peerdns",
    "rd.server",
    "netconsole",
    "modules_load",
    "rd.modules_load",
    "rd.driver.pre",
    "rd.driver.post",
    "kgdboe",
];
const ESCAPE: &[&str] = &[
    "break", "debug", "rd.break", "rd.shell", "rd.debug", "rdinit", "init",
];
const ENVIRONMENT: &[&str] = &[
    "GLIBC_TUNABLES",
    "GCONV_PATH",
    "LOCPATH",
    "NLSPATH",
    "BASH_ENV",
    "ENV",
    "CDPATH",
    "GLOBIGNORE",
    "SHELLOPTS",
    "BASHOPTS",
];
const ASSIGNMENTS: &[&str] = &[
    "root",
    "rootfstype",
    "rootflags",
    "rootdelay",
    "rootwait",
    "resume",
    "resume_offset",
    "console",
    "consoleblank",
    "earlyprintk",
    "BOOT_IMAGE",
    "loglevel",
    "panic",
    "initramfs.runsize",
    "initramfs.clear",
    "systemd.gpt_auto",
    "systemd.log_level",
    "udev.log_level",
    "fsck.mode",
    "fsck.repair",
];
const FLAGS: &[&str] = &[
    "ro",
    "rw",
    "quiet",
    "noresume",
    "fastboot",
    "forcefsck",
    "fsckfix",
    "rootwait",
    "nomodeset",
    "noapic",
    "nolapic",
    "nosmp",
    "no_timer_check",
    "amd_iommu=on",
];

fn device(value: &str) -> bool {
    if let Some(value) = value
        .strip_prefix("UUID=")
        .or_else(|| value.strip_prefix("PARTUUID="))
    {
        return !value.is_empty()
            && value.len() <= 128
            && value.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-');
    }
    value.starts_with("/dev/")
        && value.len() > 5
        && value.len() <= 256
        && !value.contains("..")
        && value[5..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-/.:+".contains(&b))
        && !value.starts_with("/dev/nfs")
        && !value.starts_with("/dev/nbd")
        && !value.starts_with("/dev/rbd")
}

pub fn verify(raw: &[u8]) -> Result<()> {
    need(
        raw.len() <= 8192
            && raw
                .iter()
                .all(|b| b.is_ascii_graphic() || b.is_ascii_whitespace()),
        "boot_cmdline",
    )?;
    let text = std::str::from_utf8(raw).map_err(|_| super::error::refuse("boot_cmdline"))?;
    let mut roots = 0;
    for token in text.split_ascii_whitespace() {
        let (key, value) = token
            .split_once('=')
            .map_or((token, None), |(key, value)| (key, Some(value)));
        need(
            !NETWORK.contains(&key)
                && !ESCAPE.contains(&key)
                && !ENVIRONMENT.contains(&key)
                && !key.starts_with("LD_")
                && !key.starts_with("BASH_FUNC_"),
            "boot_cmdline",
        )?;
        if let Some(value) = value {
            need(
                ASSIGNMENTS.contains(&key)
                    && !value.is_empty()
                    && !value.bytes().any(|b| b";`$\\\"'{}()".contains(&b)),
                "boot_cmdline",
            )?;
            if key == "root" {
                roots += 1;
                need(device(value), "boot_cmdline")?;
            }
            if key == "rootfstype" {
                need(
                    ["ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs"].contains(&value),
                    "boot_cmdline",
                )?;
            }
            if key == "rootflags" {
                need(
                    !value.contains("addr")
                        && !value.contains("server")
                        && !value.contains("user")
                        && !value.contains("password")
                        && !value.contains(':'),
                    "boot_cmdline",
                )?;
            }
            if key == "consoleblank" {
                need(
                    value.len() <= 6 && value.bytes().all(|b| b.is_ascii_digit()),
                    "boot_cmdline",
                )?;
            }
            if key == "earlyprintk" {
                need(
                    ["ttyS", "serial", "vga"]
                        .iter()
                        .any(|start| value.starts_with(start))
                        && value
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b','),
                    "boot_cmdline",
                )?;
            }
            if key == "resume" {
                need(device(value), "boot_cmdline")?;
            }
        } else {
            need(FLAGS.contains(&token), "boot_cmdline")?;
        }
    }
    need(roots == 1, "boot_cmdline")
}

#[cfg(test)]
#[path = "tests/cmdline_tests.rs"]
mod tests;
