use super::{cpio, local_cmdline, HostFacts, ALMA_PRIMARY, MODULES};
use crate::{
    package::{FileRecord, VerifiedPackage},
    sha256, Error, Result,
};
use std::collections::{BTreeMap, BTreeSet};

const UNITS: &[&str] = &[
    "initrd.target",
    "sysinit.target",
    "basic.target",
    "shutdown.target",
    "final.target",
    "initrd-root-fs.target",
    "initrd-root-device.target",
    "initrd-fs.target",
    "initrd-switch-root.target",
    "local-fs.target",
    "local-fs-pre.target",
    "paths.target",
    "sockets.target",
    "timers.target",
    "slices.target",
    "cryptsetup.target",
    "swap.target",
    "system.slice",
    "systemd-udevd.service",
    "systemd-udevd-control.socket",
    "systemd-udevd-kernel.socket",
    "systemd-udev-trigger.service",
    "systemd-journald.service",
    "systemd-journald.socket",
    "systemd-journald-dev-log.socket",
    "systemd-tmpfiles-setup-dev.service",
    "systemd-tmpfiles-setup.service",
    "dracut-cmdline.service",
    "dracut-pre-udev.service",
    "dracut-pre-trigger.service",
    "dracut-initqueue.service",
    "dracut-pre-mount.service",
    "dracut-mount.service",
    "dracut-pre-pivot.service",
    "dracut-shutdown.service",
    "initrd-cleanup.service",
    "initrd-parse-etc.service",
    "initrd-switch-root.service",
];

fn forbidden(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    if lower.contains("network")
        || lower.contains("cloud-init")
        || lower.contains("iscsi")
        || lower.contains("/nfs")
        || lower.contains("/nbd")
        || lower.contains("dropbear")
    {
        return true;
    }
    let leaf = path.rsplit('/').next().unwrap_or("");
    if [
        "curl", "wget", "ip", "ifup", "dhclient", "nmcli", "ssh", "sshd",
    ]
    .contains(&leaf)
    {
        return true;
    }
    if path.contains("/systemd/system/")
        && !UNITS.contains(&leaf)
        && !matches!(leaf, "system" | "default.target")
        && !leaf.ends_with(".wants")
    {
        return true;
    }
    if path.contains("/system-generators/")
        && ![
            "systemd-fstab-generator",
            "systemd-gpt-auto-generator",
            "systemd-cryptsetup-generator",
            "systemd-hibernate-resume-generator",
        ]
        .contains(&leaf)
    {
        return true;
    }
    // Хуки dracut требуют отдельной точной карты source→destination.
    path.contains("/dracut/hooks/") || path.contains(".service.d/") || path.contains(".target.d/")
}

fn canonical(path: &str) -> String {
    for (old, new) in [
        ("/lib/", "/usr/lib/"),
        ("/lib64/", "/usr/lib64/"),
        ("/bin/", "/usr/bin/"),
        ("/sbin/", "/usr/sbin/"),
    ] {
        if let Some(tail) = path.strip_prefix(old) {
            return format!("{new}{tail}");
        }
    }
    path.into()
}

fn baseline_files(baseline: &[VerifiedPackage]) -> Result<BTreeMap<&str, &FileRecord>> {
    let mut files: BTreeMap<&str, &FileRecord> = BTreeMap::new();
    for package in baseline {
        if package.signer() != ALMA_PRIMARY {
            return Err(Error::Signature);
        }
        for file in package.files() {
            if let Some(previous) = files.insert(&file.path, file) {
                if previous.sha256 != file.sha256
                    || previous.mode != file.mode
                    || previous.link != file.link
                    || previous.flags != file.flags
                    || previous.user != file.user
                    || previous.group != file.group
                {
                    return Err(Error::Ownership);
                }
            }
        }
    }
    Ok(files)
}

fn regular(
    entry: &cpio::Entry<'_>,
    files: &BTreeMap<&str, &FileRecord>,
    host: &HostFacts,
) -> Result<()> {
    if entry.mode & 0o7022 != 0 {
        return Err(Error::Boot);
    }
    if entry.path == "/usr/lib/dracut/modules.txt" {
        let text = std::str::from_utf8(entry.data).map_err(|_| Error::Boot)?;
        let set: BTreeSet<_> = text.lines().collect();
        if set.len() != text.lines().count()
            || !set.contains("base")
            || !set.contains("rootfs-block")
            || !set.contains("systemd")
            || set
                .iter()
                .any(|m| !MODULES.contains(m) || m.contains("network") || *m == "qemu-net")
        {
            return Err(Error::Boot);
        }
        return Ok(());
    }
    if entry.path == "/etc/cmdline.d/95root-dev.conf" {
        let text = std::str::from_utf8(entry.data)
            .map_err(|_| Error::Boot)?
            .trim();
        local_cmdline(text)?;
        let host_tokens: BTreeSet<_> = host.cmdline.split_whitespace().collect();
        if text.split_whitespace().any(|t| !host_tokens.contains(t)) {
            return Err(Error::Boot);
        }
        return Ok(());
    }
    let source = if entry.path == "/usr/lib/dracut-lib.sh" {
        "/usr/lib/dracut/modules.d/99base/dracut-lib.sh"
    } else {
        &entry.path
    };
    let record = files.get(source).ok_or(Error::Boot)?;
    if record.flags & 64 != 0
        || record.sha256 != sha256(entry.data)
        || record.mode != entry.mode
        || record.user != "root"
        || record.group != "root"
    {
        return Err(Error::Digest);
    }
    Ok(())
}

fn link(entry: &cpio::Entry<'_>, files: &BTreeMap<&str, &FileRecord>) -> Result<()> {
    let target = std::str::from_utf8(entry.data).map_err(|_| Error::Boot)?;
    let allowed = matches!(
        (entry.path.as_str(), target),
        ("/init", "usr/lib/systemd/systemd")
            | ("/lib", "usr/lib")
            | ("/lib64", "usr/lib64")
            | ("/bin", "usr/bin")
            | ("/sbin", "usr/sbin")
            | (
                "/etc/systemd/system/default.target",
                "/usr/lib/systemd/system/initrd.target"
            )
    );
    let packaged = files.get(entry.path.as_str()).is_some_and(|f| {
        f.mode & 0o170000 == 0o120000 && f.link == target && f.user == "root" && f.group == "root"
    });
    if entry.mode != 0o120777 || (!allowed && !packaged) {
        return Err(Error::Boot);
    }
    Ok(())
}

fn validate(
    entry: &cpio::Entry<'_>,
    files: &BTreeMap<&str, &FileRecord>,
    host: &HostFacts,
) -> Result<()> {
    if forbidden(&entry.path) {
        return Err(Error::Boot);
    }
    match entry.mode & 0o170000 {
        0o040000 => {
            if entry.mode & 0o7022 != 0
                && !(matches!(entry.path.as_str(), "/tmp" | "/var/tmp") && entry.mode == 0o041777)
            {
                return Err(Error::Boot);
            }
            Ok(())
        }
        0o020000 if cpio::device(&entry.path).is_some_and(|(_, _, mode)| entry.mode == mode) => {
            Ok(())
        }
        0o120000 => link(entry, files),
        0o100000 => regular(entry, files, host),
        _ => Err(Error::Boot),
    }
}

/// Получает уже распакованный bounded newc. Само по себе не доказывает загрузку образа.
#[derive(Debug)]
pub struct ArchiveProof {
    sha256: String,
}
impl ArchiveProof {
    pub fn sha256(&self) -> &str {
        &self.sha256
    }
}

pub fn verify_archive(
    bytes: &[u8],
    baseline: &[VerifiedPackage],
    host: &HostFacts,
) -> Result<ArchiveProof> {
    local_cmdline(&host.cmdline)?;
    let files = baseline_files(baseline)?;
    let entries = cpio::parse(bytes)?;
    let mut seen = BTreeSet::new();
    for entry in &entries {
        if !seen.insert(canonical(&entry.path)) {
            return Err(Error::Boot);
        }
        validate(entry, &files, host)?;
        if entry.mode & 0o170000 == 0o120000
            && !matches!(entry.path.as_str(), "/lib" | "/lib64" | "/bin" | "/sbin")
            && entries
                .iter()
                .any(|other| other.path.starts_with(&format!("{}/", entry.path)))
        {
            return Err(Error::Boot);
        }
    }
    for required in [
        "/init",
        "/usr/lib/systemd/systemd",
        "/usr/lib/dracut/modules.txt",
        "/etc/cmdline.d/95root-dev.conf",
    ] {
        if !entries.iter().any(|e| e.path == required) {
            return Err(Error::Boot);
        }
    }
    if !entries
        .iter()
        .any(|e| e.path == "/usr/lib/systemd/systemd" && e.mode & 0o170000 == 0o100000)
    {
        return Err(Error::Boot);
    }
    Ok(ArchiveProof {
        sha256: sha256(bytes),
    })
}

/// QA diagnostics only: an empty list is not an ArchiveProof or structural admission.
pub(crate) fn entry_rejections(
    bytes: &[u8],
    baseline: &[VerifiedPackage],
    host: &HostFacts,
) -> Result<Vec<(String, String)>> {
    let files = baseline_files(baseline)?;
    Ok(cpio::parse(bytes)?
        .iter()
        .filter_map(|entry| {
            validate(entry, &files, host)
                .err()
                .map(|e| (entry.path.clone(), e.to_string()))
        })
        .collect())
}
