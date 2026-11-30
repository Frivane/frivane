//! Installed facts and the unchanged loader inputs, obtained on the real host.
use super::{
    error, io, need, owned,
    owner::{Owner, Pending, MANIFEST},
    store::Store,
    Result,
};
use crate::debian13::{gate, host::Host, process, sources::digest};
use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;

pub(super) fn qualify(program: &[u8], after_purge_boot: bool) -> Result<Host> {
    let mut host = Host::open("", digest(program))?;
    let namespace = process::namespace()?;
    host.cloud_absent()?;
    gate::cmdline()?;
    host.framework()?;
    host.kernel_sources()?;
    host.init_target()?;
    process::manager(&mut host)?;
    local_root()?;
    if after_purge_boot {
        let raw = crate::debian13::host::proc_read("/proc/stat", 1 << 20)?;
        let text = std::str::from_utf8(&raw).map_err(|_| error("policy_boot_time"))?;
        let boot = text
            .lines()
            .find_map(|line| line.strip_prefix("btime "))
            .and_then(|value| value.parse::<i64>().ok())
            .ok_or_else(|| error("policy_boot_time"))?;
        let status = host.reader.checked_file("/var/lib/dpkg/status", 0o644)?;
        need(
            io(status.metadata(), "policy_boot_time")?.ctime() < boot,
            "policy_reboot_after_purge_required",
        )?;
    }
    host.finish()?;
    process::revalidate_namespace(&namespace)?;
    Ok(host)
}

fn local_root() -> Result<()> {
    let raw = crate::debian13::host::proc_read("/proc/self/mountinfo", 4 << 20)?;
    let text = std::str::from_utf8(&raw).map_err(|_| error("local_root_unproved"))?;
    let mut device = None;
    for line in text.lines() {
        let (left, right) = line
            .split_once(" - ")
            .ok_or_else(|| error("local_root_unproved"))?;
        let fields: Vec<_> = left.split_ascii_whitespace().collect();
        if fields.get(4) != Some(&"/") {
            continue;
        }
        let filesystem: Vec<_> = right.split_ascii_whitespace().collect();
        need(
            device.is_none()
                && fields.len() >= 6
                && filesystem.len() >= 3
                && matches!(
                    filesystem[0],
                    "ext2" | "ext3" | "ext4" | "xfs" | "btrfs" | "f2fs"
                )
                && filesystem[1].starts_with("/dev/")
                && !fields[2].starts_with("0:"),
            "local_root_unproved",
        )?;
        need(
            fields[2].split(':').count() == 2
                && fields[2]
                    .split(':')
                    .all(|value| value.parse::<u32>().is_ok()),
            "local_root_unproved",
        )?;
        device = Some(fields[2].to_owned());
    }
    let path = io(
        std::fs::canonicalize(format!(
            "/sys/dev/block/{}",
            device.ok_or_else(|| error("local_root_unproved"))?
        )),
        "local_root_unproved",
    )?;
    let path = path.to_str().ok_or_else(|| error("local_root_unproved"))?;
    need(
        path.starts_with("/sys/devices/")
            && path.contains("/pci")
            && path.contains("/block/")
            && !path.contains("/virtual/")
            && !path.contains("/iscsi"),
        "local_root_unproved",
    )?;
    let mut reader = crate::debian13::reader::Reader::boot()?;
    for name in [
        "/sys/firmware/ibft",
        "/sys/firmware/acpi/tables/NBFT",
        "/sys/module/netconsole",
        "/sys/kernel/config/netconsole",
    ] {
        need(reader.absent(name)?, "local_root_unproved")?;
    }
    need(reader.absent("/sys/firmware/efi")?, "local_root_unproved")?;
    reader.revalidate()?;
    let boot = io(std::fs::symlink_metadata("/boot"), "local_root_unproved")?;
    let root = io(std::fs::symlink_metadata("/"), "local_root_unproved")?;
    need(
        boot.is_dir() && boot.dev() == root.dev(),
        "local_root_unproved",
    )
}

pub(super) fn inputs(store: &Store, kernel: &str) -> Result<BTreeMap<String, String>> {
    let mut paths = vec![
        "/etc/default/grub".to_owned(),
        "/boot/grub/grub.cfg".into(),
        "/etc/fstab".into(),
        "/etc/crypttab".into(),
        format!("/boot/vmlinuz-{kernel}"),
        format!("/boot/initrd.img-{kernel}"),
    ];
    let names = if store.absent("/etc/default/grub.d")? {
        Vec::new()
    } else {
        io(
            store.root.names("/etc/default/grub.d"),
            "policy_boot_inputs",
        )?
    };
    let kernels: Vec<_> = io(store.root.names("/boot"), "policy_boot_inputs")?
        .into_iter()
        .filter(|name| name.starts_with("vmlinuz-"))
        .collect();
    need(
        kernels == [format!("vmlinuz-{kernel}")],
        "policy_kernel_inventory",
    )?;
    need(names.len() <= 64, "policy_boot_inputs")?;
    paths.extend(
        names
            .iter()
            .map(|name| format!("/etc/default/grub.d/{name}")),
    );
    let mut result = BTreeMap::from([
        (
            "grub.d inventory".into(),
            digest(&io(serde_json::to_vec(&names), "policy_encoding")?),
        ),
        (
            "kernel inventory".into(),
            digest(&io(serde_json::to_vec(&kernels), "policy_encoding")?),
        ),
    ]);
    for path in paths {
        if store.absent(&path)? {
            result.insert(path, "absent".into());
            continue;
        }
        let proof = store.read(&path, 128 << 20, None)?;
        if path == "/etc/fstab" || path == "/etc/crypttab" {
            mount_configuration(&path, &proof.bytes)?;
        }
        if path.starts_with("/etc/default/grub") {
            let text =
                std::str::from_utf8(&proof.bytes).map_err(|_| error("policy_boot_inputs"))?;
            for line in text.lines().filter(|line| !line.trim().starts_with('#')) {
                need(
                    ![
                        "ip=",
                        "ip6=",
                        "nfsroot=",
                        "rd.neednet",
                        "rdinit=",
                        "LD_",
                        "BASH_ENV",
                        "netroot=",
                        "netconsole",
                    ]
                    .iter()
                    .any(|word| line.contains(word)),
                    "policy_boot_inputs",
                )?;
            }
        }
        result.insert(path, proof.hash);
    }
    Ok(result)
}

pub(super) fn same_inputs(store: &Store, owner: &Owner) -> Result<()> {
    let current = inputs(store, &owner.kernel)?;
    let image = format!("/boot/initrd.img-{}", owner.kernel);
    need(
        current.len() == owner.before.len()
            && current
                .iter()
                .all(|(key, value)| key == &image || owner.before.get(key) == Some(value)),
        "policy_boot_inputs_changed",
    )
}

pub(super) fn verify_owned(store: &Store, owner: &Owner, partial: bool) -> Result<()> {
    inventory(store)?;
    for (path, hash) in &owner.owned {
        if store.absent(path)? {
            need(partial, "policy_owned_missing")?;
            continue;
        }
        need(
            store.read(path, 32 << 20, Some(owned::mode(path)?))?.hash == *hash,
            "policy_owned_changed",
        )?;
    }
    Ok(())
}

pub(crate) fn framework_hook(host: &mut Host) -> Result<()> {
    let owner = Owner::parse(&host.read(MANIFEST, 4 << 20, 0o600)?)?;
    let partial = matches!(
        owner.phase.as_str(),
        "building" | "rolling_back" | "uninstalling"
    );
    need(
        (partial || matches!(owner.phase.as_str(), "awaiting_reboot" | "active"))
            && owner.program_sha256 == host.receipt.program_sha256,
        "policy_owned_changed",
    )?;
    for (path, hash) in &owner.owned {
        if host.absent(path)? {
            need(partial, "policy_owned_changed")?;
            continue;
        }
        need(
            digest(&host.read(path, 32 << 20, owned::mode(path)?)?) == *hash,
            "policy_owned_changed",
        )?;
    }
    Ok(())
}

/// The exact recorded step of an unfinished inverse: the quarantined bytes of
/// one owned file under the recorded name, and the file itself gone. A boot
/// that refused it would hold the host until a manual repair.
pub(crate) fn framework_quarantine(host: &mut Host, path: &str) -> Result<bool> {
    if host.absent(MANIFEST)? {
        return Ok(false);
    }
    let owner = Owner::parse(&host.read(MANIFEST, 4 << 20, 0o600)?)?;
    let Some(Pending::Unlink {
        path: original,
        temporary,
        old,
    }) = &owner.pending
    else {
        return Ok(false);
    };
    if temporary != path || owner.program_sha256 != host.receipt.program_sha256 {
        return Ok(false);
    }
    need(
        host.absent(original)? && digest(&host.read(path, 32 << 20, old.mode)?) == old.sha256,
        "policy_owned_changed",
    )?;
    Ok(true)
}

fn mount_configuration(path: &str, raw: &[u8]) -> Result<()> {
    let text = std::str::from_utf8(raw).map_err(|_| error("local_root_unproved"))?;
    for line in text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        need(
            path != "/etc/crypttab"
                && ![
                    "_netdev",
                    "nfs",
                    "cifs",
                    "ceph",
                    "glusterfs",
                    "9p",
                    "clevis",
                    "tang",
                    "keyscript=",
                    "tpm2-device=",
                    "fido2-device=",
                    "pkcs11-uri=",
                ]
                .iter()
                .any(|key| line.contains(key)),
            "local_root_unproved",
        )?;
    }
    Ok(())
}

pub(super) fn boot_inputs(host: &mut Host, owner: &Owner) -> Result<()> {
    for (path, hash) in &owner.before {
        if !path.starts_with('/') || path == &format!("/boot/initrd.img-{}", owner.kernel) {
            continue;
        }
        if hash == "absent" {
            need(host.absent(path)?, "policy_boot_inputs_changed")?;
        } else {
            need(
                digest(&host.read_any(path, 128 << 20)?) == *hash,
                "policy_boot_inputs_changed",
            )?;
        }
    }
    let names = host.names("/etc/default/grub.d")?.unwrap_or_default();
    need(
        owner.before.get("grub.d inventory")
            == Some(&digest(&io(serde_json::to_vec(&names), "policy_encoding")?)),
        "policy_boot_inputs_changed",
    )?;
    let kernels: Vec<_> = host
        .names("/boot")?
        .ok_or_else(|| error("policy_boot_inputs_changed"))?
        .into_iter()
        .filter(|name| name.starts_with("vmlinuz-"))
        .collect();
    need(
        kernels == [format!("vmlinuz-{}", owner.kernel)],
        "policy_kernel_inventory",
    )
}

pub(super) fn inventory(store: &Store) -> Result<()> {
    for (directory, names) in [
        ("/usr/lib/aegis", vec!["initrd-policy"]),
        (
            owned::DIRECTORY,
            vec![
                "aegis_initrd_policy.py",
                "aegis_initrd_classic.py",
                "aegis_auto_foreign_policy.py",
                "aegis_auto_ufw_pins.json",
                "aegis-debian13",
            ],
        ),
    ] {
        if store.absent(directory)? {
            continue;
        }
        need(
            io(store.root.names(directory), "policy_directory")?
                .iter()
                .all(|name| names.contains(&name.as_str())),
            "policy_foreign_file",
        )?;
    }
    Ok(())
}
