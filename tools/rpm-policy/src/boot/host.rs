//! Read kernel and protected host state directly; JSON never supplies these facts.
use super::{native_util, HostFacts};
use crate::{command, database::DatabaseLease, Error, Result};
use std::{
    collections::BTreeMap, fs, io::ErrorKind, os::unix::fs::MetadataExt, path::Path,
    process::Command, time::Duration,
};

fn output(program: &str, args: &[&str]) -> Result<String> {
    String::from_utf8(command::run(
        Command::new(program).args(args),
        1 << 20,
        Duration::from_secs(15),
    )?)
    .map(|s| s.trim().into())
    .map_err(|_| Error::Format)
}

fn absence(path: &str) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
        Ok(_) => Err(Error::CloudInitPresent),
    }
}

fn cloud_absent(lease: &DatabaseLease) -> Result<()> {
    let names = lease.package_names()?;
    if names.contains("cloud-init") || names.contains("cloud-init-base") {
        return Err(Error::CloudInitPresent);
    }
    for path in [
        "/usr/bin/cloud-init",
        "/usr/local/bin/cloud-init",
        "/usr/sbin/cloud-init",
        "/run/cloud-init",
    ] {
        absence(path)?;
    }
    for root in ["/etc/systemd", "/usr/lib/systemd", "/run/systemd"] {
        absence(&format!("{root}/system-generators/cloud-init-generator"))?;
        for unit in [
            "cloud-init-local.service",
            "cloud-init.service",
            "cloud-config.service",
            "cloud-final.service",
        ] {
            absence(&format!("{root}/system/{unit}"))?;
        }
    }
    for unit in [
        "cloud-init-local",
        "cloud-init",
        "cloud-config",
        "cloud-final",
    ] {
        let text = output(
            "/usr/bin/systemctl",
            &[
                "show",
                "--property=ActiveState,LoadState,InvocationID,ExecMainStartTimestampMonotonic",
                unit,
            ],
        )?;
        let mut values = BTreeMap::new();
        for row in text.lines() {
            let (k, v) = row.split_once('=').ok_or(Error::Format)?;
            if values.insert(k, v).is_some() {
                return Err(Error::Format);
            }
        }
        if values.get("ActiveState") != Some(&"inactive")
            || values.get("LoadState") != Some(&"not-found")
            || values.get("InvocationID") != Some(&"")
            || values.get("ExecMainStartTimestampMonotonic") != Some(&"0")
        {
            return Err(Error::CloudInitPresent);
        }
    }
    Ok(())
}

fn mount(point: &str) -> Result<(String, String)> {
    let text = native_util::proc_text("/proc/self/mountinfo", 1 << 20)?;
    let mut selected = None;
    for row in text.lines() {
        let fields: Vec<_> = row.split_whitespace().collect();
        if fields.len() < 10 || fields[4] != point {
            continue;
        }
        let split = fields.iter().position(|v| *v == "-").ok_or(Error::Format)?;
        if fields[3] != "/"
            || !fields[5].split(',').any(|v| v == "rw")
            || fields.get(split + 1) != Some(&"xfs")
        {
            return Err(Error::Boot);
        }
        let source = *fields.get(split + 2).ok_or(Error::Format)?;
        if !source.starts_with("/dev/")
            || source.contains('\\')
            || selected.replace(("xfs".into(), source.into())).is_some()
        {
            return Err(Error::Boot);
        }
    }
    selected.ok_or(Error::Boot)
}

fn same_namespace() -> Result<()> {
    for (a, b) in [
        ("/proc/self/ns/mnt", "/proc/1/ns/mnt"),
        ("/", "/proc/1/root"),
    ] {
        let a = fs::metadata(a)?;
        let b = fs::metadata(b)?;
        if (a.dev(), a.ino()) != (b.dev(), b.ino()) {
            return Err(Error::Boot);
        }
    }
    Ok(())
}

pub(crate) fn read(lease: &DatabaseLease) -> Result<HostFacts> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(Error::Ownership);
    }
    same_namespace()?;
    if native_util::proc_text("/sys/fs/selinux/enforce", 16)? != "1" {
        return Err(Error::Selinux);
    }
    absence_efi()?;
    let os = Path::new("/etc/os-release").canonicalize()?;
    command::protected_tool(&os)?;
    let text =
        String::from_utf8(crate::database::stable_bytes(&os, 16384)?).map_err(|_| Error::Format)?;
    let field = |k: &str| -> Result<String> {
        let v: Vec<_> = text.lines().filter_map(|s| s.strip_prefix(k)).collect();
        if v.len() != 1 {
            return Err(Error::Format);
        }
        Ok(v[0].trim_matches('"').into())
    };
    if field("ID=")? != "almalinux"
        || field("VERSION_ID=")? != "9.8"
        || std::env::consts::ARCH != "x86_64"
    {
        return Err(Error::Boot);
    }
    cloud_absent(lease)?;
    let (root_fstype, root_source) = mount("/")?;
    let (_, boot_source) = mount("/boot")?;
    if root_source != "/dev/vda4" || boot_source != "/dev/vda3" {
        return Err(Error::Boot);
    }
    let kernel = native_util::uname()?;
    if !native_util::kernel(&kernel) {
        return Err(Error::Boot);
    }
    let cmdline = native_util::proc_text("/proc/cmdline", 8192)?;
    super::local_cmdline(&cmdline)?;
    let root = cmdline
        .split_whitespace()
        .find_map(|s| s.strip_prefix("root=UUID="))
        .ok_or(Error::Boot)?;
    if Path::new(&format!("/dev/disk/by-uuid/{root}")).canonicalize()? != Path::new(&root_source) {
        return Err(Error::Boot);
    }
    fstab(root)?;
    Ok(HostFacts {
        os_id: "almalinux".into(),
        version_id: "9.8".into(),
        arch: "x86_64".into(),
        kernel,
        cmdline,
        root_fstype,
        root_source,
        cloud_indicators: Vec::new(),
        active_cloud_units: Vec::new(),
        boot_id: native_util::boot_id()?,
    })
}

fn fstab(root: &str) -> Result<()> {
    command::protected_tool(Path::new("/etc/fstab"))?;
    let b = crate::database::stable_bytes(Path::new("/etc/fstab"), 16384)?;
    fstab_text(std::str::from_utf8(&b).map_err(|_| Error::Format)?, root)
}

fn fstab_text(text: &str, root: &str) -> Result<()> {
    let mut points = std::collections::BTreeSet::new();
    for line in text
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
    {
        let v: Vec<_> = line.split_whitespace().collect();
        if v.len() != 6
            || !v[0].starts_with("UUID=")
            || v[0].len() <= 5
            || !v[0][5..]
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b'-')
            || !points.insert(v[1])
        {
            return Err(Error::Boot);
        }
        if v[1] == "/" && v[0] != format!("UUID={root}") {
            return Err(Error::Boot);
        }
        if !matches!((v[1], v[2]), ("/" | "/boot", "xfs") | ("/boot/efi", "vfat"))
            || !matches!(v[4], "0" | "1")
            || !matches!(v[5], "0" | "1" | "2")
        {
            return Err(Error::Boot);
        }
        for option in v[3].split(',') {
            if !matches!(
                option,
                "defaults" | "uid=0" | "gid=0" | "umask=077" | "shortname=winnt"
            ) {
                return Err(Error::Boot);
            }
        }
    }
    if !points.contains("/") || !points.contains("/boot") {
        return Err(Error::Boot);
    }
    Ok(())
}

#[cfg(test)]
#[path = "host_tests.rs"]
mod tests;

fn absence_efi() -> Result<()> {
    match fs::symlink_metadata("/sys/firmware/efi") {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
        Ok(_) => Err(Error::Boot),
    }
}
