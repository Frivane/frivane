//! Обезличенные квитанции стенда. Сырые конфигурации и argv не сохраняются.
use crate::{command, database, package::VerifiedPackage, sha256, Error, Result};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

pub fn probe(program: &str, args: &[&str]) -> Value {
    match command::run(
        Command::new(program).args(args),
        8 << 20,
        Duration::from_secs(15),
    ) {
        Ok(bytes) => {
            json!({"status":"observed","sha256":sha256(&bytes),"bytes":bytes.len(),"lines":bytes.split(|b| *b==b'\n').count()})
        }
        Err(error) => json!({"status":"unavailable","refusal":error.to_string()}),
    }
}

pub fn collect(group: u32) -> Result<Value> {
    let value = match group {
        1 => {
            json!({"rpm":crate::lab_facts::versions()?,
            "kernel":probe("/usr/bin/uname",&["-r"]),"glibc":probe("/usr/bin/getconf",&["GNU_LIBC_VERSION"])})
        }
        2 => transaction()?,
        3 => {
            json!({"rpm_configuration":probe("/usr/bin/rpm",&["--noplugins","--showrc"]),"signatures":"recorded_in_pair_verification"})
        }
        4 => {
            json!({"dracut_modules":probe("/usr/bin/lsinitrd",&["-m"]),"boot_entries":probe("/usr/sbin/grubby",&["--info=ALL"]),
            "kernel_hooks":probe("/usr/bin/kernel-install",&["inspect"]),"cmdline_sha256":sha256(&fs::read("/proc/cmdline")?)})
        }
        5 => {
            json!({"runtime":probe("/usr/bin/firewall-cmd",&["--list-all-zones"]),"permanent":probe("/usr/bin/firewall-cmd",&["--permanent","--list-all-zones"]),
            "nft":crate::lab_facts::nft_summary()?,"state":crate::lab_facts::known_value("/usr/bin/systemctl",&["is-active","firewalld"],&["active"])})
        }
        6 => {
            json!({"mode":crate::lab_facts::known_value("/usr/sbin/getenforce",&[],&["Enforcing","Permissive","Disabled"]),"policy":probe("/usr/sbin/sestatus",&[]),"contexts":probe("/usr/bin/ls",&["-Zd","/etc/selinux","/usr/local/bin"])})
        }
        7 => {
            json!({"ordinary_images":probe("/usr/bin/lsinitrd",&["-m"]),"gate":"candidate_only_no_boot_publication"})
        }
        8 => {
            json!({"package":probe("/usr/bin/rpm",&["--noplugins","-V","aegis-client"]),"service":probe("/usr/bin/systemctl",&["is-active","aegis-client"]),"gate":"full_mode_not_connected"})
        }
        9 => {
            json!({"runtime":probe("/usr/bin/firewall-cmd",&["--list-all-zones"]),"nft":crate::lab_facts::nft_summary()?,"gate":"no_active_capture_reload_proof"})
        }
        10 => {
            json!({"package":probe("/usr/bin/rpm",&["--noplugins","-q","aegis-client"]),"gate":"pair_lifecycle_recorded_separately_no_protected_handoff"})
        }
        11 => {
            json!({"client":probe("/usr/bin/rpm",&["--noplugins","-q","aegis-client"]),"server":probe("/usr/bin/rpm",&["--noplugins","-q","aegis-server"]),"gate":"clean_guest_only_no_live_relay"})
        }
        12 => {
            json!({"mode":crate::lab_facts::known_value("/usr/sbin/getenforce",&[],&["Enforcing","Permissive","Disabled"]),"avc":probe("/usr/sbin/ausearch",&["-m","AVC,USER_AVC","-ts","boot"]),
            "modules":probe("/usr/sbin/semodule",&["-l"]),"gate":"no_full_cycle_acceptance"})
        }
        _ => return Err(Error::Format),
    };
    Ok(
        json!({"schema":"aegis_alma_lab_fact_v1","group":group,"scope":"observation_only","full_mode_acceptance":false,"facts":value}),
    )
}

pub fn transaction() -> Result<Value> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let root = Path::new("/var/lib/rpm").canonicalize()?;
        if !matches!(
            root.to_str(),
            Some("/var/lib/rpm" | "/usr/lib/sysimage/rpm")
        ) {
            return Err(Error::Lock);
        }
        let lock = fs::symlink_metadata(root.join(".rpm.lock"))?;
        if !lock.is_file() || lock.uid() != 0 || lock.mode() & 0o022 != 0 {
            return Err(Error::Lock);
        }
        let text = fs::read_to_string("/proc/locks")?;
        if text.len() > 1 << 20 {
            return Err(Error::Limit);
        }
        let mut owners = Vec::new();
        for line in text.lines() {
            let fields: Vec<_> = line.split_whitespace().collect();
            let Some(pid) = fields.get(4).and_then(|p| p.parse::<u32>().ok()) else {
                continue;
            };
            #[cfg(target_os = "linux")]
            let device = (libc::major(lock.dev()), libc::minor(lock.dev()));
            #[cfg(not(target_os = "linux"))]
            let device = (0, 0);
            if !crate::admission::matching_proc_lock(line, pid, device, lock.ino()) {
                continue;
            }
            let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
            let end = stat.rfind(") ").ok_or(Error::Format)?;
            let ticks = stat[end + 2..]
                .split_whitespace()
                .nth(19)
                .and_then(|n| n.parse::<u64>().ok())
                .ok_or(Error::Format)?;
            owners.push(json!({"pid":pid,"start_ticks":ticks}));
        }
        Ok(
            json!({"device":lock.dev(),"inode":lock.ino(),"owners":owners,"boot_id_sha256":sha256(&fs::read("/proc/sys/kernel/random/boot_id")?)}),
        )
    }
    #[cfg(not(unix))]
    {
        Err(Error::Tool)
    }
}

pub(crate) fn verified_archive(
    path: &Path,
    keyring: &Path,
    pin: &str,
    meta: &Path,
) -> Result<VerifiedPackage> {
    let expected: Value = serde_json::from_slice(&fs::read(meta)?).map_err(|_| Error::Format)?;
    let identity = crate::package::Identity {
        name: expected["name"].as_str().ok_or(Error::Format)?.into(),
        epoch: expected["epoch"].as_u64().ok_or(Error::Format)? as u32,
        version: expected["version"].as_str().ok_or(Error::Format)?.into(),
        release: expected["release"].as_str().ok_or(Error::Format)?.into(),
        arch: expected["arch"].as_str().ok_or(Error::Format)?.into(),
    };
    let bytes = database::stable_bytes(path, 128 << 20)?;
    let keys = database::stable_bytes(keyring, 4 << 20)?;
    let anchor = crate::signature::TrustAnchor::from_authenticated_manifest(
        pin,
        expected["keyring_sha256"].as_str().ok_or(Error::Format)?,
        expected["trust_until"].as_u64().ok_or(Error::Format)?,
    )?;
    VerifiedPackage::verify(
        &bytes,
        expected["sha256"].as_str().ok_or(Error::Format)?,
        &identity,
        &keys,
        &anchor,
    )
}

pub fn verify_archive(path: &Path, keyring: &Path, pin: &str, meta: &Path) -> Result<Value> {
    let package = verified_archive(path, keyring, pin, meta)?;
    Ok(
        json!({"status":"verified","sha256":package.artifact_sha256(),"identity":package.identity(),"files":package.files().len()}),
    )
}

pub fn verify_installed(path: &Path, keyring: &Path, pin: &str, meta: &Path) -> Result<Value> {
    let package = verified_archive(path, keyring, pin, meta)?;
    let root = Path::new("/var/lib/rpm").canonicalize()?;
    let lease = database::DatabaseLease::acquire(&root, &root.join(".rpm.lock"))?;
    let paths: Vec<_> = package
        .files()
        .iter()
        .filter(|file| file.mode & 0o170000 == 0o100000 && file.flags & 64 == 0)
        .map(|file| file.path.as_str())
        .collect();
    let origin = lease.verify_installed(&package, &paths)?;
    origin.check_lease()?;
    Ok(
        json!({"status":"verified_installed", "files":origin.files(),
        "package_sha256":origin.package_sha256(), "rpmdb_cookie":origin.cookie(),
        "full_mode_acceptance":false}),
    )
}
