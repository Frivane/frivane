//! Read-only guest probes. Diagnostics never create admission evidence.
use crate::{boot, database, package::VerifiedPackage, sha256, Error, Result};
use serde_json::{json, Value};
use std::{fs, path::Path, process::Command, time::Duration};

fn text(program: &str, args: &[&str]) -> Result<String> {
    String::from_utf8(crate::command::run(
        Command::new(program).args(args),
        1 << 20,
        Duration::from_secs(20),
    )?)
    .map(|s| s.trim().into())
    .map_err(|_| Error::Format)
}

pub fn host() -> Result<boot::HostFacts> {
    let os = fs::read_to_string("/etc/os-release")?;
    let field = |key: &str| -> Result<String> {
        let values: Vec<_> = os.lines().filter_map(|s| s.strip_prefix(key)).collect();
        if values.len() != 1 {
            return Err(Error::Format);
        }
        Ok(values[0].trim_matches('"').into())
    };
    let installed = text("/usr/bin/rpm", &["--noplugins", "-qa", "--qf", "%{NAME}\n"])?;
    let mut cloud = Vec::new();
    if installed.lines().any(|s| s == "cloud-init") {
        cloud.push("installed_package".into());
    }
    for p in [
        "/usr/bin/cloud-init",
        "/usr/lib/systemd/system-generators/cloud-init-generator",
        "/usr/lib/systemd/system/cloud-init.service",
    ] {
        if fs::symlink_metadata(p).is_ok() {
            cloud.push(p.into());
        }
    }
    let mut active = Vec::new();
    for unit in [
        "cloud-init-local",
        "cloud-init",
        "cloud-config",
        "cloud-final",
    ] {
        let value = text(
            "/usr/bin/systemctl",
            &["show", "-p", "ActiveState", "--value", unit],
        )?;
        if value != "inactive" {
            active.push(unit.into());
        }
    }
    Ok(boot::HostFacts {
        os_id: field("ID=")?,
        version_id: field("VERSION_ID=")?,
        arch: text("/usr/bin/uname", &["-m"])?,
        kernel: text("/usr/bin/uname", &["-r"])?,
        cmdline: fs::read_to_string("/proc/cmdline")?.trim().into(),
        root_fstype: text("/usr/bin/findmnt", &["-n", "-o", "FSTYPE", "/"])?,
        root_source: text("/usr/bin/findmnt", &["-n", "-o", "SOURCE", "/"])?,
        cloud_indicators: cloud,
        active_cloud_units: active,
        boot_id: fs::read_to_string("/proc/sys/kernel/random/boot_id")?
            .trim()
            .into(),
    })
}

fn outcome<T>(r: Result<T>) -> Value {
    match r {
        Ok(_) => json!({"status":"verified"}),
        Err(e) => json!({"status":"refused","reason":e.to_string()}),
    }
}

#[cfg(unix)]
fn diagnostic(package: &VerifiedPackage) -> Value {
    use std::os::unix::fs::MetadataExt;
    for f in package
        .files()
        .iter()
        .filter(|f| f.mode & 0o170000 == 0o100000 && f.flags & 64 == 0)
    {
        let m = match fs::symlink_metadata(&f.path) {
            Ok(m) => m,
            Err(_) => return json!({"path":f.path,"finding":"missing_file","flags":f.flags}),
        };
        let kind = if f.user != "root" || f.group != "root" || f.mode & 0o7022 != 0 {
            "signed_ownership_outside_profile"
        } else if m.uid() != 0 || m.gid() != 0 || m.mode() & 0o177777 != f.mode {
            "installed_ownership_outside_profile"
        } else if database::stable_bytes(Path::new(&f.path), 128 << 20)
            .map(|b| sha256(&b))
            .ok()
            .as_deref()
            != Some(&f.sha256)
        {
            "installed_digest_mismatch"
        } else {
            continue;
        };
        return json!({"path":f.path,"finding":kind,"mode":f.mode,"flags":f.flags});
    }
    json!({"finding":"ownership_query_or_parent_path_requires_review"})
}

#[cfg(not(unix))]
fn diagnostic(_: &VerifiedPackage) -> Value {
    json!({"finding":"unsupported_host"})
}

fn installed_check(p: &VerifiedPackage, name: &str) -> Result<Value> {
    let lease = database::DatabaseLease::acquire(
        Path::new("/var/lib/rpm"),
        Path::new("/var/lib/rpm/.rpm.lock"),
    )?;
    let paths: Vec<_> = p
        .files()
        .iter()
        .filter(|f| f.mode & 0o170000 == 0o100000 && f.flags & 64 == 0)
        .map(|f| f.path.as_str())
        .collect();
    let result = outcome(lease.verify_installed(p, &paths));
    let details = if result["status"] == "refused" {
        diagnostic(p)
    } else {
        Value::Null
    };
    let required: &[&str] = match name {
        "systemd" => &["/usr/lib/systemd/systemd"],
        "selinux-policy-targeted" => &[
            "/etc/selinux/targeted/contexts/dbus_contexts",
            "/etc/selinux/targeted/contexts/default_type",
        ],
        _ => &[],
    };
    let essential = if required.is_empty() {
        Value::Null
    } else {
        outcome(lease.verify_installed(p, required))
    };
    Ok(
        json!({"name":name,"required":paths.len(),"result":result,"diagnostic":details,"essential":essential}),
    )
}

pub fn check(cache: &Path, unpacked: &Path) -> Result<Value> {
    let mut packages = Vec::new();
    let mut installed = Vec::new();
    for name in [
        "dracut",
        "dracut-network",
        "firewalld",
        "selinux-policy-targeted",
        "systemd",
    ] {
        let p = crate::lab_observe::verified_archive(
            &cache.join(format!("{name}.rpm")),
            &cache.join("keys.gpg"),
            boot::ALMA_PRIMARY,
            &cache.join(format!("{name}-expected.json")),
        )?;
        installed.push(installed_check(&p, name)?);
        packages.push(p);
    }
    let host = host()?;
    let original = database::stable_bytes(
        Path::new(&format!("/boot/initramfs-{}.img", host.kernel)),
        128 << 20,
    )?;
    let bytes = database::stable_bytes(unpacked, 512 << 20)?;
    Ok(
        json!({"scope":"observation_only","full_mode_acceptance":false,
        "installed":installed,"boot_id_sha256":sha256(host.boot_id.as_bytes()),
        "cloud_indicators":host.cloud_indicators.len(),"active_cloud_units":host.active_cloud_units.len(),
        "cmdline":outcome(boot::local_cmdline(&host.cmdline)),
        "plan":outcome(boot::plan(&host,&original,&packages[0],packages[0].artifact_sha256())),
        "cpio":outcome(boot::cpio::parse(&bytes)),
        "archive":outcome(boot::verify_archive(&bytes,&packages,&host)),
        "entry_rejections":boot::entry_rejections(&bytes,&packages,&host).ok(),
        "original_sha256":sha256(&original),"unpacked_sha256":sha256(&bytes)}),
    )
}

pub fn lease() -> Result<Value> {
    let l = database::DatabaseLease::acquire(
        Path::new("/var/lib/rpm"),
        Path::new("/var/lib/rpm/.rpm.lock"),
    )?;
    l.check_lock()?;
    Ok(json!({"status":"lease_verified","full_mode_acceptance":false}))
}

pub fn candidate_check(cache: &Path, packages: &Path, image: &Path) -> Result<Value> {
    let keys = database::stable_bytes(&cache.join("keys.gpg"), 4 << 20)?;
    let mut paths: Vec<_> = fs::read_dir(packages)?
        .map(|p| p.map(|p| p.path()))
        .collect::<std::io::Result<_>>()?;
    paths.sort();
    if paths.is_empty() || paths.len() > 128 {
        return Err(Error::Limit);
    }
    let mut baseline = Vec::new();
    let mut records = Vec::new();
    for path in paths {
        if path.extension().and_then(|s| s.to_str()) != Some("rpm") {
            return Err(Error::Format);
        }
        let bytes = database::stable_bytes(&path, 128 << 20)?;
        let id = crate::package::Identity::from_header(
            &crate::rpm_header::Envelope::parse(&bytes)?.header,
        )?;
        let package = VerifiedPackage::verify(
            &bytes,
            &sha256(&bytes),
            &id,
            &keys,
            &crate::signature::TrustAnchor::alma98_snapshot(),
        )?;
        records.push(json!({"identity":package.identity(),"sha256":package.artifact_sha256()}));
        baseline.push(package);
    }
    let host = host()?;
    let bytes = database::stable_bytes(image, 512 << 20)?;
    let rejections = boot::entry_rejections(&bytes, &baseline, &host).ok();
    Ok(
        json!({"scope":"observation_only","full_mode_acceptance":false,"packages":records,
        "sha256":sha256(&bytes),"cpio":outcome(boot::cpio::parse(&bytes)),
        "archive":outcome(boot::verify_archive(&bytes,&baseline,&host)),"entry_rejections":rejections}),
    )
}
