//! Removal of an installed version, and of the versions an update leaves
//! behind. An update keeps exactly one earlier version for rollback; the
//! programs of every other inactive version of the same service go, about
//! 150 MB each. Removing the active version removes the service, so no
//! rollback is left: the programs of its other versions go with it.
//! Configuration and learned state stay, as with uninstall.
use super::*;

/// Remove the programs, notices and driver copies of `root`. The active
/// version also loses its service, block and driver package. With
/// `remove_certificate`, the self-signed certificate that signed its own
/// driver also leaves the machine's Root and TrustedPublisher stores.
pub(super) fn uninstall(root: &Path, remove_certificate: bool) -> Result<Value, WinctlError> {
    let receipt = receipt(root)?;
    let removals = verified_files(root, &receipt)?;
    // Read before the catalog copy goes; refused before anything is removed.
    let certificate = if remove_certificate {
        let catalog = root
            .join("driver")
            .join(crate::install_payload::driver_package::NAMES[0]);
        if !removals.contains(&catalog) {
            return Err(invalid(
                "this version has no own tunnel driver; no certificate to remove",
            ));
        }
        // The actual SCM executable path decides, as in remove_service.
        let client = root.join("bin/aegis-client.exe");
        if !receipt.service
            || service::binding(&receipt.service_name, &client)? == service::Binding::Another
        {
            return Err(invalid(
                "the driver certificate is removed only with the active version",
            ));
        }
        Some(driver_certificate::signer(&catalog)?)
    } else {
        None
    };
    let removed = remove_service(root, &receipt)?;
    let autostart_removed = receipt.binaries.contains_key("aegis-tray.exe")
        && desktop::remove_autostart(root, removed.active)?;
    let removal_deadline = Instant::now() + Duration::from_secs(60);
    for path in removals {
        remove_verified_binary(&path, removal_deadline)?;
    }
    let older = if removed.active && receipt.service {
        retire(
            candidates(root, root),
            &receipt.service_name,
            service::Binding::Absent,
        )
    } else {
        Vec::new()
    };
    let certificate = match certificate {
        Some(thumbprint) => driver_certificate::remove(&thumbprint)?,
        None => Value::Null,
    };
    Ok(
        json!({"ok":true,"root":root,"configuration_preserved":true,"state_preserved":true,"driver_certificate":certificate,
        "active_version_kept":!removed.active,"route_release":removed.routes,
        "tunnel_driver_removed":removed.driver.changed,"reboot_required":removed.driver.reboot_required,
        "current_user_autostart_removed":autostart_removed,"older_versions_removed":older}),
    )
}

/// The programs, notices and driver copies of `root`, each checked against
/// the install receipt.
fn verified_files(root: &Path, receipt: &Receipt) -> Result<Vec<PathBuf>, WinctlError> {
    let mut removals = Vec::new();
    for (name, hash) in &receipt.binaries {
        let path = root.join("bin").join(name);
        if !path.try_exists()? {
            continue;
        }
        if path.canonicalize()? == std::env::current_exe()?.canonicalize()? {
            return Err(invalid("run uninstall with aegis-winctl from the original kit, outside the installed directory"));
        }
        if package::hash(&package::read_regular(&path, 256 * 1024 * 1024)?) != *hash {
            return Err(invalid("installed binary changed; refusing removal"));
        }
        removals.push(path);
    }
    for (name, hash) in &receipt.license_files {
        let path = root.join("licenses").join(name);
        if !path.try_exists()? {
            continue;
        }
        receipt.access()?.validate_file(&path)?;
        if package::hash(&package::read_regular(
            &path,
            crate::install_payload::license_size_limit(name) as u64,
        )?) != *hash
        {
            return Err(invalid(
                "installed project license changed; refusing removal",
            ));
        }
        removals.push(path);
    }
    removals.extend(driver::verified_files(root, receipt)?);
    Ok(removals)
}

/// Only the files of an inactive version: its service, block and driver
/// package belong to the active one or are already gone.
fn remove_programs(root: &Path) -> Result<(), WinctlError> {
    let receipt = receipt(root)?;
    let removals = verified_files(root, &receipt)?;
    if receipt.binaries.contains_key("aegis-tray.exe") {
        desktop::remove_autostart(root, false)?;
    }
    let removal_deadline = Instant::now() + Duration::from_secs(60);
    for path in removals {
        remove_verified_binary(&path, removal_deadline)?;
    }
    Ok(())
}

/// Version roots made by the menu: `AEGIS-v1` … `AEGIS-v99` beside the
/// active one. Any other directory there is not ours to judge.
fn version_root(name: &str) -> bool {
    name.get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("AEGIS-v"))
        && (8..=9).contains(&name.len())
        && name[7..].bytes().all(|byte| byte.is_ascii_digit())
        && !name[7..].starts_with('0')
}

/// The siblings of `active` that the update no longer needs.
fn candidates(active: &Path, previous: &Path) -> Vec<PathBuf> {
    let Some(parent) = active.parent() else {
        return Vec::new();
    };
    let Ok(entries) = fs::read_dir(parent) else {
        return Vec::new();
    };
    let same = |a: &Path, b: &Path| {
        a.to_string_lossy()
            .eq_ignore_ascii_case(&b.to_string_lossy())
    };
    let mut found: Vec<_> = entries
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .filter(|entry| version_root(&entry.file_name().to_string_lossy()))
        .map(|entry| entry.path())
        .filter(|path| !same(path, active) && !same(path, previous))
        .collect();
    found.sort();
    found
}

/// After a successful switch to `active`. Only inactive versions of the same
/// service lose their programs; a failure is reported, never fatal: the
/// update itself has already succeeded.
pub(super) fn older_versions(active: &Path, previous: &Path, service_name: &str) -> Vec<Value> {
    retire(
        candidates(active, previous),
        service_name,
        service::Binding::Another,
    )
}

/// Versions of `service_name` whose service binding is `binding` (another
/// version's after an update, none after removal) lose their programs.
fn retire(roots: Vec<PathBuf>, service_name: &str, binding: service::Binding) -> Vec<Value> {
    roots
        .into_iter()
        .filter_map(|root| {
            let receipt = receipt(&root).ok()?;
            let ours = receipt.service && receipt.service_name == service_name;
            let inactive = service::binding(service_name, &root.join("bin/aegis-client.exe"))
                .is_ok_and(|found| found == binding);
            if !ours || !inactive {
                return None;
            }
            let left = receipt
                .binaries
                .keys()
                .any(|name| root.join("bin").join(name).exists());
            if !left {
                return None;
            }
            Some(match remove_programs(&root) {
                Ok(_) => json!({"root":root,"removed":true}),
                Err(error) => json!({"root":root,"removed":false,"error":error.to_string()}),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_menu_version_roots_are_considered() {
        for name in ["AEGIS-v1", "aegis-v7", "AEGIS-v99"] {
            assert!(version_root(name), "{name}");
        }
        for name in [
            "AEGIS-v",
            "AEGIS-v0",
            "AEGIS-v01",
            "AEGIS-v100",
            "AEGIS-vx",
            "AEGIS-v1a",
            "AEGIS",
            "Other",
            "AEGIS-v1 ",
            "АEGIS-v1",
        ] {
            assert!(!version_root(name), "{name}");
        }
    }

    #[test]
    fn the_active_and_the_rollback_version_are_never_candidates() {
        let temp = tempfile::tempdir().unwrap();
        for name in ["AEGIS-v1", "AEGIS-v2", "AEGIS-v3", "AEGIS-v4", "Keep"] {
            fs::create_dir(temp.path().join(name)).unwrap();
        }
        fs::write(temp.path().join("AEGIS-v5"), b"a file").unwrap();
        let active = temp.path().join("AEGIS-v4");
        let previous = temp.path().join("aegis-v3");
        assert_eq!(
            candidates(&active, &previous),
            [temp.path().join("AEGIS-v1"), temp.path().join("AEGIS-v2")]
        );
    }

    #[test]
    fn after_removal_every_other_version_is_a_candidate() {
        let temp = tempfile::tempdir().unwrap();
        for name in ["AEGIS-v1", "AEGIS-v3", "AEGIS-v4", "Keep"] {
            fs::create_dir(temp.path().join(name)).unwrap();
        }
        let removed = temp.path().join("aegis-v4");
        assert_eq!(
            candidates(&removed, &removed),
            [temp.path().join("AEGIS-v1"), temp.path().join("AEGIS-v3")]
        );
    }
}
