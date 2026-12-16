//! Existing version staging/switch path, separated from CLI dispatch.
use super::*;

pub(super) fn run(
    root: PathBuf,
    package: PathBuf,
    trust: package::trust::TrustArgs,
    authenticode: package::AuthenticodePolicyArgs,
    new_root: PathBuf,
) -> Result<Value, WinctlError> {
    let previous = verify_installed(&root)?;
    if !previous.service {
        return Err(invalid("managed upgrades require an installed service"));
    }
    service::require_binary_in(&previous.service_name, &root.join("bin/aegis-client.exe"))?;
    install_staged(
        InstallArgs {
            package,
            trust,
            authenticode,
            device_online_bundle: previous
                .managed_online
                .then(|| root.join("config/device-bundle")),
            config: root.join("config/aegis.toml"),
            root: new_root.clone(),
            service: true,
            start: false,
            service_name: previous.service_name.clone(),
        },
        Some(&previous),
    )?;
    let access = previous.access()?;
    // Keep learned state in its existing protected location across
    // upgrades; both versions retain access during an explicit rollback.
    let old_config: Settings = toml::from_str(
        std::str::from_utf8(&aegis_core::secret_file::read_config(
            &root.join("config/aegis.toml"),
            4 * 1024 * 1024,
        )?)
        .map_err(|_| invalid("config encoding"))?,
    )
    .map_err(|_| invalid("config parse"))?;
    let next_config = new_root.join("config/aegis.toml");
    let mut next: Settings = toml::from_str(
        std::str::from_utf8(&aegis_core::secret_file::read_config(
            &next_config,
            4 * 1024 * 1024,
        )?)
        .map_err(|_| invalid("config encoding"))?,
    )
    .map_err(|_| invalid("config parse"))?;
    next.direct.state_path = old_config.direct.state_path.clone();
    let mut value = socks_credentials::finish_upgrade(
        &old_config,
        &next,
        &next_config,
        |notice| persist_upgrade(&root, &new_root, &previous, access, &next, notice),
        || switch_service(&root, &new_root, Handover::Full),
    )?;
    // The new version runs the service now; the old one stays for rollback.
    value["older_versions_removed"] = json!(retire::older_versions(
        &new_root,
        &root,
        &previous.service_name
    ));
    Ok(value)
}

fn persist_upgrade(
    root: &Path,
    new_root: &Path,
    previous: &Receipt,
    access: InstallAccess,
    next: &Settings,
    notice: Option<&socks_credentials::Notice>,
) -> Result<(), WinctlError> {
    access.replace(
        &new_root.join("config/aegis.toml"),
        toml::to_string_pretty(next)
            .map_err(|_| invalid("config rendering"))?
            .as_bytes(),
    )?;
    let rollback = Rollback {
        schema: 1,
        previous_root: root.into(),
        previous_manifest: previous.manifest_sha256.clone(),
    };
    access.write_new(
        &new_root.join("rollback.json"),
        &serde_json::to_vec(&rollback)?,
    )?;
    socks_credentials::persist_migration(notice, |name, bytes| {
        Ok(access.write_new(&new_root.join(name), bytes)?)
    })
}
