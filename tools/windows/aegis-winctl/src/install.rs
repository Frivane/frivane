//! Fresh, private Windows installations. Upgrades use a new version directory;
//! the old installation is never overwritten or adopted implicitly.
#[cfg(test)]
#[path = "install_authenticode_tests.rs"]
mod authenticode_tests;
mod boot_mode;
mod desktop;
mod driver;
mod driver_certificate;
#[cfg(test)]
mod driverless_lifecycle_tests;
#[cfg(test)]
mod managed_socks_tests;
#[cfg(test)]
#[path = "install_native_tests.rs"]
mod native_tests;
mod operator;
mod preflight;
mod reboot;
mod retire;
mod socks_credentials;
mod startup_protection;
use startup_protection::Handover;
mod upgrade;
use super::{package, service, ServiceCommand, ServiceInstallArgs, ServiceNameArg, WinctlError};
use aegis_core::{windows_file, IngressPrimary, Mode, Settings};
use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};

fn remove_verified_binary(path: &Path, deadline: Instant) -> std::io::Result<()> {
    loop {
        match fs::remove_file(path) {
            Ok(()) => return Ok(()),
            Err(error)
                if matches!(error.raw_os_error(), Some(5 | 32 | 33))
                    && Instant::now() < deadline =>
            {
                // Windows ARM's XtaCache can retain an x64 image after its
                // process exits. Only wait for transient access/sharing locks;
                // never stop system services, weaken ACLs or schedule deletion
                // of a pathname that might belong to a future installation.
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(error) => {
                return Err(std::io::Error::new(
                    error.kind(),
                    format!(
                        "removing verified installed binary {}: {error}; file retained, retry uninstall after its holder releases it",
                        path.file_name().unwrap_or_default().to_string_lossy()
                    ),
                ));
            }
        }
    }
}

#[cfg(test)]
struct MachineFixture {
    path: PathBuf,
}
#[cfg(test)]
impl MachineFixture {
    fn new(label: &str) -> Self {
        assert!(
            super::is_elevated(),
            "Machine fixture requires an administrator"
        );
        let parent = ["ProgramData", "ProgramFiles"]
            .into_iter()
            .filter_map(std::env::var_os)
            .map(PathBuf::from)
            .find(|parent| windows_file::trusted_system_directory(parent).is_ok())
            .expect("Machine fixture requires an existing trusted ProgramData/ProgramFiles");
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = parent.join(format!(
            "AEGIS-Install-Fixture-{label}-{}-{nonce}",
            std::process::id()
        ));
        // Create a new child only. Existing parents are never adopted/re-ACLed.
        windows_file::create_machine_private_directory(&path).unwrap();
        let fixture = Self { path };
        windows_file::trusted_system_directory(fixture.path()).unwrap();
        fixture
    }

    fn path(&self) -> &Path {
        &self.path
    }
}
#[cfg(test)]
impl Drop for MachineFixture {
    fn drop(&mut self) {
        // The guard owns only the successfully create-new Machine child.
        if windows_file::trusted_system_directory(&self.path).is_ok() {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

#[derive(Args)]
pub(super) struct ClientArgs {
    #[command(subcommand)]
    command: ClientCommand,
}
#[derive(Subcommand)]
enum ClientCommand {
    /// Explicit local-terminal disclosure after installed custody/ACL checks; never logged.
    ShowSocksCredentials {
        #[arg(long)]
        root: PathBuf,
    },
    /// Record and compare installed tunnel service state across a manual reboot.
    RebootCheck(reboot::RebootArgs),
    /// Import an existing relay profile into a private Windows system-tunnel profile.
    PrepareConfig(operator::PrepareArgs),
    /// Validate this installation and start its owned service.
    Connect {
        #[arg(long)]
        root: PathBuf,
    },
    /// Stop this installation and explicitly remove its tunnel protection.
    Disconnect {
        #[arg(long)]
        root: PathBuf,
    },
    /// Inspect integrity, configuration, service, adapter and protection without connecting.
    Doctor {
        #[arg(long)]
        root: PathBuf,
    },
    Install(InstallArgs),
    /// Stage a verified version and switch the existing service, retaining rollback.
    Upgrade {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        package: PathBuf,
        #[command(flatten)]
        trust: package::trust::TrustArgs,
        #[command(flatten)]
        authenticode: package::AuthenticodePolicyArgs,
        #[arg(long)]
        new_root: PathBuf,
    },
    /// Return the service to the verified installation recorded during upgrade.
    Rollback {
        #[arg(long)]
        root: PathBuf,
    },
    Status {
        #[arg(long)]
        root: PathBuf,
    },
    Uninstall {
        #[arg(long)]
        root: PathBuf,
        /// Also take the self-signed certificate that signed this version's own
        /// tunnel driver out of the machine's Root and TrustedPublisher stores.
        #[arg(long)]
        remove_driver_certificate: bool,
    },
}
#[derive(Args)]
struct InstallArgs {
    #[arg(long)]
    package: PathBuf,
    #[command(flatten)]
    trust: package::trust::TrustArgs,
    #[command(flatten)]
    authenticode: package::AuthenticodePolicyArgs,
    #[arg(long)]
    config: PathBuf,
    /// Immutable v3 public profile; device identity remains outside version directories.
    #[arg(long)]
    device_online_bundle: Option<PathBuf>,
    /// New absolute directory. Existing installations are never overwritten.
    #[arg(long)]
    root: PathBuf,
    /// Register a managed service (LocalSystem for a system tunnel, otherwise LocalService).
    #[arg(long)]
    service: bool,
    #[arg(long, default_value = "AegisClient")]
    service_name: String,
    #[arg(long, requires = "service")]
    start: bool,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    schema: u32,
    manifest_sha256: String,
    #[serde(default)]
    publisher_signature_verified: bool,
    service: bool,
    binaries: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    license_files: BTreeMap<String, String>,
    /// Tunnel driver package this version brings, by file name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    driver: BTreeMap<String, String>,
    #[serde(default)]
    system_tunnel: bool,
    #[serde(default)]
    managed_online: bool,
    #[serde(default = "default_service_name")]
    service_name: String,
    /// Recorded when staging; later elevation must never promote a User receipt.
    #[serde(default)]
    access_policy: Option<InstallAccess>,
}
impl Receipt {
    fn access(&self) -> Result<InstallAccess, WinctlError> {
        InstallAccess::for_receipt(self.service, self.system_tunnel, self.access_policy)
    }
}
fn default_service_name() -> String {
    "AegisClient".into()
}
fn invalid(message: &str) -> WinctlError {
    WinctlError::ArtifactValidation(message.into())
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum InstallAccess {
    User,
    LocalService,
    Machine,
}
impl InstallAccess {
    fn for_profile(service: bool, system_tunnel: bool) -> Self {
        match (service, system_tunnel) {
            (true, true) => Self::Machine,
            (true, false) => Self::LocalService,
            (false, _) => Self::User,
        }
    }

    fn for_install(service: bool, system_tunnel: bool, elevated: bool) -> Self {
        if service {
            Self::for_profile(service, system_tunnel)
        } else if elevated {
            Self::Machine
        } else {
            Self::User
        }
    }

    fn for_receipt(
        service: bool,
        system_tunnel: bool,
        recorded: Option<Self>,
    ) -> Result<Self, WinctlError> {
        let legacy = Self::for_profile(service, system_tunnel);
        let access = recorded.unwrap_or(legacy);
        if (service && access != legacy)
            || (!service && access == Self::LocalService)
            || (system_tunnel && access != Self::Machine)
        {
            return Err(invalid("install access policy conflicts with profile"));
        }
        Ok(access)
    }

    fn validate_parent(self, root: &Path, elevated: bool) -> Result<(), WinctlError> {
        if self != Self::User || elevated {
            // A protected child can still be replaced through a writable
            // ancestor. LocalService SOCKS and LocalSystem tunnel services
            // therefore require the same administrator-owned ancestry.
            windows_file::trusted_system_directory(
                root.parent()
                    .ok_or_else(|| invalid("missing install parent"))?,
            )?;
        }
        Ok(())
    }

    fn validate_execution(self, root: &Path, elevated: bool) -> Result<(), WinctlError> {
        if self == Self::User && elevated {
            return Err(invalid(
                "elevated execution refuses a User-policy installation; stage a new Machine-policy installation",
            ));
        }
        self.validate_parent(root, elevated)?;
        for path in [root.to_path_buf(), root.join("bin"), root.join("config")] {
            if self != Self::User {
                windows_file::trusted_system_directory(&path)?;
            }
        }
        Ok(())
    }

    fn create_directory(self, path: &Path, service_write: bool) -> std::io::Result<()> {
        match self {
            Self::Machine => windows_file::create_machine_private_directory(path),
            Self::LocalService => windows_file::create_private_directory(path, true, service_write),
            Self::User => windows_file::create_private_directory(path, false, false),
        }
    }

    fn write_new(self, path: &Path, bytes: &[u8]) -> std::io::Result<()> {
        if self == Self::Machine {
            use std::io::Write;
            let mut file = windows_file::create_machine_private_file(path)?;
            file.write_all(bytes)?;
            file.sync_all()
        } else {
            windows_file::write_private_new(path, bytes, self == Self::LocalService)
        }
    }

    fn replace(self, path: &Path, bytes: &[u8]) -> std::io::Result<()> {
        if self == Self::Machine {
            windows_file::atomic_write_machine_private(path, bytes, true)
        } else {
            windows_file::atomic_write_private(path, bytes, true, self == Self::LocalService)
        }
    }

    fn validate_file(self, path: &Path) -> std::io::Result<()> {
        let file = fs::File::open(path)?;
        if self == Self::Machine {
            windows_file::validate_machine_private(&file)
        } else {
            windows_file::validate_private(&file, self == Self::LocalService)
        }
    }
}
fn validate_root(root: &Path) -> Result<(), WinctlError> {
    if !root.is_absolute() || root.parent().is_none() || root.to_string_lossy().contains('"') {
        return Err(invalid(
            "install root must be an absolute directory without quotes",
        ));
    }
    windows_file::reject_reparse_ancestry(root)?;
    Ok(())
}
type PreparedConfig = (Vec<u8>, BTreeMap<String, Vec<u8>>);
#[cfg(test)]
fn render_config(source: &Path, root: &Path) -> Result<PreparedConfig, WinctlError> {
    render_config_online(source, root, false)
}
mod render_source;
use render_source::render_config_online;
fn render_settings(
    cfg: &mut Settings,
    base: &Path,
    root: &Path,
) -> Result<PreparedConfig, WinctlError> {
    render_settings_online(cfg, base, root, false)
}
fn render_settings_online(
    cfg: &mut Settings,
    base: &Path,
    root: &Path,
    online: bool,
) -> Result<PreparedConfig, WinctlError> {
    render_source::validate_scope(cfg)?;
    let resolve = |p: &Path| {
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            base.join(p)
        }
    };
    let mut credentials = BTreeMap::new();
    if let Some(ca) = &mut cfg.relay.ca_cert {
        credentials.insert(
            "outer-ca.pem".into(),
            package::read_regular(&resolve(ca), 1024 * 1024)?,
        );
        *ca = root.join("config/outer-ca.pem");
    }
    if let Some(ca) = &mut cfg.relay.masque_ca_cert {
        credentials.insert(
            "masque-ca.pem".into(),
            package::read_regular(&resolve(ca), 1024 * 1024)?,
        );
        *ca = root.join("config/masque-ca.pem");
    }
    if let Some(inner) = &mut cfg.relay.inner_tls {
        inner.resolve_paths(base);
        aegis_core::secure_channel::Client::load(inner)
            .map_err(|_| invalid("inner TLS identity or trust rejected"))?;
        credentials.insert(
            "inner-ca.pem".into(),
            package::read_regular(&inner.server_ca, 1024 * 1024)?,
        );
        if online {
            let identity = inner
                .key
                .parent()
                .ok_or_else(|| invalid("identity directory missing"))?;
            if !identity.is_absolute()
                || identity.starts_with(root)
                || inner.key != identity.join("device.key")
                || inner.cert != identity.join("device.pem")
            {
                return Err(invalid(
                    "online device identity must remain outside installation versions",
                ));
            }
            windows_file::trusted_system_directory(identity)?;
        } else {
            credentials.insert(
                "device.pem".into(),
                package::read_regular(&inner.cert, 1024 * 1024)?,
            );
            // Keep an existing device identity; never generate a second device key.
            credentials.insert(
                "device-key.pem".into(),
                // Match the Windows TLS loader's service-readable private-file
                // policy. SOCKS service keys grant LocalService read-only access;
                // owner-only reads would reject those keys on connect/upgrade.
                // The handle check still rejects world access and service writes.
                aegis_core::secret_file::read_config(&inner.key, 1024 * 1024)?.to_vec(),
            );
        }
        inner.server_ca = root.join("config/inner-ca.pem");
        if !online {
            inner.cert = root.join("config/device.pem");
            inner.key = root.join("config/device-key.pem");
        }
    }
    cfg.ingress.wide.enabled = false;
    cfg.direct.state_path = root.join("state/brain.json");
    let config = toml::to_string_pretty(cfg).map_err(|_| invalid("config rendering failed"))?;
    Ok((config.into_bytes(), credentials))
}
fn install(args: InstallArgs) -> Result<Value, WinctlError> {
    install_staged(args, None)
}
/// `replaces` is the version an upgrade stages beside. That version keeps its
/// service and driver until the switch; a first installation registers both.
fn install_staged(args: InstallArgs, replaces: Option<&Receipt>) -> Result<Value, WinctlError> {
    let register = replaces.is_none();
    validate_root(&args.root)?;
    let elevated = super::is_elevated();
    if args.root.exists() {
        return Err(invalid(
            "install root already exists; use a new version directory",
        ));
    }
    if args.service && !elevated {
        return Err(invalid(
            "system service installation requires an administrator",
        ));
    }
    if register && args.service && service::query(&args.service_name)?["exists"] == true {
        return Err(invalid(
            "requested service already exists; preserve or uninstall it explicitly",
        ));
    }
    let (manifest_sha256, publisher_signature_verified) = args.trust.resolve(&args.package)?;
    let files =
        package::verify_for_install(&args.package, &manifest_sha256, args.authenticode.path())?;
    // Bind the typed license declaration to the same authenticated manifest,
    // never an independently mutable filename or inferred package path.
    let manifest_bytes = package::read_regular(&args.package.join("manifest.json"), 65536)?;
    if package::hash(&manifest_bytes) != manifest_sha256 {
        return Err(invalid("verified install manifest changed"));
    }
    let manifest: Value = serde_json::from_slice(&manifest_bytes)?;
    let project_licenses = match manifest.get("project_licenses") {
        None => false,
        Some(Value::Bool(value)) => *value,
        _ => return Err(invalid("installed project-license declaration rejected")),
    };
    let online = args.device_online_bundle.is_some();
    let (config, mut credentials) = render_config_online(&args.config, &args.root, online)?;
    // The kit decides the adapter; the source config cannot name another.
    let config = render_source::with_adapter(config, files.contains_key(package::wintun::DLL))?;
    if let Some(bundle) = &args.device_online_bundle {
        validate_root(bundle)?;
        if !args.service {
            return Err(invalid("online identity requires a managed service"));
        }
        for member in [
            "bundle.json",
            "outer-ca.pem",
            "inner-ca.pem",
            "device-ca.pem",
        ] {
            credentials.insert(
                format!("device-bundle/{member}"),
                package::read_regular(&bundle.join(member), 65536)?,
            );
        }
    }
    let rendered: Settings =
        toml::from_str(std::str::from_utf8(&config).map_err(|_| invalid("config encoding"))?)
            .map_err(|_| invalid("rendered config"))?;
    let system_tunnel = rendered.windows_tunnel.is_some();
    let access = InstallAccess::for_install(args.service, system_tunnel, elevated);
    if online && !system_tunnel {
        return Err(invalid(
            "managed Windows renewal requires a LocalSystem full tunnel",
        ));
    }
    access.validate_parent(&args.root, elevated)?;
    // Package verification pinned wintun.dll to the Wintun 0.14.1 release;
    // only a schema-21 kit can carry it.
    if system_tunnel && !elevated {
        return Err(invalid(
            "system tunnel installation requires administrator privileges",
        ));
    }
    let payload_plan =
        super::install_payload::plan(system_tunnel, project_licenses, &files).map_err(invalid)?;
    if payload_plan
        .license_names
        .iter()
        .any(|name| files[*name].len() > super::install_payload::license_size_limit(name))
    {
        return Err(invalid("installed project license exceeds its bound"));
    }
    let driver_files = driver::plan(system_tunnel, &files)?;
    boot_mode::require(&driver_files)?;
    if let Some(previous) = replaces {
        // No silent change of adapter inside an update: leaving the own
        // driver takes an uninstall, which removes its package and adapter.
        if !previous.driver.is_empty() && files.contains_key(package::wintun::DLL) {
            return Err(invalid(
                "this PC runs Frivane with its own driver; uninstall Frivane first, then install this Wintun kit",
            ));
        }
        driver::refuse_loss(previous, &driver_files)?;
    }
    // Validate all source bytes and scope before the first filesystem mutation.
    access.create_directory(&args.root, false)?;
    for name in ["bin", "config", "state"] {
        access.create_directory(&args.root.join(name), name == "state")?;
    }
    if online {
        access.create_directory(&args.root.join("config/device-bundle"), false)?;
    }
    let binary_names = payload_plan.binary_names;
    for name in binary_names {
        access.write_new(&args.root.join("bin").join(name), &files[*name])?;
    }
    if !payload_plan.license_names.is_empty() {
        access.create_directory(&args.root.join("licenses"), false)?;
        for name in payload_plan.license_names {
            access.write_new(&args.root.join("licenses").join(name), &files[*name])?;
        }
    }
    driver::stage(&args.root, access, &driver_files)?;
    for (name, bytes) in credentials {
        access.write_new(&args.root.join("config").join(name), &bytes)?;
    }
    let config_path = args.root.join("config/aegis.toml");
    access.write_new(&config_path, &config)?;
    let client = args.root.join("bin/aegis-client.exe");
    // Once the verified files exist, retain their ownership receipt before
    // executing preflight. A failed executable/preflight must still be
    // removable with the normal uninstall command, preserving private data.
    let receipt = Receipt {
        schema: 1,
        manifest_sha256,
        publisher_signature_verified,
        service: args.service,
        system_tunnel,
        managed_online: online,
        service_name: args.service_name.clone(),
        access_policy: Some(access),
        driver: driver::digests(&driver_files),
        license_files: payload_plan
            .license_names
            .iter()
            .map(|name| (name.to_string(), package::hash(&files[*name])))
            .collect(),
        binaries: binary_names
            .iter()
            .map(|name| (name.to_string(), package::hash(&files[*name])))
            .collect(),
    };
    access.write_new(
        &args.root.join("install.json"),
        &serde_json::to_vec_pretty(&receipt)?,
    )?;
    // Re-open the protected ancestry and owned files immediately before
    // executing staged bytes; staging-time checks are not execution checks.
    verify_installed(&args.root)?;
    let bundle = online.then(|| args.root.join("config/device-bundle"));
    preflight::run(
        &client,
        &config_path,
        bundle.as_deref(),
        // An upgrade stages beside the version that is still serving.
        !register && service::query(&args.service_name)?["state"] == "RUNNING",
    )?;
    // The driver comes first: a computer whose Windows refuses the package is
    // neither blocked nor left with a service that cannot open its adapter.
    let added_driver = (register && system_tunnel)
        .then(|| driver::install(&args.root, &verify_installed(&args.root)?))
        .transpose()?;
    let undo = |error| driver::undo(added_driver.as_ref(), error);
    if args.service && register {
        verify_installed(&args.root).map_err(undo)?;
        let bin_path =
            service::command_line(&client, &config_path, bundle.as_deref()).map_err(undo)?;
        startup_protection::arm(&args.root, &rendered).map_err(undo)?;
        if let Err(error) = service::run(ServiceCommand::Install(ServiceInstallArgs {
            service_name: args.service_name.clone(),
            display_name: "AEGIS Client".into(),
            bin_path,
            start: if system_tunnel { "auto" } else { "demand" }.into(),
            system_tunnel,
        })) {
            // No service exists that could ever lift this block again.
            return Err(undo(startup_protection::release_unregistered(
                &client, &rendered, error,
            )));
        }
        if args.start {
            verify_installed(&args.root)?;
            service::run(ServiceCommand::Start(ServiceNameArg {
                service_name: args.service_name.clone(),
            }))?;
        }
    }
    Ok(
        json!({"ok":true,"root":args.root,"profile":if system_tunnel{"system-tunnel"}else{"socks-relay"},"service":args.service,
        "config":config_path,"client":client,"signed_release":false,
        "custom_wfp_driver_installed":false,"tunnel_driver":added_driver.as_ref().map(driver::Exchange::report),
        "kill_switch_active":args.start && rendered.windows_tunnel.as_ref().is_some_and(|t|t.kill_switch)}),
    )
}
fn verify_installed(root: &Path) -> Result<Receipt, WinctlError> {
    let value = receipt(root)?;
    let access = value.access()?;
    access.validate_execution(root, super::is_elevated())?;
    for name in ["install.json", "config/aegis.toml"] {
        access.validate_file(&root.join(name))?;
    }
    for (name, digest) in &value.binaries {
        access.validate_file(&root.join("bin").join(name))?;
        if package::hash(&package::read_regular(
            &root.join("bin").join(name),
            256 * 1024 * 1024,
        )?) != *digest
        {
            return Err(invalid("installed version integrity rejected"));
        }
    }
    for (name, digest) in &value.license_files {
        let path = root.join("licenses").join(name);
        access.validate_file(&path)?;
        if package::hash(&package::read_regular(
            &path,
            super::install_payload::license_size_limit(name) as u64,
        )?) != *digest
        {
            return Err(invalid("installed project-license integrity rejected"));
        }
    }
    driver::verify(root, &value)?;
    Ok(value)
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rollback {
    schema: u32,
    previous_root: PathBuf,
    previous_manifest: String,
}
/// The old root's routes were not recovered or its driver was not replaced, so
/// the switch stops before touching the service binary. Restore the previous
/// service when it was running. If it cannot run, this explicit operator
/// command must not leave a stopped tunnel behind the persistent block: remove
/// the old root's own block. A crash or a plain service stop never takes this path.
fn abandon_switch(
    service_name: &str,
    from: &Path,
    running: bool,
    step: &str,
    error: WinctlError,
) -> WinctlError {
    use aegis_core::windows_tunnel::firewall;
    let restarted = running && service::auto_start_then_start(service_name).is_ok();
    if restarted {
        return invalid(&format!("{step}; previous service restored: {error}"));
    }
    let unblocked = firewall::disconnect_owned(&from.join("bin/aegis-client.exe"));
    invalid(&format!(
        "{step}: {error}; previous service not running; \
         network protection removed: {unblocked:?}; run client disconnect to retry route recovery"
    ))
}
/// `handover` says what the next version may know of the block: an upgrade
/// hands it the full plan, a rollback only the layers every build knows.
fn switch_service(from: &Path, to: &Path, handover: Handover) -> Result<Value, WinctlError> {
    let old = verify_installed(from)?;
    let new = verify_installed(to)?;
    if !old.service
        || !new.service
        || old.system_tunnel != new.system_tunnel
        || old.managed_online != new.managed_online
        || old.service_name != new.service_name
    {
        return Err(invalid("version switch requires matching service profiles"));
    }
    service::require_binary_in(&old.service_name, &from.join("bin/aegis-client.exe"))?;
    let running = service::query(&old.service_name)?["state"] == "RUNNING";
    // Between the restarts of a failing tunnel the state reads STOPPED. The
    // operator still wants it connected, and an update may be its repair.
    let retry = !running && old.system_tunnel && service::starts_automatically(&old.service_name)?;
    let mut routes = None;
    let mut driver_exchange: Option<driver::Exchange> = None;
    if old.system_tunnel {
        driver::can_switch((from, &old), (to, &new))?;
        service::disable_then_stop(&old.service_name)?;
        // A stopped old service can still own committed relay host routes.
        // Drain its exact journal while it is the SCM owner; never let the
        // new root adopt or silently ignore those routes.
        let recovered = (|| -> Result<_, WinctlError> {
            use aegis_core::windows_tunnel::lifecycle;
            let _exclusive = lifecycle::Exclusive::acquire()?;
            Ok(lifecycle::recover_routes(&lifecycle::journal_path(
                &from.join("config/aegis.toml"),
            ))?)
        })();
        match recovered {
            Ok(recovery) => routes = Some(recovery),
            Err(error) => {
                return Err(abandon_switch(
                    &old.service_name,
                    from,
                    running,
                    "previous tunnel routes were not recovered",
                    error,
                ))
            }
        }
        match driver::switch((from, &old), (to, &new)) {
            Ok(exchange) => driver_exchange = Some(exchange),
            Err(error) => {
                return Err(abandon_switch(
                    &old.service_name,
                    from,
                    running,
                    "version not switched",
                    error,
                ))
            }
        }
    } else {
        service::run(ServiceCommand::Stop(ServiceNameArg {
            service_name: old.service_name.clone(),
        }))?;
    }
    if let Err(error) = service::replace_binary(
        &old.service_name,
        &to.join("bin/aegis-client.exe"),
        &to.join("config/aegis.toml"),
        new.managed_online
            .then(|| to.join("config/device-bundle"))
            .as_deref(),
    ) {
        let error = driver::undo(driver_exchange.as_ref(), error);
        if (running || retry) && old.system_tunnel {
            service::auto_start_then_start(&old.service_name)?;
        }
        return Err(error);
    }
    if old.system_tunnel {
        // The kept block still names the old program. Without this step the new
        // version could neither lift it on disconnect nor reach its servers.
        startup_protection::adopt(from, to, handover)?;
    }
    let start_error = retry
        .then(|| service::auto_start_then_start(&old.service_name).err())
        .flatten()
        .map(|error| error.to_string());
    if running {
        let start = if old.system_tunnel {
            service::auto_start_then_start(&old.service_name)
        } else {
            service::run(ServiceCommand::Start(ServiceNameArg {
                service_name: old.service_name.clone(),
            }))
        };
        if let Err(error) = start {
            if old.system_tunnel {
                service::disable_then_stop(&old.service_name)?;
            } else {
                service::run(ServiceCommand::Stop(ServiceNameArg {
                    service_name: old.service_name.clone(),
                }))?;
            }
            service::replace_binary(
                &old.service_name,
                &from.join("bin/aegis-client.exe"),
                &from.join("config/aegis.toml"),
                old.managed_online
                    .then(|| from.join("config/device-bundle"))
                    .as_deref(),
            )?;
            if old.system_tunnel {
                // The block now names the new program and may hold layers
                // the previous version does not know.
                startup_protection::adopt(to, from, Handover::Common)?;
            }
            let error = driver::undo(driver_exchange.as_ref(), error);
            if old.system_tunnel {
                service::auto_start_then_start(&old.service_name)?;
            } else {
                service::run(ServiceCommand::Start(ServiceNameArg {
                    service_name: old.service_name.clone(),
                }))?;
            }
            return Err(invalid(&format!(
                "new version failed; previous service restored: {error}"
            )));
        }
    }
    Ok(
        json!({"ok":true,"active_root":to,"previous_root":from,"running":running || (retry && start_error.is_none()),
        "start_error":start_error,"previous_version_preserved":true,"previous_routes":routes,
        "tunnel_driver":driver_exchange.as_ref().map(driver::Exchange::report)}),
    )
}
#[derive(Default)]
struct Removed {
    active: bool,
    routes: Option<aegis_core::windows_tunnel::lifecycle::RouteRelease>,
    driver: crate::install_payload::driver_package::Change,
}
/// Stop this installation for good and lift its block. An inactive version or
/// a failed staging directory leaves the service of another version alone.
fn remove_service(root: &Path, receipt: &Receipt) -> Result<Removed, WinctlError> {
    use aegis_core::windows_tunnel::{firewall, lifecycle};
    let client = root.join("bin/aegis-client.exe");
    if receipt.service {
        // The actual SCM executable path decides, not this shared name.
        if service::binding(&receipt.service_name, &client)? == service::Binding::Another {
            return Ok(Removed::default());
        }
        // Stopped for good, but still registered: a pending deletion held up
        // by another program must not keep the PC offline.
        service::disable_then_stop(&receipt.service_name)?;
    }
    let mut routes = None;
    let mut driver = Default::default();
    if receipt.system_tunnel {
        // Unfinished route recovery must not leave the block behind.
        let (release, _) = crate::tunnel::release_network(
            &lifecycle::journal_path(&root.join("config/aegis.toml")),
            || firewall::disconnect_owned(&client),
        )?;
        routes = Some(release);
        // The computer is online by now. A package that Windows refuses to
        // drop stops here with the service still registered but disabled, so
        // the same command can be repeated.
        driver = self::driver::remove(root, receipt)?;
    }
    if receipt.service {
        service::run(ServiceCommand::Uninstall(ServiceNameArg {
            service_name: receipt.service_name.clone(),
        }))?;
    }
    Ok(Removed {
        active: true,
        routes,
        driver,
    })
}
fn receipt(root: &Path) -> Result<Receipt, WinctlError> {
    validate_root(root)?;
    let raw = aegis_core::secret_file::read_config(&root.join("install.json"), 65536)?;
    let receipt: Receipt = serde_json::from_slice(&raw)?;
    let binary_names = receipt
        .binaries
        .keys()
        .map(String::as_str)
        .collect::<Vec<_>>();
    let current_binaries = binary_names == ["aegis-client.exe", "aegis-winctl.exe"]
        || binary_names == package::desktop::INSTALLED_NAMES
        // The Wintun kit (schema 21): its DLL never comes with an own driver.
        || (binary_names == package::desktop::WINTUN_INSTALLED_NAMES
            && receipt.driver.is_empty()
            && receipt.license_files.contains_key(package::wintun::LICENSE));
    // A historical system-tunnel receipt still names the removed driver so
    // uninstall can delete those owned files. New installs do not write it.
    let historical_driver = receipt.system_tunnel
        && binary_names
            == [
                "WINTUN-LICENSE.txt",
                "aegis-client.exe",
                "aegis-winctl.exe",
                "wintun.dll",
            ];
    if receipt.schema != 1 || !(current_binaries || historical_driver) {
        return Err(invalid("install receipt rejected"));
    }
    super::install_payload::validate_license_receipt(&receipt.license_files).map_err(invalid)?;
    driver::validate_receipt(&receipt)?;
    receipt.access()?;
    Ok(receipt)
}
pub(super) fn run(args: ClientArgs) -> Result<Value, WinctlError> {
    match args.command {
        ClientCommand::ShowSocksCredentials { root } => socks_credentials::show(&root),
        ClientCommand::RebootCheck(args) => reboot::run(args),
        ClientCommand::PrepareConfig(args) => operator::prepare(args),
        ClientCommand::Connect { root } => operator::connect(&root),
        ClientCommand::Disconnect { root } => operator::disconnect(&root),
        ClientCommand::Doctor { root } => operator::doctor(&root),
        ClientCommand::Install(args) => install(args),
        ClientCommand::Upgrade {
            root,
            package,
            trust,
            authenticode,
            new_root,
        } => upgrade::run(root, package, trust, authenticode, new_root),
        ClientCommand::Rollback { root } => {
            verify_installed(&root)?;
            let value: Rollback = serde_json::from_slice(&aegis_core::secret_file::read_config(
                &root.join("rollback.json"),
                65536,
            )?)?;
            if value.schema != 1
                || verify_installed(&value.previous_root)?.manifest_sha256
                    != value.previous_manifest
            {
                return Err(invalid("rollback identity rejected"));
            }
            switch_service(&root, &value.previous_root, Handover::Common)
        }
        ClientCommand::Status { root } => {
            let receipt = receipt(&root)?;
            let mut binaries = BTreeMap::new();
            for (name, hash) in receipt.binaries {
                let valid = package::read_regular(&root.join("bin").join(&name), 256 * 1024 * 1024)
                    .map(|bytes| package::hash(&bytes) == hash)
                    .unwrap_or(false);
                binaries.insert(name, valid);
            }
            let mut license_files = BTreeMap::new();
            for (name, hash) in receipt.license_files {
                let valid = package::read_regular(
                    &root.join("licenses").join(&name),
                    super::install_payload::license_size_limit(&name) as u64,
                )
                .map(|bytes| package::hash(&bytes) == hash)
                .unwrap_or(false);
                license_files.insert(name, valid);
            }
            Ok(
                json!({"ok":true,"root":root,"binaries":binaries,"license_files":license_files,"service":if receipt.service { service::query(&receipt.service_name)? } else { Value::Null }}),
            )
        }
        ClientCommand::Uninstall {
            root,
            remove_driver_certificate,
        } => retire::uninstall(&root, remove_driver_certificate),
    }
}
#[cfg(test)]
mod tests;
