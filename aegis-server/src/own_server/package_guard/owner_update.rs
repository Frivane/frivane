//! Root-owned owner-update journal: preserve P0, never infer P1 or rewind security state.
use super::*;

#[derive(clap::Args, Debug, Default)]
pub(crate) struct PreserveRequest {
    #[arg(long)]
    preserve_advertise: Option<String>,
    #[arg(long)]
    preserve_relay_port: Option<u16>,
    #[arg(long)]
    preserve_enroll_port: Option<u16>,
    #[arg(long)]
    preserve_product_mode: Option<String>,
}

impl PreserveRequest {
    fn check(&self, state: &Value) -> Result<()> {
        ensure!(self.preserve_advertise.as_deref()==state["advertise"].as_str()
            && self.preserve_advertise.is_some()
            && self.preserve_relay_port.is_some_and(|port|port>0)
            && self.preserve_enroll_port.is_some_and(|port|port>0)
            && self.preserve_relay_port.map(u64::from)==state["relay_port"].as_u64()
            && self.preserve_enroll_port.map(u64::from)==state["enroll_port"].as_u64()
            && self.preserve_product_mode.as_deref()==state["product_mode"].as_str()
            && self.preserve_product_mode.is_some(),
            "update cannot change owner address/ports/mode; use explicit migration; existing server untouched");
        Ok(())
    }
}

const NAME: &str = "owner-update.json";
// Keep the owner-migration admission input inside the server source closure.
// After any installer edit, update this pin; the canonical-source test checks it.
const INSTALLED_INSTALLER_SHA256: &str =
    "cf33006f743c134e0508da81d6c9bbe06ba1cd450e429254e2efa04eef95d069";

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Prepared,
    Preserved,
    Committed,
    Recovering,
    P0Restored,
    RecoveryRequired,
}

const FILES: [&str; 6] = [
    "server.toml",
    "authority.toml",
    "bundle/bundle.json",
    "bundle/outer-ca.pem",
    "bundle/inner-ca.pem",
    "bundle/device-ca.pem",
];
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileMode {
    name: String,
    gid: u32,
    mode: u32,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Saved {
    schema: String,
    manifest_sha256: String,
    server_sha256: String,
    profile_sha256: String,
    profile_hex: String,
    ca_hex: String,
    server_config_hex: String,
    authority_config_hex: String,
    phase: Phase,
    files: Vec<FileMode>,
}

struct Layout {
    root: PathBuf,
    etc: PathBuf,
    policy: PathBuf,
}
impl Layout {
    fn installed(guard: &Guard) -> Self {
        Self {
            root: guard.root.clone(),
            etc: "/etc/aegis-own".into(),
            policy: guard.policy_root.clone(),
        }
    }
}

pub(super) fn aware_installer(hash: &str) -> bool {
    hash == INSTALLED_INSTALLER_SHA256
}

fn read_saved(layout: &Layout) -> Result<Option<Saved>> {
    let path = layout.policy.join(NAME);
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
        _ => {}
    }
    let bytes = aegis_core::secret_file::read_config(&path, 1024 * 1024)?;
    let saved: Saved = serde_json::from_slice(&bytes)?;
    ensure!(
        saved.schema == "aegis.own-server.owner-update.v1",
        "owner update state unknown"
    );
    ensure!(
        saved.files.len() == FILES.len()
            && saved
                .files
                .iter()
                .zip(FILES)
                .all(|(m, n)| m.name == n && matches!(m.mode, 0o600 | 0o640 | 0o644)),
        "owner file roster/custody invalid"
    );
    for value in [
        &saved.profile_hex,
        &saved.ca_hex,
        &saved.server_config_hex,
        &saved.authority_config_hex,
    ] {
        ensure!(value.len() <= 2 * 65536, "saved owner file exceeds bound");
        hex::decode(value)?;
    }
    ensure!(
        aegis_own_server_policy::profile_digest(
            &hex::decode(&saved.profile_hex)?,
            &hex::decode(&saved.ca_hex)?
        ) == saved.profile_sha256,
        "saved P0 identity is corrupt; refusing recovery"
    );
    Ok(Some(saved))
}

fn write_saved(layout: &Layout, saved: &Saved) -> Result<()> {
    let path = layout.policy.join(NAME);
    aegis_core::secret_file::trusted_parent(&path)?;
    let bytes = serde_json::to_vec(saved)?;
    ensure!(bytes.len() <= 1024 * 1024, "owner snapshot exceeds bound");
    let mut stage = tempfile::NamedTempFile::new_in(&layout.policy)?;
    stage.write_all(&bytes)?;
    stage.as_file().sync_all()?;
    stage.persist(path).map_err(|e| e.error)?;
    File::open(&layout.policy)?.sync_all()?;
    Ok(())
}

fn public(path: &Path) -> Result<Vec<u8>> {
    Ok(super::public_state::read(path)?)
}

fn capture(
    layout: &Layout,
    manifest: &ReleaseManifest,
    digest: &str,
    request: &PreserveRequest,
) -> Result<Option<Saved>> {
    let state: Option<Value> = read_at(&layout.root, "state.json")?;
    let previous = read_saved(layout)?;
    let Some(state) = state else {
        ensure!(
            previous.is_none(),
            "owner state lost; explicit recovery required"
        );
        return Ok(None);
    };
    request.check(&state)?;
    ensure!(
        aware_installer(&manifest.installer_sha256),
        "owner migration needs the matching P0-preserving installer; existing server untouched"
    );
    if let Some(saved) = previous {
        if saved.manifest_sha256 == digest {
            verify(layout, &saved)?;
            return Ok(Some(saved));
        }
        ensure!(
            saved.phase == Phase::Committed,
            "finish the exact pending owner update; no silent rollback"
        );
    }
    ensure!(
        read_at::<Value>(&layout.root, "journal.json")?.is_none(),
        "recover existing installer journal before capturing P0"
    );
    let profile = public(&layout.etc.join("bundle/bundle.json"))?;
    let ca = public(&layout.etc.join("bundle/outer-ca.pem"))?;
    for member in ["inner-ca.pem", "device-ca.pem"] {
        ensure!(
            public(&layout.etc.join("bundle").join(member))? == ca,
            "split-root bundle requires explicit owner migration"
        );
    }
    ensure!(
        public(&layout.etc.join("ca.pem"))? == ca,
        "installed CA differs from P0 roots"
    );
    let profile_sha256 = aegis_own_server_policy::profile_digest(&profile, &ca);
    ensure!(
        state["profile_sha256"] == profile_sha256,
        "installed P0 identity differs from state"
    );
    let files = capture_modes(layout)?;
    let saved = Saved {
        schema: "aegis.own-server.owner-update.v1".into(),
        manifest_sha256: digest.into(),
        server_sha256: manifest.server_sha256.clone(),
        profile_sha256,
        profile_hex: hex::encode(profile),
        ca_hex: hex::encode(ca),
        server_config_hex: hex::encode(public(&layout.etc.join("server.toml"))?),
        authority_config_hex: hex::encode(public(&layout.etc.join("authority.toml"))?),
        phase: Phase::Prepared,
        files,
    };
    write_saved(layout, &saved)?;
    Ok(Some(saved))
}

fn capture_modes(layout: &Layout) -> Result<Vec<FileMode>> {
    let mut files = Vec::new();
    for name in FILES {
        let m = fs::symlink_metadata(layout.etc.join(name))?;
        ensure!(
            m.is_file()
                && m.uid() == unsafe { libc::geteuid() }
                && m.nlink() == 1
                && matches!(m.mode() & 0o7777, 0o600 | 0o640 | 0o644),
            "owner file custody invalid"
        );
        files.push(FileMode {
            name: name.into(),
            gid: m.gid(),
            mode: m.mode() & 0o7777,
        });
    }
    Ok(files)
}

fn verify(layout: &Layout, saved: &Saved) -> Result<()> {
    for file in &saved.files {
        let meta = fs::symlink_metadata(layout.etc.join(&file.name))?;
        ensure!(
            meta.gid() == file.gid && meta.mode() & 0o7777 == file.mode,
            "owner file custody changed; explicit recovery required"
        );
    }
    ensure!(
        hex::encode(public(&layout.etc.join("ca.pem"))?) == saved.ca_hex,
        "installed CA differs from saved P0"
    );
    ensure!(
        hex::encode(public(&layout.etc.join("bundle/bundle.json"))?) == saved.profile_hex,
        "P0 changed; owner recovery required"
    );
    for member in ["outer-ca.pem", "inner-ca.pem", "device-ca.pem"] {
        ensure!(
            hex::encode(public(&layout.etc.join("bundle").join(member))?) == saved.ca_hex,
            "P0 root changed; owner recovery required"
        );
    }
    ensure!(
        hex::encode(public(&layout.etc.join("server.toml"))?) == saved.server_config_hex
            && hex::encode(public(&layout.etc.join("authority.toml"))?)
                == saved.authority_config_hex,
        "installed owner config changed; not restoring guessed state"
    );
    Ok(())
}

fn preserve(layout: &Layout, digest: &str, profile: &str) -> Result<()> {
    let mut saved = read_saved(layout)?.context("owner update was not prepared")?;
    ensure!(
        saved.manifest_sha256 == digest && saved.profile_sha256 == profile,
        "owner update binding changed"
    );
    if let Err(error) = verify(layout, &saved) {
        saved.phase = Phase::RecoveryRequired;
        write_saved(layout, &saved)?;
        return Err(error);
    }
    saved.phase = Phase::Preserved;
    write_saved(layout, &saved)
}

pub(super) fn prepare(
    guard: &Guard,
    manifest: &ReleaseManifest,
    digest: &str,
    request: &PreserveRequest,
) -> Result<()> {
    if guard.root == Path::new(ROOT) {
        let layout = Layout::installed(guard);
        if guard
            .floor()?
            .is_some_and(|f| f.pending && f.owner_update_required)
        {
            ensure!(
                read_saved(&layout)?.is_some(),
                "pending owner snapshot lost; refusing recapture or silent rollback"
            );
        }
        capture(&layout, manifest, digest, request)?;
    }
    Ok(())
}

pub(super) fn snapshot(guard: &Guard) -> Result<Value> {
    let saved = read_saved(&Layout::installed(guard))?;
    Ok(match saved {
        None => Value::Null,
        Some(saved) => json!({"phase":saved.phase,
        "profile_sha256":saved.profile_sha256,"profile_hex":saved.profile_hex,"ca_hex":saved.ca_hex}),
    })
}

pub(super) fn finish(guard: &Guard, digest: &str) -> Result<()> {
    if guard.root != Path::new(ROOT) {
        return Ok(());
    }
    let layout = Layout::installed(guard);
    finish_value(&layout, digest)
}

fn finish_value(layout: &Layout, digest: &str) -> Result<()> {
    if let Some(mut saved) = read_saved(layout)? {
        ensure!(
            saved.manifest_sha256 == digest,
            "owner update reservation differs"
        );
        ensure!(
            matches!(saved.phase, Phase::Preserved | Phase::Committed),
            "owner update preservation not confirmed"
        );
        verify(layout, &saved)?;
        saved.phase = Phase::Committed;
        write_saved(layout, &saved)?;
    }
    Ok(())
}

pub(super) fn check_finish(guard: &Guard, digest: &str) -> Result<()> {
    if guard.root != Path::new(ROOT) {
        return Ok(());
    }
    let layout = Layout::installed(guard);
    let saved = read_saved(&layout)?;
    ensure!(
        !guard.floor()?.is_some_and(|f| f.owner_update_required) || saved.is_some(),
        "required owner snapshot lost"
    );
    if let Some(saved) = saved {
        ensure!(
            saved.manifest_sha256 == digest
                && matches!(saved.phase, Phase::Preserved | Phase::Committed),
            "owner update preservation not confirmed"
        );
        let state: Value = guard
            .read("state.json")?
            .context("owner installed state missing")?;
        ensure!(
            state["profile_sha256"] == saved.profile_sha256,
            "installed state no longer names the saved P0"
        );
        verify(&layout, &saved)?;
    }
    Ok(())
}

pub(crate) fn preserve_installed(profile: &str) -> Result<Value> {
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "owner update requires root"
    );
    ensure!(
        std::env::current_exe()?.canonicalize()? == Path::new("/opt/aegis-own/bin/aegis-server"),
        "use installed candidate"
    );
    let guard = Guard::open(Path::new(ROOT), Path::new(POLICY_ROOT))?;
    let floor = guard.floor()?.context("owner update floor missing")?;
    ensure!(
        floor.pending && self_sha256()? == floor.server_sha256,
        "owner update candidate is not reserved"
    );
    let layout = Layout::installed(&guard);
    ensure!(
        read_saved(&layout)?
            .context("owner snapshot missing")?
            .server_sha256
            == floor.server_sha256,
        "owner snapshot candidate differs"
    );
    preserve(&layout, &floor.manifest_sha256, profile)?;
    Ok(
        json!({"schema":"aegis.own-server.owner-update.v1","phase":"preserved","preserves_p0":true,
        "message":"P0 profile and config preserved; no IP/path transition or device adoption claimed."}),
    )
}

pub(crate) fn status() -> Result<Value> {
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "owner status requires root"
    );
    let guard = Guard::open(Path::new(ROOT), Path::new(POLICY_ROOT))?;
    status_value(&Layout::installed(&guard))
}

fn status_value(layout: &Layout) -> Result<Value> {
    let saved = read_saved(layout)?;
    let floor: Option<Floor> = read_at(&layout.policy, "package-floor.json")?;
    let missing = saved.is_none() && floor.as_ref().is_some_and(|f| f.owner_update_required);
    let profile = saved.as_ref().map(|s| s.profile_sha256.clone());
    let (phase,message)=match saved {
        None if missing=>("recovery_required","Required owner snapshot is missing. Do not recapture unknown files or reset the package floor; restore the exact root-owned journal from an independently verified backup."),
        None=>("not_started","No owner update pending; existing profile has not been migrated."),
        Some(saved) if verify(layout,&saved).is_err()=>("recovery_required","P0/config differs from the saved plan. Stop and inspect; no automatic rollback or alias reopening."),
        Some(saved)=>match saved.phase {
            Phase::Prepared=>("prepared","P0 is saved; retry the exact signed package. Do not create another plan."),
            Phase::Preserved=>("preserved","P0/config retained; package finalization not yet confirmed. Retry exact package/status."),
            Phase::Committed=>("committed","Package committed with unchanged P0. Device/IP profile migration is a separate explicit action."),
            Phase::Recovering=>("recovering","Explicit P0 recovery was interrupted; retry the same confirmed recovery. No security floor was reset."),
            Phase::P0Restored=>("p0_restored","Known P0 files restored explicitly; verify/restart and retry the exact package. Connectivity is not yet confirmed."),
            Phase::RecoveryRequired=>("recovery_required","Explicit owner recovery/retry is required; no silent rollback performed."),
        }
    };
    Ok(
        json!({"schema":"aegis.own-server.owner-update.v1","phase":phase,"message":message,"profile_sha256":profile,
        "package_pending":floor.as_ref().is_some_and(|f|f.pending),"installed_acceptance":false}),
    )
}

fn recover(layout: &Layout, digest: &str, confirm: &str, route_epoch: bool) -> Result<()> {
    let mut saved = read_saved(layout)?.context("owner update not prepared")?;
    ensure!(
        saved.manifest_sha256 == digest
            && saved.profile_sha256 == confirm
            && saved.phase != Phase::Committed,
        "recovery confirmation/reservation differs or package already committed"
    );
    ensure!(
        hex::encode(public(&layout.etc.join("ca.pem"))?) == saved.ca_hex,
        "CA changed: P0 recovery cannot reset trust"
    );
    let cfg: crate::config::ServerConfig = toml::from_str(std::str::from_utf8(&hex::decode(
        &saved.server_config_hex,
    )?)?)?;
    cfg.validate_auth_tokens()?;
    ensure!(
        !route_epoch,
        "route epoch recovery requires its own explicit workflow; no retired route may reopen"
    );
    let authority: crate::enrollment_service::AuthorityConfig = toml::from_str(
        std::str::from_utf8(&hex::decode(&saved.authority_config_hex)?)?,
    )?;
    ensure!(
        authority.issuer.profile_sha256 == saved.profile_sha256,
        "saved authority differs from P0"
    );
    saved.phase = Phase::Recovering;
    write_saved(layout, &saved)?;
    for file in &saved.files {
        let encoded = match file.name.as_str() {
            "server.toml" => &saved.server_config_hex,
            "authority.toml" => &saved.authority_config_hex,
            "bundle/bundle.json" => &saved.profile_hex,
            _ => &saved.ca_hex,
        };
        restore_file(&layout.etc.join(&file.name), &hex::decode(encoded)?, file)?;
    }
    verify(layout, &saved)?;
    saved.phase = Phase::P0Restored;
    write_saved(layout, &saved)
}

fn restore_file(path: &Path, bytes: &[u8], saved: &FileMode) -> Result<()> {
    use std::os::fd::AsRawFd;
    let parent = aegis_core::secret_file::trusted_parent(path)?;
    match fs::symlink_metadata(path) {
        Ok(m) => ensure!(
            m.is_file() && m.uid() == unsafe { libc::geteuid() } && m.nlink() == 1,
            "recovery target aliased/foreign"
        ),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let mut stage = tempfile::NamedTempFile::new_in(&parent)?;
    if stage.as_file().metadata()?.gid() != saved.gid {
        ensure!(
            unsafe { libc::fchown(stage.as_file().as_raw_fd(), libc::geteuid(), saved.gid) } == 0,
            "recovery group restore refused"
        );
    }
    stage
        .as_file()
        .set_permissions(fs::Permissions::from_mode(saved.mode))?;
    stage.write_all(bytes)?;
    stage.as_file().sync_all()?;
    stage.persist(path).map_err(|e| e.error)?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

pub(crate) fn recover_installed(confirm: &str) -> Result<Value> {
    let _operation = super::super::renewal_job::lock()?;
    let guard = Guard::open(Path::new(ROOT), Path::new(POLICY_ROOT))?;
    let floor = guard.floor()?.context("owner floor missing")?;
    ensure!(
        floor.pending && self_sha256()? == floor.server_sha256,
        "use the exact reserved signed candidate for recovery"
    );
    let mut epoch = false;
    for path in [
        crate::own_server_routes::STATE_FILE,
        crate::own_server_routes::PLAN_FILE,
    ] {
        match fs::symlink_metadata(path) {
            Ok(_) => epoch = true,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    recover(
        &Layout::installed(&guard),
        &floor.manifest_sha256,
        confirm,
        epoch,
    )?;
    status_value(&Layout::installed(&guard))
}

#[cfg(test)]
mod tests;
