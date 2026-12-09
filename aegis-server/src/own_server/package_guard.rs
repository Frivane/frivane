//! Root-local monotonic package floor. Never rolls back with installer backups.
use super::*;
use aegis_own_server_policy::{
    build_floor::admit_build,
    manifest::{ReleaseManifest, SignedReleaseManifest, GUARDED_FORMAT},
};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

const ROOT: &str = "/var/lib/aegis-own";
const POLICY_ROOT: &str = "/var/lib/aegis-own-package-policy";

mod owner_update;
mod public_state;
pub(super) use owner_update::{
    preserve_installed, recover_installed, status as owner_update_status, PreserveRequest,
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Floor {
    schema: String,
    build_number: u64,
    manifest_sha256: String,
    server_sha256: String,
    version: String,
    signing_key_id: String,
    pending: bool,
    #[serde(default)]
    owner_update_required: bool,
}

struct Guard {
    root: PathBuf,
    policy_root: PathBuf,
    _lock: File,
}

impl Guard {
    fn open(root: &Path, policy_root: &Path) -> Result<Self> {
        if !root.exists() {
            fs::DirBuilder::new().mode(0o751).create(root)?;
            File::open(root.parent().context("product parent missing")?)?.sync_all()?;
        }
        if !policy_root.exists() {
            fs::DirBuilder::new().mode(0o700).create(policy_root)?;
            File::open(policy_root.parent().context("policy parent missing")?)?.sync_all()?;
        }
        let path = policy_root.join("package-update.lock");
        aegis_core::secret_file::trusted_parent(&path)?;
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(&path)?;
        let meta = file.metadata()?;
        ensure!(
            meta.is_file()
                && meta.nlink() == 1
                && meta.mode() & 0o077 == 0
                && meta.uid() == unsafe { libc::geteuid() },
            "package lock custody refused"
        );
        ensure!(
            unsafe {
                libc::flock(
                    std::os::fd::AsRawFd::as_raw_fd(&file),
                    libc::LOCK_EX | libc::LOCK_NB,
                )
            } == 0,
            "another package guard operation is active"
        );
        Ok(Self {
            root: root.into(),
            policy_root: policy_root.into(),
            _lock: file,
        })
    }
    fn read<T: serde::de::DeserializeOwned>(&self, name: &str) -> Result<Option<T>> {
        read_at(self.directory(name), name)
    }
    fn directory(&self, name: &str) -> &Path {
        if name == "package-floor.json" {
            &self.policy_root
        } else {
            &self.root
        }
    }
    fn write(&self, name: &str, value: &impl Serialize) -> Result<()> {
        let parent = self.directory(name);
        let mut staging = tempfile::NamedTempFile::new_in(parent)?;
        if name == "state.json" {
            staging
                .as_file()
                .set_permissions(fs::Permissions::from_mode(0o644))?;
        }
        let bytes = serde_json::to_vec(value)?;
        ensure!(bytes.len() <= 65536, "package guard record exceeds bound");
        staging.write_all(&bytes)?;
        staging.as_file().sync_all()?;
        staging.persist(parent.join(name)).map_err(|e| e.error)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    }
    fn floor(&self) -> Result<Option<Floor>> {
        let floor: Option<Floor> = self.read("package-floor.json")?;
        if let Some(f) = &floor {
            ensure!(
                f.schema == "aegis.own-server.package-floor.v1",
                "unknown package floor"
            );
            admit_build(f.build_number, &f.manifest_sha256, None).map_err(anyhow::Error::msg)?;
        }
        Ok(floor)
    }
    #[cfg(test)]
    fn prepare(&self, manifest: &ReleaseManifest, digest: &str, adopt_legacy: bool) -> Result<()> {
        self.prepare_owner(manifest, digest, adopt_legacy, &PreserveRequest::default())
    }
    fn prepare_owner(
        &self,
        manifest: &ReleaseManifest,
        digest: &str,
        adopt_legacy: bool,
        request: &PreserveRequest,
    ) -> Result<()> {
        crate::own_server_routes::refuse_legacy_installer_update(&self.root)?;
        let floor = self.floor()?;
        let mut state: Option<Value> = self.read("state.json")?;
        if floor.is_none() {
            ensure!(
                state
                    .as_ref()
                    .is_none_or(|s| s.get("build_number").is_none()),
                "known build lost its durable floor; legacy adoption cannot override it"
            );
            ensure!(
                self.read::<Value>("journal.json")?.is_none(),
                "recover legacy journal before adopting package state"
            );
            ensure!(
                state.is_none() || adopt_legacy,
                "legacy server build unknown; explicit owner adoption required"
            );
        }
        admit_build(
            manifest.build_number,
            digest,
            floor
                .as_ref()
                .map(|f| (f.build_number, f.manifest_sha256.as_str())),
        )
        .map_err(anyhow::Error::msg)?;
        if let Some(f) = &floor {
            ensure!(
                !f.pending || f.manifest_sha256 == digest,
                "finish the pending exact package before another update"
            );
        }
        if let Some(s) = state.as_mut() {
            ensure!(
                s["schema"] == "aegis-own-v1"
                    && s["binary_sha256"].as_str().is_some_and(|v| v.len() == 64),
                "installed state invalid"
            );
            ensure!(
                s["registry_format"] == "aegis-device-registry-v2"
                    || s["registry_format"] == GUARDED_FORMAT,
                "unsupported state compatibility epoch"
            );
        }
        owner_update::prepare(self, manifest, digest, request)?;
        if let Some(s) = state.as_mut() {
            // Persist BEFORE the floor and before installer backup. Old clients
            // compare this epoch and refuse, even after a normal failed-update rollback.
            s["registry_format"] = GUARDED_FORMAT.into();
            self.write("state.json", s)?;
        }
        self.write(
            "package-floor.json",
            &Floor {
                schema: "aegis.own-server.package-floor.v1".into(),
                build_number: manifest.build_number,
                manifest_sha256: digest.into(),
                server_sha256: manifest.server_sha256.clone(),
                version: manifest.version.clone(),
                signing_key_id: manifest.signing_key_id.clone(),
                pending: true,
                owner_update_required: self.root == Path::new(ROOT) && state.is_some(),
            },
        )
    }
    fn commit(&self, manifest: &ReleaseManifest, digest: &str) -> Result<()> {
        let floor = self.floor()?.context("package was not prepared")?;
        ensure!(
            floor.manifest_sha256 == digest && floor.build_number == manifest.build_number,
            "package reservation changed"
        );
        ensure!(
            self.read::<Value>("journal.json")?.is_none(),
            "installer transaction still pending"
        );
        let mut state: Value = self
            .read("state.json")?
            .context("installed state missing")?;
        ensure!(
            state["schema"] == "aegis-own-v1" && state["binary_sha256"] == manifest.server_sha256,
            "installed binary differs from reserved package"
        );
        owner_update::check_finish(self, digest)?;
        state["registry_format"] = GUARDED_FORMAT.into();
        state["build_number"] = manifest.build_number.into();
        state["package_version"] = manifest.version.clone().into();
        state["signing_key_id"] = manifest.signing_key_id.clone().into();
        state["package_manifest_sha256"] = digest.into();
        self.write("state.json", &state)?;
        self.write(
            "package-floor.json",
            &Floor {
                pending: false,
                ..floor
            },
        )?;
        owner_update::finish(self, digest)
    }
}

pub(super) fn run(
    stamp_path: &Path,
    commit: bool,
    adopt_legacy: bool,
    request: &PreserveRequest,
) -> Result<Value> {
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "package guard requires owner/root"
    );
    // The stamp is public signed data; its path does not establish authority.
    let mut input = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(stamp_path)?;
    ensure!(
        input.metadata()?.is_file() && input.metadata()?.len() <= 16384,
        "package stamp bounds"
    );
    let mut bytes = Vec::new();
    Read::by_ref(&mut input)
        .take(16385)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 16384, "package stamp too large");
    let stamp: SignedReleaseManifest = serde_json::from_slice(&bytes)?;
    let manifest = stamp.verify().map_err(anyhow::Error::msg)?;
    let digest = stamp.manifest_sha256().map_err(anyhow::Error::msg)?;
    ensure!(
        self_sha256()? == manifest.server_sha256,
        "candidate executable differs from signed manifest"
    );
    let _operation = super::renewal_job::lock()?;
    let guard = Guard::open(Path::new(ROOT), Path::new(POLICY_ROOT))?;
    if commit {
        ensure!(
            std::env::current_exe()?.canonicalize()?
                == Path::new("/opt/aegis-own/bin/aegis-server"),
            "commit requires installed server"
        );
        guard.commit(&manifest, &digest)?;
    } else {
        guard.prepare_owner(&manifest, &digest, adopt_legacy, request)?;
    }
    Ok(
        json!({"schema":"aegis.own-server.package-guard.v1","build_number":manifest.build_number,
        "manifest_sha256":digest,"committed":commit,
        "owner_update":if commit { Value::Null } else { owner_update::snapshot(&guard)? }}),
    )
}

fn self_sha256() -> Result<String> {
    let mut file = File::open(std::env::current_exe()?)?;
    ensure!(
        file.metadata()?.is_file() && file.metadata()?.len() <= 128 * 1024 * 1024,
        "executable bound"
    );
    let mut hash = Sha256::new();
    let mut bytes = [0u8; 65536];
    let mut count = 0usize;
    loop {
        let n = file.read(&mut bytes)?;
        if n == 0 {
            break;
        }
        count += n;
        ensure!(count <= 128 * 1024 * 1024, "executable changed size");
        hash.update(&bytes[..n]);
    }
    Ok(hex::encode(hash.finalize()))
}

pub(super) fn status() -> Result<Value> {
    let root = Path::new(ROOT);
    let floor: Option<Floor> = read_at(Path::new(POLICY_ROOT), "package-floor.json")?;
    if let Some(floor) = &floor {
        ensure!(
            floor.schema == "aegis.own-server.package-floor.v1",
            "unknown package floor"
        );
        admit_build(floor.build_number, &floor.manifest_sha256, None)
            .map_err(anyhow::Error::msg)?;
    }
    let state: Value = read_at(root, "state.json")?.context("missing own-server state")?;
    Ok(
        json!({"arch":std::env::consts::ARCH,"version":state.get("package_version"),"build_number":state.get("build_number"),
        "floor_build_number":floor.as_ref().map(|f| f.build_number),
        "pending":floor.as_ref().is_some_and(|f| f.pending)}),
    )
}

fn read_at<T: serde::de::DeserializeOwned>(root: &Path, name: &str) -> Result<Option<T>> {
    let path = root.join(name);
    if let Err(error) = fs::symlink_metadata(&path) {
        if error.kind() == io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(error.into());
    }
    if name == "state.json" {
        return Ok(Some(serde_json::from_slice(&public_state::read(&path)?)?));
    }
    Ok(Some(serde_json::from_slice(
        &aegis_core::secret_file::read_config(&path, 65536)?,
    )?))
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod state_mode_tests;
