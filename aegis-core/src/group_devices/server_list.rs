//! Соседи группы из подписанного списка серверов `own_fleet` v2.
//!
//! Список подписывает ключ владельца (обе половины, как список устройств);
//! `fleet_id` списка — `group_id` группы. Соседи — все серверы списка, кроме
//! своего. Центры соседа берутся только из локальных файлов
//! `ca_dir/fleet-ca-<sha256>.pem`, хэш которых совпадает с закреплением в
//! списке; как у клиента, сам список сертификатов не несёт.
//!
//! Новая ревизия приходит файлом `state_dir/incoming/server-list.json`.
//! Номер ревизии только растёт: принятый список и его отметка хранятся в
//! `state_dir`. Просроченный список выключает только сверку с соседями, вход
//! устройств он не закрывает.
use super::settings::NeighborSettings;
use super::{Error, Result};
use crate::own_fleet::{
    Checkpoint, Fleet, Manifest, SignedManifestV2, Trust, ED25519_DOMAIN, MAX_DOCUMENT_BYTES,
    MLDSA65_DOMAIN, SCHEMA_V2,
};
use crate::owner_center::{GroupId, OwnerCenter, OwnerPublic};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::RwLock;

const ACCEPTED_FILE: &str = "server-list.json";
const CHECKPOINT_FILE: &str = "server-list.checkpoint.json";

/// Подписать список серверов v2 ключом владельца (программа владельца).
pub fn sign_server_list(center: &OwnerCenter, manifest: Manifest) -> Result<Vec<u8>> {
    if manifest.schema != SCHEMA_V2 || manifest.fleet_id != center.group_id().as_str() {
        return Err(Error::Group);
    }
    let message = manifest.canonical_bytes().map_err(|_| Error::Format)?;
    let ed = crate::mldsa65::Domain::new(ED25519_DOMAIN).map_err(|_| Error::Format)?;
    let pq = crate::mldsa65::Domain::new(MLDSA65_DOMAIN).map_err(|_| Error::Format)?;
    let signature = center.sign(ed, pq, &message).map_err(|_| Error::Signing)?;
    let bytes = serde_json::to_vec(&SignedManifestV2 {
        manifest,
        signature: hex::encode(signature.ed25519),
        mldsa65_signature: hex::encode(signature.mldsa65.as_slice()),
    })
    .map_err(|_| Error::Format)?;
    if bytes.len() > MAX_DOCUMENT_BYTES {
        return Err(Error::Limit);
    }
    Ok(bytes)
}

/// Проверка подписи владельца и своей группы; `previous` не даёт откатить номер.
pub fn verify_server_list(
    bytes: &[u8],
    group: &GroupId,
    owner: &OwnerPublic,
    now: u64,
    previous: Option<&Checkpoint>,
) -> Result<Fleet> {
    if bytes.len() > MAX_DOCUMENT_BYTES {
        return Err(Error::Limit);
    }
    // Центр устройств у группового списка общий для всех записей; подпись
    // владельца ниже покрывает и его, поэтому значение берётся из документа.
    let peek: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| Error::Format)?;
    let device_ca = peek["manifest"]["servers"][0]["device_ca_sha256"]
        .as_str()
        .ok_or(Error::Format)?
        .to_owned();
    let trust = Trust {
        fleet_id: group.as_str().to_owned(),
        signing_key: owner.ed25519,
        mldsa65_key: Some(*owner.mldsa65),
        device_ca_sha256: device_ca,
    };
    trust
        .verify(bytes, now, previous)
        .map_err(|_| Error::Signature)
}

/// Соседи из принятого списка: всё, кроме `own_id`, с центрами из `ca_dir`.
pub fn neighbors_of(fleet: &Fleet, own_id: &str, ca_dir: &Path) -> Result<Vec<NeighborSettings>> {
    fleet
        .servers()
        .iter()
        .filter(|server| server.id != own_id)
        .map(|server| {
            Ok(NeighborSettings {
                id: server.id.clone(),
                address: server.relay.to_string(),
                outer_server_name: server.outer_server_name.clone(),
                outer_ca: ca_file(ca_dir, &server.outer_ca_sha256)?,
                inner_server_name: server.inner_server_name.clone(),
                inner_ca: ca_file(ca_dir, &server.inner_ca_sha256)?,
            })
        })
        .collect()
}

/// `ca_dir/fleet-ca-<pin>.pem`: ровно один сертификат с этим SHA-256 DER.
fn ca_file(dir: &Path, pin: &str) -> Result<PathBuf> {
    let path = dir.join(format!("fleet-ca-{pin}.pem"));
    let pem = std::fs::read(&path).map_err(|_| Error::NeighborCa)?;
    let mut reader = std::io::Cursor::new(pem);
    use rustls::pki_types::pem::PemObject as _;
    let certs = rustls::pki_types::CertificateDer::pem_reader_iter(&mut reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| Error::NeighborCa)?;
    match certs.as_slice() {
        [cert] if hex::encode(Sha256::digest(cert.as_ref())) == pin => Ok(path),
        _ => Err(Error::NeighborCa),
    }
}

/// Принятый список серверов этого сервера и соседи из него.
pub struct ServerList {
    group: GroupId,
    owner: OwnerPublic,
    own_id: String,
    ca_dir: PathBuf,
    state_dir: PathBuf,
    current: RwLock<Current>,
}

#[derive(Default)]
struct Current {
    checkpoint: Option<Checkpoint>,
    neighbors: Vec<NeighborSettings>,
}

impl ServerList {
    /// Принятый ранее список с диска. Нет списка или он просрочен — соседей нет.
    pub fn load(
        group: GroupId,
        owner: OwnerPublic,
        own_id: String,
        ca_dir: PathBuf,
        state_dir: PathBuf,
        now: u64,
    ) -> Self {
        let list = Self {
            group,
            owner,
            own_id,
            ca_dir,
            state_dir,
            current: RwLock::new(Current::default()),
        };
        let checkpoint: Option<Checkpoint> = std::fs::read(list.state_dir.join(CHECKPOINT_FILE))
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok());
        let mut current = Current {
            checkpoint: checkpoint.clone(),
            neighbors: Vec::new(),
        };
        if let Ok(bytes) = std::fs::read(list.state_dir.join(ACCEPTED_FILE)) {
            // Тот же документ, что записан в отметке: повтор допустим.
            match verify_server_list(&bytes, &list.group, &list.owner, now, None).and_then(
                |fleet| {
                    let accepted = seen(&fleet)?;
                    let same = checkpoint.as_ref().is_none_or(|seen| {
                        seen.revision == accepted.revision
                            && seen.manifest_sha256 == accepted.manifest_sha256
                    });
                    if !same {
                        return Err(Error::Stale);
                    }
                    let neighbors = neighbors_of(&fleet, &list.own_id, &list.ca_dir)?;
                    Ok((accepted, neighbors))
                },
            ) {
                Ok((accepted, neighbors)) => {
                    current.checkpoint = Some(accepted);
                    current.neighbors = neighbors;
                }
                Err(error) => {
                    tracing::warn!(%error, "group: stored server list unusable; no neighbors");
                }
            }
        }
        if let Ok(mut slot) = list.current.write() {
            *slot = current;
        }
        list
    }

    pub fn neighbors(&self) -> Vec<NeighborSettings> {
        self.current
            .read()
            .map(|current| current.neighbors.clone())
            .unwrap_or_default()
    }

    pub fn revision(&self) -> Option<u64> {
        self.current
            .read()
            .ok()
            .and_then(|current| current.checkpoint.as_ref().map(|seen| seen.revision))
    }

    /// Новая ревизия: подпись владельца, рост номера, центры соседей на месте.
    /// `Ok(true)` — принята и сохранена; `Ok(false)` — та же самая.
    pub fn accept(&self, bytes: &[u8], now: u64) -> Result<bool> {
        let previous = self
            .current
            .read()
            .map_err(|_| Error::Format)?
            .checkpoint
            .clone();
        let fleet = verify_server_list(bytes, &self.group, &self.owner, now, previous.as_ref())?;
        let checkpoint = seen(&fleet)?;
        if previous.as_ref().is_some_and(|seen| {
            seen.revision == checkpoint.revision
                && seen.manifest_sha256 == checkpoint.manifest_sha256
        }) {
            return Ok(false);
        }
        let neighbors = neighbors_of(&fleet, &self.own_id, &self.ca_dir)?;
        let record = serde_json::to_vec(&checkpoint).map_err(|_| Error::Format)?;
        write_private(&self.state_dir.join(ACCEPTED_FILE), bytes)?;
        write_private(&self.state_dir.join(CHECKPOINT_FILE), &record)?;
        let mut current = self.current.write().map_err(|_| Error::Format)?;
        current.checkpoint = Some(checkpoint);
        current.neighbors = neighbors;
        Ok(true)
    }
}

fn seen(fleet: &Fleet) -> Result<Checkpoint> {
    fleet.checkpoint().cloned().ok_or(Error::Format)
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write as _;
    let temporary = path.with_extension("tmp");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options
        .open(&temporary)
        .map_err(|_| Error::Store("server list"))?;
    file.write_all(bytes)
        .map_err(|_| Error::Store("server list"))?;
    file.sync_all().map_err(|_| Error::Store("server list"))?;
    std::fs::rename(&temporary, path).map_err(|_| Error::Store("server list"))?;
    // The rename itself is on disk only once the directory is synced: the
    // owner takes the checkpoint as proof that the list was accepted.
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        std::fs::File::open(parent)
            .and_then(|dir| dir.sync_all())
            .map_err(|_| Error::Store("server list"))?;
    }
    Ok(())
}
