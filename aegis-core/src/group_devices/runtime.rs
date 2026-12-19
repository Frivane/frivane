//! Групповой режим на живом сервере: состояние на диске, новая ревизия из
//! `incoming/`, сверка с соседями при старте и по расписанию, живая проверка
//! открытых сессий.
//!
//! Устройства ждут, пока не кончится стартовая сверка (не дольше
//! `startup_sync_secs`); соседей это не касается — они сверяются друг с
//! другом как раз в это время.
use super::dial::{dial_with_floor, NeighborStream};
use super::exchange::{sync, SyncReport, SyncRole};
use super::server_list::ServerList;
use super::settings::GroupSettings;
use super::state::{Accepted, SharedState};
use super::store::GroupStore;
use super::tls::{self_signed_identity, spki_sha256, GroupVerifier};
use super::{Decision, MAX_DOCUMENT_BYTES};
use crate::owner_center::CenterRecord;
use crate::secure_channel::kx_floor::KxFloorGate;
use crate::secure_channel::{self, AuthorizationLease, LiveAuthorization};
use std::io::{self, Read};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

const INCOMING_DIR: &str = "incoming";
const INCOMING_FILE: &str = "device-list.json";
const INCOMING_SERVERS: &str = "server-list.json";
const INCOMING_POLL: Duration = Duration::from_secs(1);
const LIVE_RECHECK: Duration = Duration::from_secs(30);
/// Предел ожидания одного сообщения на скрытом пути.
const CONCEAL_WAIT: Duration = Duration::from_millis(1_500);

fn now() -> u64 {
    secure_channel::registry::unix_now().unwrap_or(0)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

/// Ключ этого сервера в группе: самоподписанный сертификат для сверки.
pub struct Identity {
    cert: rustls::pki_types::CertificateDer<'static>,
    signing_key: Arc<dyn rustls::sign::SigningKey>,
    spki: [u8; 32],
}

impl Identity {
    fn load(settings: &GroupSettings) -> io::Result<Self> {
        let der = secure_channel::key(&settings.server_key)?;
        let rustls::pki_types::PrivateKeyDer::Pkcs8(pkcs8) = &der else {
            return Err(invalid("group server key must be PKCS#8"));
        };
        let key = rcgen::KeyPair::try_from(pkcs8.secret_pkcs8_der())
            .map_err(|_| invalid("invalid group server key"))?;
        let cert = self_signed_identity(&key, &settings.server_id)
            .map_err(|_| invalid("invalid group server identity"))?;
        let spki = spki_sha256(&cert).map_err(|_| invalid("invalid group server identity"))?;
        let signing_key = crate::tls_provider::inner()
            .key_provider
            .load_private_key(der.clone_key())
            .map_err(|_| invalid("unsupported group server key"))?;
        Ok(Self {
            cert,
            signing_key,
            spki,
        })
    }

    /// SHA-256 SPKI, как его вносит владелец в запись `server`.
    pub fn spki(&self) -> [u8; 32] {
        self.spki
    }
}

pub struct GroupRuntime {
    settings: GroupSettings,
    state: SharedState,
    store: GroupStore,
    servers: ServerList,
    identity: Identity,
    changed: watch::Sender<u64>,
    ready: watch::Sender<bool>,
    /// The last save failed: the state in memory is not on disk. Devices are
    /// not admitted until a save succeeds (a restart would lose the change).
    unsaved: AtomicBool,
    /// A neighbor's revision is neither saved nor kept in incoming: only
    /// memory holds it. Retried with every save attempt.
    unkept: AtomicBool,
}

impl GroupRuntime {
    /// Синхронно: ключ владельца, ключ сервера, состояние с диска.
    pub fn load(settings: &GroupSettings) -> io::Result<Arc<Self>> {
        settings
            .validate()
            .map_err(|_| invalid("invalid group settings"))?;
        let record_bytes = secure_channel::credential(&settings.owner_record, false)?;
        let record: CenterRecord =
            serde_json::from_slice(&record_bytes).map_err(|_| invalid("invalid owner record"))?;
        super::owner_pin::check(&settings.state_dir, &record_bytes)?;
        let (group, owner, _) = record
            .public()
            .map_err(|_| invalid("invalid owner record"))?;
        let servers = ServerList::load(
            group,
            owner.clone(),
            settings.server_id.clone(),
            settings.ca_dir(),
            settings.state_dir.clone(),
            now(),
        );
        let store = GroupStore::new(settings.state_dir.clone())
            .map_err(|_| invalid("group state directory must be absolute"))?;
        let state = store
            .load(owner)
            .map_err(|_| invalid("group state is unreadable"))?;
        let identity = Identity::load(settings)?;
        Ok(Arc::new(Self {
            settings: settings.clone(),
            state: state.shared(),
            store,
            servers,
            identity,
            changed: watch::Sender::new(0),
            ready: watch::Sender::new(false),
            unsaved: AtomicBool::new(false),
            unkept: AtomicBool::new(false),
        }))
    }

    pub fn state(&self) -> &SharedState {
        &self.state
    }

    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    pub fn verifier(&self) -> Arc<GroupVerifier> {
        GroupVerifier::new(self.state.clone())
    }

    pub fn conceal_wait(&self, handshake_timeout: Duration) -> Duration {
        CONCEAL_WAIT.min(handshake_timeout / 2)
    }

    pub fn decide(&self, spki: Option<&[u8; 32]>) -> Decision {
        let decision = self
            .state
            .read()
            .map(|state| state.decide(spki, now()))
            .unwrap_or(Decision::Conceal);
        match decision {
            Decision::Admit { .. } if self.unsaved() => Decision::Conceal,
            decision => decision,
        }
    }

    /// A change is in memory only: admission stays closed until it is saved.
    pub fn unsaved(&self) -> bool {
        self.unsaved.load(Ordering::SeqCst)
    }

    pub fn revision(&self) -> u64 {
        self.state.read().map(|s| s.revision()).unwrap_or(0)
    }

    /// Устройства ждут конца стартовой сверки.
    pub async fn wait_ready(&self) {
        let mut ready = self.ready.subscribe();
        let _ = ready.wait_for(|ready| *ready).await;
    }

    /// Сохранить состояние и разбудить живые проверки сессий. Returns
    /// whether the state is on disk; while it is not, devices are refused.
    pub fn changed(&self) -> bool {
        let saved = self
            .state
            .read()
            .map_err(|_| super::Error::Store("group_state_poisoned"))
            .and_then(|state| self.store.save(&state))
            .is_ok();
        if !saved {
            tracing::warn!("group: state could not be saved; devices are refused until it is");
        } else if self.unsaved() {
            tracing::info!("group: state saved; devices admitted again");
        }
        self.unsaved.store(!saved, Ordering::SeqCst);
        self.changed.send_modify(|generation| *generation += 1);
        saved
    }

    /// Живая проверка сессии устройства с этим ключом.
    pub fn lease(self: &Arc<Self>, fingerprint: [u8; 32], spki: [u8; 32]) -> AuthorizationLease {
        AuthorizationLease::live(
            fingerprint,
            Arc::new(GroupLease {
                runtime: self.clone(),
                spki,
            }),
        )
    }

    /// Сосед пришёл со своим ключом `server`: одна сверка как отвечающий.
    pub async fn serve_peer<S>(&self, stream: &mut S, peer: &str)
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        match sync(stream, &self.state, SyncRole::Responder, now()).await {
            Ok(report) => self.after_sync(peer, &report),
            Err(_) => tracing::info!(peer, "group: neighbor sync did not complete"),
        }
    }

    fn after_sync(&self, peer: &str, report: &SyncReport) {
        tracing::info!(
            peer,
            revision = self.revision(),
            adopted = report.adopted,
            bindings = report.bindings_added,
            burned = report.burned,
            "group: neighbor sync"
        );
        if !self.changed() && report.adopted && !self.keep_for_restart() {
            self.unkept.store(true, Ordering::SeqCst);
            tracing::error!(
                "group: a neighbor revision could be neither saved nor kept; devices stay \
                 refused and a restart now would go back to the older saved list"
            );
        }
    }

    /// A neighbor's revision that could not be saved is kept where an owner
    /// delivery waits (`incoming/device-list.json`), unless a revision as new
    /// is there already: a restart applies it before devices are admitted.
    fn keep_for_restart(&self) -> bool {
        let Some((owner, bytes, revision)) = self.state.read().ok().and_then(|state| {
            let list = state.list()?;
            Some((
                state.owner().clone(),
                list.bytes().to_vec(),
                state.revision(),
            ))
        }) else {
            return false;
        };
        let path = self.incoming_path(INCOMING_FILE);
        if let Some(Some(waiting)) = self.peek_file(INCOMING_FILE) {
            if super::verify(&waiting, &owner).is_ok_and(|list| list.list().revision >= revision) {
                return true;
            }
        }
        let tmp = self.incoming_path(".peer-device-list.tmp");
        let written = (|| -> io::Result<()> {
            let mut file = std::fs::File::create(&tmp)?;
            std::io::Write::write_all(&mut file, &bytes)?;
            file.sync_all()?;
            std::fs::rename(&tmp, &path)?;
            std::fs::File::open(self.settings.state_dir.join(INCOMING_DIR))?.sync_all()
        })();
        match written {
            Ok(()) => {
                tracing::warn!(
                    revision,
                    "group: neighbor revision kept in incoming until it is saved"
                );
                true
            }
            Err(error) => {
                let _ = std::fs::remove_file(&tmp);
                tracing::error!(%error, revision, "group: neighbor revision could not be kept in incoming");
                false
            }
        }
    }

    async fn dial(&self, id: &str, floor: &KxFloorGate) -> io::Result<NeighborStream> {
        let neighbor = self
            .servers
            .neighbors()
            .into_iter()
            .find(|n| n.id == id)
            .ok_or_else(|| invalid("unknown neighbor"))?;
        let roots = secure_channel::load_trust_roots(&neighbor.inner_ca)?;
        let certified = rustls::sign::CertifiedKey::new(
            vec![self.identity.cert.clone()],
            self.identity.signing_key.clone(),
        );
        let mut inner = rustls::ClientConfig::builder_with_provider(crate::tls_provider::inner())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| invalid("inner TLS 1.3 unavailable"))?
            .with_root_certificates(roots)
            .with_client_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(certified)));
        inner.resumption = rustls::client::Resumption::disabled();
        inner.enable_early_data = false;
        dial_with_floor(&neighbor, Arc::new(inner), floor).await
    }

    /// Одна сверка со всеми соседями из списка серверов, параллельно, в пределах `budget`.
    async fn sync_neighbors(&self, budget: Duration, floor: &KxFloorGate) -> Vec<(String, bool)> {
        let neighbors = self.servers.neighbors();
        let attempts = neighbors.iter().map(|neighbor| async move {
            let done = tokio::time::timeout(budget, async {
                let mut stream = self.dial(&neighbor.id, floor).await.ok()?;
                let report = sync(&mut stream, &self.state, SyncRole::Initiator, now())
                    .await
                    .ok()?;
                use tokio::io::AsyncWriteExt as _;
                let _ = stream.shutdown().await;
                Some(report)
            })
            .await
            .ok()
            .flatten();
            if let Some(report) = &done {
                self.after_sync(&neighbor.id, report);
            } else {
                tracing::info!(peer = %neighbor.id, "group: neighbor unreachable");
            }
            (neighbor.id.clone(), done.is_some())
        });
        futures::future::join_all(attempts).await
    }

    fn incoming_path(&self, name: &str) -> PathBuf {
        self.settings.state_dir.join(INCOMING_DIR).join(name)
    }

    /// Входящий файл программы владельца: прочитать не больше предела. The
    /// file stays until [`Self::drop_file`]: it is removed once handled.
    fn peek_file(&self, name: &str) -> Option<Option<Vec<u8>>> {
        let file = std::fs::File::open(self.incoming_path(name)).ok()?;
        let mut bytes = Vec::new();
        let read = file
            .take(MAX_DOCUMENT_BYTES as u64 + 1)
            .read_to_end(&mut bytes);
        Some((read.is_ok() && bytes.len() <= MAX_DOCUMENT_BYTES).then_some(bytes))
    }

    fn drop_file(&self, name: &str) {
        let _ = std::fs::remove_file(self.incoming_path(name));
    }

    /// Новый список серверов: `state_dir/incoming/server-list.json`. The file
    /// stays while saving it fails, and is applied again on the next poll.
    fn take_server_list(&self) -> bool {
        match self.peek_file(INCOMING_SERVERS) {
            None => false,
            Some(None) => {
                tracing::warn!("group: incoming server list unreadable; dropped");
                self.drop_file(INCOMING_SERVERS);
                false
            }
            Some(Some(bytes)) => match self.servers.accept(&bytes, now()) {
                Ok(fresh) => {
                    if fresh {
                        tracing::info!(revision = ?self.servers.revision(), "group: server list accepted");
                    }
                    self.drop_file(INCOMING_SERVERS);
                    fresh
                }
                Err(error @ super::Error::Store(_)) => {
                    tracing::warn!(%error, "group: incoming server list not saved; kept for the next try");
                    false
                }
                Err(error) => {
                    tracing::warn!(%error, "group: incoming server list refused");
                    self.drop_file(INCOMING_SERVERS);
                    false
                }
            },
        }
    }

    /// Новая ревизия от программы владельца: `state_dir/incoming/device-list.json`.
    /// The file is removed only when the revision is refused or saved: a
    /// revision accepted in memory but not on disk is applied again from it
    /// after a restart, before devices are admitted.
    fn take_incoming(&self) -> Option<bool> {
        let servers = self.take_server_list();
        let Some(bytes) = self.peek_file(INCOMING_FILE) else {
            // A save, or else the incoming copy of an unkept neighbor
            // revision, ends the memory-only state.
            if self.unsaved()
                && (self.changed()
                    || (self.unkept.load(Ordering::SeqCst) && self.keep_for_restart()))
            {
                self.unkept.store(false, Ordering::SeqCst);
            }
            return Some(servers);
        };
        let Some(bytes) = bytes else {
            tracing::warn!("group: incoming device list unreadable; dropped");
            self.drop_file(INCOMING_FILE);
            return Some(servers);
        };
        let accepted = self.state.write().ok()?.accept(&bytes, now());
        match accepted {
            Ok(Accepted::New) => {
                tracing::info!(revision = self.revision(), "group: owner revision accepted");
                if self.changed() {
                    self.drop_file(INCOMING_FILE);
                }
                Some(true)
            }
            Ok(Accepted::Same) => {
                if !self.unsaved() || self.changed() {
                    self.drop_file(INCOMING_FILE);
                }
                Some(servers)
            }
            Err(error) => {
                tracing::warn!(%error, "group: incoming device list refused");
                self.drop_file(INCOMING_FILE);
                Some(servers)
            }
        }
    }

    /// Стартовая сверка, затем допуск устройств; дальше новые ревизии и
    /// сверка по расписанию. Задачи живут, пока жив [`GroupTasks`].
    pub(crate) fn start(self: &Arc<Self>, floor: KxFloorGate) -> GroupTasks {
        let runtime = self.clone();
        GroupTasks(tokio::spawn(async move {
            let startup = Duration::from_secs(runtime.settings.startup_sync_secs);
            // Список серверов, положенный установкой до первого старта, and a
            // device list left in incoming (one not saved before a restart):
            // both apply before any device is admitted.
            let runtime_for_list = runtime.clone();
            let _ = tokio::task::spawn_blocking(move || runtime_for_list.take_incoming()).await;
            if !runtime.servers.neighbors().is_empty() {
                runtime.sync_neighbors(startup, &floor).await;
            }
            runtime.ready.send_replace(true);
            tracing::info!(revision = runtime.revision(), "group: devices admitted");
            let interval = Duration::from_secs(runtime.settings.sync_interval_secs);
            let mut next_sync = tokio::time::Instant::now() + interval;
            loop {
                tokio::time::sleep(INCOMING_POLL).await;
                let fresh = {
                    let runtime = runtime.clone();
                    tokio::task::spawn_blocking(move || runtime.take_incoming())
                        .await
                        .ok()
                        .flatten()
                        .unwrap_or(false)
                };
                if fresh || tokio::time::Instant::now() >= next_sync {
                    runtime
                        .sync_neighbors(Duration::from_secs(20), &floor)
                        .await;
                    next_sync = tokio::time::Instant::now() + interval;
                }
            }
        }))
    }
}

// Unix permission modes throughout; a Windows test build has no such API.
#[cfg(all(test, unix))]
#[path = "runtime_tests.rs"]
mod tests;

/// Фоновые задачи группы; остановка при освобождении.
pub struct GroupTasks(tokio::task::JoinHandle<()>);

impl Drop for GroupTasks {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Сессия устройства группы живёт, пока его ключ допущен списком.
pub struct GroupLease {
    runtime: Arc<GroupRuntime>,
    spki: [u8; 32],
}

impl GroupLease {
    fn admitted(&self) -> bool {
        matches!(
            self.runtime.decide(Some(&self.spki)),
            Decision::Admit { .. }
        )
    }
}

impl LiveAuthorization for GroupLease {
    fn revoked(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = io::Error> + Send + '_>> {
        Box::pin(async move {
            let mut changed = self.runtime.changed.subscribe();
            loop {
                if !self.admitted() {
                    return io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        secure_channel::AuthenticationFailure::DeviceNotAllowed,
                    );
                }
                tokio::select! {
                    result = changed.changed() => if result.is_err() {
                        return io::Error::other("group runtime stopped");
                    },
                    _ = tokio::time::sleep(LIVE_RECHECK) => {}
                }
            }
        })
    }
}
