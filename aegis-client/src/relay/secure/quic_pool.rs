//! One H3 owner per enrolled TCP route. Datagram associations retain their
//! private endpoint and exclusive connection-level datagram reader.
use super::super::masque;
use super::*;
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{watch, Semaphore};

tokio::task_local! { pub(super) static TCP: bool; }

#[derive(PartialEq)]
struct Key {
    route: OuterPoolKey,
    profile: Option<String>,
    backend: aegis_core::RelayTlsBackend,
    version_two: bool,
    keep_alive: u64,
    idle: u64,
    device: [u8; 32],
    roots: [u8; 32],
}

impl Key {
    fn new(settings: &RelaySettings) -> anyhow::Result<Self> {
        let identity = settings.inner_tls.as_ref().context("missing device")?;
        let chain = secure_channel::enrolled_client_certificate(identity)?;
        let leaf = chain.first().context("empty device chain")?;
        let roots = secure_channel::load_trust_roots(
            settings.ca_cert.as_deref().context("missing QUIC roots")?,
        )?;
        let mut digest = Sha256::new();
        for root in roots.roots {
            digest.update(root.subject.as_ref());
            digest.update(root.subject_public_key_info.as_ref());
            if let Some(constraints) = root.name_constraints {
                digest.update(constraints.as_ref());
            }
        }
        Ok(Self {
            route: outer_pool_key(settings),
            profile: settings.browser_profile_id.clone(),
            backend: settings.tls_backend,
            version_two: quic_v2::selected(),
            keep_alive: settings.masque_keep_alive_interval_ms,
            idle: settings.masque_max_idle_timeout_ms,
            device: Sha256::digest(leaf.as_ref()).into(),
            roots: digest.finalize().into(),
        })
    }
}

pub(super) struct Carrier {
    pub conn: quinn::Connection,
    pub requests: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    pub endpoint: masque::CloseEndpointOnDrop,
    pub control: Driver,
    pub datagrams: bool,
    pub activity: watch::Sender<usize>,
    pub retired: AtomicBool,
}

pub(super) struct Lease {
    pub shared: Arc<Carrier>,
    pub reused: bool,
    pub accepted: bool,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl Drop for Lease {
    fn drop(&mut self) {
        // A cancelled or failed opening must not leave the next CONNECT
        // waiting for an unanswered first request on this carrier.
        if !self.accepted {
            self.shared.retired.store(true, Ordering::Release);
        }
        self.shared.activity.send_modify(|count| *count -= 1);
    }
}

struct Slot {
    #[cfg(test)]
    attempts: AtomicUsize,
    current: tokio::sync::Mutex<Option<Arc<Carrier>>>,
    tokens: Arc<quinn::TokenMemoryCache>,
}

static ROUTES: Mutex<Vec<(Key, Arc<Slot>)>> = Mutex::new(Vec::new());
static FLOWS: std::sync::LazyLock<Arc<Semaphore>> =
    std::sync::LazyLock::new(|| Arc::new(Semaphore::new(64)));

pub(super) fn reset() -> usize {
    let entries = std::mem::take(&mut *ROUTES.lock().unwrap_or_else(|e| e.into_inner()));
    let mut count = 0;
    for (_, slot) in entries {
        if let Ok(mut guard) = slot.current.try_lock() {
            if let Some(shared) = guard.take() {
                shared.conn.close(0u32.into(), b"");
                count += 1;
            }
        }
    }
    count
}

fn slot(key: Key) -> Arc<Slot> {
    let mut routes = ROUTES.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((_, entry)) = routes.iter().find(|(k, _)| *k == key) {
        return entry.clone();
    }
    if routes.len() >= 64 {
        routes.remove(0);
    }
    let entry = Arc::new(Slot {
        #[cfg(test)]
        attempts: AtomicUsize::new(0),
        current: Default::default(),
        tokens: Arc::new(quinn::TokenMemoryCache::new(1, 1)),
    });
    routes.push((key, entry.clone()));
    entry
}

fn lifetime(settings: &RelaySettings) -> anyhow::Result<Option<Duration>> {
    let profile =
        aegis_chrome_profile::profile_for_selection(settings.browser_profile_id.as_deref())
            .map_err(anyhow::Error::msg)?;
    Ok(masque::advertised_idle_millis(
        settings.masque_max_idle_timeout_ms,
        masque::chrome_profile_idle_millis(profile),
    )
    .map(Duration::from_millis))
}

pub(super) async fn acquire(
    settings: &RelaySettings,
    established: &AtomicBool,
    watch: Arc<QuicWatch>,
) -> anyhow::Result<Lease> {
    let permit = FLOWS.clone().acquire_owned().await?;
    let slot = slot(Key::new(settings)?);
    #[cfg(test)]
    slot.attempts.fetch_add(1, Ordering::Relaxed);
    let idle = lifetime(settings)?;
    let mut current = slot.current.lock().await;
    if let Some(shared) = current.as_ref().filter(|c| {
        !c.retired.load(Ordering::Acquire)
            && !c.control.0.is_finished()
            && c.conn.close_reason().is_none()
    }) {
        shared.activity.send_modify(|n| *n += 1);
        *watch.conn.lock().unwrap_or_else(|e| e.into_inner()) = Some(shared.conn.clone());
        established.store(true, Ordering::Relaxed);
        #[cfg(test)]
        phase_marks::stamp("quic_reused");
        return Ok(Lease {
            shared: shared.clone(),
            reused: true,
            accepted: false,
            _permit: permit,
        });
    }
    *current = None;
    let shared =
        Arc::new(enrolled::connect(settings, established, watch, Some(slot.tokens.clone())).await?);
    shared.activity.send_modify(|n| *n = 1);
    *current = Some(shared.clone());
    tokio::spawn(expire(
        Arc::downgrade(&slot),
        shared.conn.clone(),
        shared.activity.subscribe(),
        idle,
    ));
    Ok(Lease {
        shared,
        reused: false,
        accepted: false,
        _permit: permit,
    })
}

// No timer while a stream is alive. Quinn keep-alives and control packets
// cannot renew the application idle clock.
async fn expire(
    slot: std::sync::Weak<Slot>,
    conn: quinn::Connection,
    mut activity: watch::Receiver<usize>,
    idle: Option<Duration>,
) {
    loop {
        let empty = *activity.borrow_and_update() == 0;
        tokio::select! {
            _ = conn.closed() => (),
            result = activity.changed() => {
                if result.is_err() { return; }
                continue;
            }
            _ = tokio::time::sleep(idle.unwrap_or_default()), if empty && idle.is_some() => (),
        }
        let Some(slot) = slot.upgrade() else { return };
        let mut current = slot.current.lock().await;
        if !current
            .as_ref()
            .is_some_and(|c| c.conn.stable_id() == conn.stable_id())
        {
            return;
        }
        if conn.close_reason().is_none()
            && (*activity.borrow() != 0 || activity.has_changed().unwrap_or(false))
        {
            continue;
        }
        *current = None;
        return;
    }
}

#[cfg(test)]
pub(crate) async fn test_quic(settings: &RelaySettings) -> quinn::Connection {
    let slot = slot(Key::new(settings).unwrap());
    let current = slot.current.lock().await;
    let conn = &current.as_ref().unwrap().conn;
    assert!(conn.stats().frame_rx.new_token > 0);
    conn.clone()
}

#[cfg(test)]
pub(crate) fn test_quic_attempts(settings: &RelaySettings) -> usize {
    slot(Key::new(settings).unwrap())
        .attempts
        .load(Ordering::Relaxed)
}
