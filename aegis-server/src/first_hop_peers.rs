//! Which peer addresses are the operator's own first hops.
//!
//! A first hop (`first_hop.rs`) forwards TCP and UDP without terminating
//! anything, so the exit sees every client behind it under one address. That
//! address is not a client: it is never banned, no header is read from it,
//! and it has its own share of each admission pool instead of one client's.
//! This is deliberately separate from `rate_limit.trusted_proxy_cidrs`. A
//! client controls every byte that a first hop forwards, including a
//! forwarded-address header, and could have somebody else banned with it.
//!
//! Addresses come from two places:
//!
//! * an explicit list in the configuration, needed when a first hop connects
//!   from another address than the one it listens on;
//! * the first-hop entries of the signed fleet list that the owner publishes
//!   next to the device CA (`own-fleet.json`). It is read at start and again
//!   on every maintenance tick, so adding a first hop to the fleet is enough
//!   and no configuration file gains a key an older relay would reject.
//!
//! The list is not verified here. An exit holds no fleet trust key; it serves
//! the list to devices as opaque bytes, and they verify it. The file passes
//! the same ownership and mode checks as every private file of the relay, so
//! whoever can replace it can replace the configuration as well, and all it
//! can grant is the treatment above. Its expiry is ignored for that reason:
//! refusing an overdue list would only bring back the ban of every client
//! behind the first hop.
use crate::source_prefix::Source;
use std::collections::HashSet;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

const LIST: &str = "own-fleet.json";
const REFRESH_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Clone, Default)]
pub struct FirstHopPeers(Option<Arc<Inner>>);

struct Inner {
    configured: HashSet<IpAddr>,
    list: Option<PathBuf>,
    published: RwLock<Published>,
}

#[derive(Default)]
struct Published {
    peers: HashSet<IpAddr>,
    /// One warning until the list becomes readable again.
    warned: bool,
}

/// Reject a list that cannot name first hops.
pub(crate) fn validate(configured: &[IpAddr]) -> anyhow::Result<()> {
    anyhow::ensure!(
        configured.len() <= aegis_core::own_fleet::MAX_SERVERS,
        "first_hop_peers holds at most {} addresses",
        aegis_core::own_fleet::MAX_SERVERS
    );
    anyhow::ensure!(
        configured.iter().map(IpAddr::to_canonical).all(|ip| {
            !ip.is_unspecified()
                && !ip.is_multicast()
                && !matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
        }),
        "first_hop_peers must hold unicast addresses"
    );
    Ok(())
}

impl FirstHopPeers {
    /// `device_ca` is the device CA file whose directory also holds the
    /// published fleet list. Reads the list once.
    pub(crate) fn load(configured: &[IpAddr], device_ca: Option<&Path>) -> anyhow::Result<Self> {
        validate(configured)?;
        let peers = Self(Some(Arc::new(Inner {
            configured: configured.iter().map(IpAddr::to_canonical).collect(),
            list: device_ca.map(|path| path.with_file_name(LIST)),
            published: RwLock::default(),
        })));
        peers.refresh();
        Ok(peers)
    }

    pub(crate) fn of_relay(config: &crate::config::ServerConfig) -> anyhow::Result<Self> {
        Self::load(
            &config.rate_limit.first_hop_peers,
            config
                .transport
                .inner_tls
                .as_ref()
                .map(|inner| inner.client_ca.as_path()),
        )
    }

    /// Exact address match; an IPv4-mapped IPv6 peer is its IPv4 address.
    pub fn contains(&self, peer: IpAddr) -> bool {
        let Some(inner) = &self.0 else {
            return false;
        };
        let peer = peer.to_canonical();
        inner.configured.contains(&peer)
            || inner
                .published
                .read()
                .unwrap_or_else(|error| error.into_inner())
                .peers
                .contains(&peer)
    }

    pub(crate) fn source_of(&self, peer: IpAddr) -> Source {
        if self.contains(peer) {
            Source::FirstHop(peer.to_canonical())
        } else {
            Source::of(peer)
        }
    }

    /// Read the published list again. An absent list names no first hop. One
    /// that is unreadable keeps the previous addresses.
    pub(crate) fn refresh(&self) {
        let Some((inner, path)) = self
            .0
            .as_ref()
            .and_then(|inner| Some((inner, inner.list.as_deref()?)))
        else {
            return;
        };
        let read = published(path);
        let mut current = inner
            .published
            .write()
            .unwrap_or_else(|error| error.into_inner());
        match read {
            Ok(peers) => {
                *current = Published {
                    peers,
                    warned: false,
                }
            }
            Err(error) => {
                if !current.warned {
                    current.warned = true;
                    tracing::warn!(
                        event_code = "first_hop_list_unavailable",
                        kind = ?error.kind(),
                        kept = current.peers.len(),
                        "published fleet list unreadable; first-hop addresses are unchanged"
                    );
                }
            }
        }
    }

    pub(crate) async fn refresh_off_thread(&self) {
        if self.0.as_ref().is_some_and(|inner| inner.list.is_some()) {
            let peers = self.clone();
            let _ = tokio::task::spawn_blocking(move || peers.refresh()).await;
        }
    }

    /// Keep the published addresses current for a service without a limiter.
    pub(crate) fn watch(&self) -> crate::lifecycle::OwnedTask<()> {
        let peers = self.clone();
        crate::lifecycle::OwnedTask(tokio::spawn(async move {
            let mut interval = tokio::time::interval(REFRESH_INTERVAL);
            interval.tick().await;
            loop {
                interval.tick().await;
                peers.refresh_off_thread().await;
            }
        }))
    }
}

fn published(path: &Path) -> io::Result<HashSet<IpAddr>> {
    if matches!(std::fs::symlink_metadata(path), Err(error) if error.kind() == io::ErrorKind::NotFound)
    {
        return Ok(HashSet::new());
    }
    let bytes = crate::own_fleet::document(path)?;
    let document = aegis_core::own_fleet::Document::parse(&bytes)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    Ok(document
        .manifest()
        .servers
        .iter()
        .filter(|server| !server.role.is_direct())
        .flat_map(|server| [server.relay.ip(), server.enrollment.ip()])
        .map(|ip| ip.to_canonical())
        .filter(|ip| !ip.is_unspecified() && !ip.is_multicast())
        .collect())
}

#[cfg(test)]
#[path = "first_hop_peers_tests.rs"]
mod tests;
