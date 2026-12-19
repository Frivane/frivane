//! Test-only controlled stand path for the selected outer Geneva rung.
//!
//! The native NFQUEUE runtime needs root, an installed guard and a real
//! interface, so loopback stand tests replace only that last step: a dial
//! of a registered literal IPv4 relay goes through a controlled pass-through
//! path and returns a guarded [`RelayProtectedTcp`]. Endpoint selection,
//! carrier breakers, outer TLS, the inner device channel and the relay
//! protocol stay the product code. This proves switching and leak rules, not
//! that a Geneva strategy evades any censor.
use aegis_core::relay_geneva::{RelayProtectedTcp, RelaySocketGuard};
use std::io;
use std::net::{SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Default)]
pub(crate) struct PathStats {
    pub(crate) dials: AtomicUsize,
    pub(crate) closed: AtomicUsize,
}

#[derive(Clone)]
pub(super) struct StandPath {
    via: SocketAddr,
    stats: Arc<PathStats>,
}

static PATHS: Mutex<Vec<(SocketAddrV4, StandPath)>> = Mutex::new(Vec::new());

/// Live while held; the relay address is a test-owned loopback port, so
/// parallel tests never share a registration.
pub(crate) struct Registration {
    relay: SocketAddrV4,
    pub(crate) stats: Arc<PathStats>,
}

impl Drop for Registration {
    fn drop(&mut self) {
        if let Ok(mut paths) = PATHS.lock() {
            paths.retain(|(relay, _)| *relay != self.relay);
        }
    }
}

/// Route selected-rung dials of `relay` through `via` instead of the native
/// runtime.
pub(crate) fn register(relay: SocketAddr, via: SocketAddr) -> Registration {
    let SocketAddr::V4(relay) = relay else {
        panic!("the selected rung is IPv4 only");
    };
    let stats = Arc::new(PathStats::default());
    let mut paths = PATHS.lock().unwrap();
    paths.retain(|(known, _)| *known != relay);
    paths.push((
        relay,
        StandPath {
            via,
            stats: stats.clone(),
        },
    ));
    Registration { relay, stats }
}

pub(super) fn path_for(relay: SocketAddrV4) -> Option<StandPath> {
    PATHS
        .lock()
        .ok()?
        .iter()
        .find(|(known, _)| *known == relay)
        .map(|(_, path)| path.clone())
}

struct Guard(Arc<PathStats>);

impl RelaySocketGuard for Guard {
    fn failed(&self) -> bool {
        false
    }

    fn close(&mut self) {
        self.0.closed.fetch_add(1, Ordering::SeqCst);
    }
}

impl StandPath {
    pub(super) async fn connect(self) -> io::Result<RelayProtectedTcp> {
        self.stats.dials.fetch_add(1, Ordering::SeqCst);
        // Logged like every other outer dial, so leak oracles see it.
        let tcp = super::connect_relay_tcp(&self.via.to_string()).await?;
        tcp.set_nodelay(true)?;
        RelayProtectedTcp::protected(tcp, Box::new(Guard(self.stats)))
    }
}
