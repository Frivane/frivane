//! A network change ends every pooled outer connection at once.
//!
//! After the Windows tunnel rebuilds for a new address or gateway, a pooled
//! HTTP/2 connection still holds a socket of the old path. Its peer can no
//! longer reach it, and a new stream on it would wait for TCP to give up.
//! Each connection is marked retired, so no new stream is placed on it, the
//! pool lets it go, and its HTTP/2 task is ended now: the socket closes as an
//! idle pooled connection's does, silently, with no GOAWAY or close_notify.
//! If the old address still works, the relay sees that close and returns the
//! device's session slots at once instead of keeping them until its own
//! timeout; a relay at the device quota otherwise refuses the flows reopened
//! on the new path. The flows on those connections are being rebuilt anyway.
//! The next stream dials on the rebuilt path.
//!
//! A dial already under way when the path changes finishes on the old path.
//! Each dial records the path generation it began in, and a connection from
//! an older generation is retired instead of kept.
use super::{outer_pool, OuterPoolKey, OuterSet, SharedOuter, CONNECTION_RETIRED};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

/// Moves on at every network change, under the pool lock.
static PATH_GENERATION: AtomicU64 = AtomicU64::new(0);

/// The path generation now. Read it under the pool lock to compare.
pub(super) fn path_generation() -> u64 {
    PATH_GENERATION.load(Ordering::Acquire)
}

/// No new stream on it, and its socket closed now without a write.
fn retire(connection: &SharedOuter) {
    connection
        .state
        .store(CONNECTION_RETIRED, Ordering::Release);
    connection.silence();
    connection.driver.0.abort();
}

/// Retire and forget every pooled outer connection. Returns how many.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) async fn retire_outer_connections() -> usize {
    let mut pool = outer_pool().lock().await;
    PATH_GENERATION.fetch_add(1, Ordering::AcqRel);
    retire_all(&mut pool) + super::quic_pool::reset()
}

fn retire_all(pool: &mut HashMap<OuterPoolKey, OuterSet>) -> usize {
    let mut retired = 0;
    for set in pool.values() {
        for connection in &set.live {
            retire(connection);
            retired += 1;
        }
    }
    pool.clear();
    retired
}

/// Whether a connection dialled in generation `dialled` belongs to an old
/// path now that the generation is `now`. Such a connection is retired.
pub(super) fn left_behind(connection: &SharedOuter, dialled: u64, now: u64) -> bool {
    if dialled == now {
        return false;
    }
    retire(connection);
    true
}

#[cfg(test)]
mod tests {
    use super::super::{Driver, Quiet, SharedOuter, CONNECTION_RETIRED, CONNECTION_RUNNING};
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    #[tokio::test]
    async fn retiring_closes_the_old_socket_at_once_even_with_live_streams() {
        let (client_io, server_io) = tokio::io::duplex(1 << 16);
        let (ended, mut ended_rx) = tokio::sync::oneshot::channel();
        let relay = tokio::spawn(async move {
            let mut connection = h2::server::handshake(server_io).await.unwrap();
            let mut streams = Vec::new();
            while let Some(Ok(stream)) = connection.accept().await {
                streams.push(stream);
            }
            let _ = ended.send(streams.len());
        });
        let (sender, mut connection) = h2::client::handshake(client_io).await.unwrap();
        let ping = connection.ping_pong();
        let state = Arc::new(AtomicU8::new(CONNECTION_RUNNING));
        let outer = SharedOuter {
            driver: Driver(tokio::spawn(async move {
                let _ = connection.await;
            })),
            sender: Mutex::new(sender),
            send: super::super::send_stall::ConnectionSend::new(Arc::clone(&state), None, 0),
            state,
            ping: Mutex::new(ping),
            active: Arc::new(AtomicUsize::new(0)),
            saturated: Arc::new(AtomicBool::new(false)),
            quiet: Arc::new(Mutex::new(Quiet { since: None })),
            traffic_rtt: Mutex::new(None),
            silent: Arc::new(AtomicBool::new(false)),
            liveness: Mutex::new(None),
        };
        // A live stream that would otherwise keep the connection open.
        let sender = outer.sender.lock().unwrap().clone();
        let mut sender = sender.ready().await.unwrap();
        let request = http::Request::post("https://relay.test/").body(()).unwrap();
        let (_response, _body) = sender.send_request(request, false).unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(ended_rx.try_recv().is_err(), "open before retiring");
        super::retire(&outer);
        let streams = tokio::time::timeout(Duration::from_secs(2), ended_rx)
            .await
            .expect("the relay sees the close at once")
            .unwrap();
        assert_eq!(streams, 1);
        assert!(outer.silent.load(std::sync::atomic::Ordering::Acquire));
        relay.await.unwrap();
    }

    /// A running pooled connection over an in-memory HTTP/2 peer.
    async fn running() -> Arc<SharedOuter> {
        let (client_io, server_io) = tokio::io::duplex(1 << 16);
        tokio::spawn(async move {
            let mut connection = h2::server::handshake(server_io).await.unwrap();
            while let Some(Ok(_stream)) = connection.accept().await {}
        });
        let (sender, mut connection) = h2::client::handshake(client_io).await.unwrap();
        let ping = connection.ping_pong();
        let state = Arc::new(AtomicU8::new(CONNECTION_RUNNING));
        Arc::new(SharedOuter {
            driver: Driver(tokio::spawn(async move {
                let _ = connection.await;
            })),
            sender: Mutex::new(sender),
            send: super::super::send_stall::ConnectionSend::new(Arc::clone(&state), None, 0),
            state,
            ping: Mutex::new(ping),
            active: Arc::new(AtomicUsize::new(0)),
            saturated: Arc::new(AtomicBool::new(false)),
            quiet: Arc::new(Mutex::new(Quiet { since: None })),
            traffic_rtt: Mutex::new(None),
            silent: Arc::new(AtomicBool::new(false)),
            liveness: Mutex::new(None),
        })
    }

    fn key() -> super::OuterPoolKey {
        super::super::outer_pool_key(&aegis_core::RelaySettings::default())
    }

    /// The process-wide pool is shared with every other test: this one works
    /// on its own table.
    #[tokio::test]
    async fn an_empty_pool_retires_nothing_and_stays_usable() {
        let mut pool = HashMap::new();
        assert_eq!(super::retire_all(&mut pool), 0);
        assert!(pool.is_empty());
        let shared = running().await;
        super::super::remember_in(&mut pool, key(), Arc::clone(&shared), 0, 0);
        assert_eq!(
            pool[&key()].live.len(),
            1,
            "the table takes a connection after"
        );
        assert_eq!(super::retire_all(&mut pool), 1);
        assert!(pool.is_empty());
        assert_eq!(shared.state.load(Ordering::Acquire), CONNECTION_RETIRED);
    }

    /// Review 2026-12-12: a warm dial begun before a network change finished
    /// after the pool was cleared, and `remember_outer` put the old path's
    /// connection back for new streams to pick.
    #[tokio::test]
    async fn a_dial_begun_before_a_network_change_is_not_kept_after_it() {
        let mut pool = HashMap::new();
        let dialled = 4;
        assert_eq!(super::retire_all(&mut pool), 0);
        let late = running().await;
        super::super::remember_in(&mut pool, key(), Arc::clone(&late), dialled, dialled + 1);
        assert!(pool.get(&key()).is_none_or(|set| set.live.is_empty()));
        assert_eq!(late.state.load(Ordering::Acquire), CONNECTION_RETIRED);
        assert!(
            late.silent.load(Ordering::Acquire),
            "closed without a write"
        );

        let fresh = running().await;
        super::super::remember_in(
            &mut pool,
            key(),
            Arc::clone(&fresh),
            dialled + 1,
            dialled + 1,
        );
        assert_eq!(pool[&key()].live.len(), 1, "a dial on the new path is kept");
        assert_eq!(fresh.state.load(Ordering::Acquire), CONNECTION_RUNNING);
    }
}
