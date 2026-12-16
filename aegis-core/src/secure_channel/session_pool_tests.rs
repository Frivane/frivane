//! A device at its session quota displaces its own longest-quiet session, and
//! only one quiet for `QUIET` or more; see `session_pool.rs`.
use super::tests::fixture;
use super::*;
use std::time::Duration;

fn server(per_device: usize) -> Server {
    limited(64, 16, per_device)
}

fn limited(total: usize, per_peer: usize, per_device: usize) -> Server {
    let mut f = fixture();
    f.server.admission = AdmissionLimits {
        max_sessions: total,
        max_sessions_per_peer: per_peer,
        max_sessions_per_device: Some(per_device),
        reserved_sessions: Some(0),
        ..Default::default()
    };
    Server::load(&f.server).unwrap()
}

fn device(id: u8) -> AuthorizationLease {
    AuthorizationLease::static_allowlist([id; 32])
}

fn v4(host: u8) -> Option<IpAddr> {
    Some(IpAddr::from([192, 0, 2, host]))
}

fn v6() -> Option<IpAddr> {
    Some("2001:db8::1".parse().unwrap())
}

fn secs(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}

/// (total, sessions of `id`, sessions charged to `peer`).
fn counts(server: &Server, id: u8, peer: Option<IpAddr>) -> (usize, usize, usize) {
    let ledger = server.sessions.ledger.lock().unwrap();
    (
        ledger.total,
        ledger.devices.get(&[id; 32]).copied().unwrap_or(0),
        ledger.peers.get(&peer).copied().unwrap_or(0),
    )
}

fn refused(server: &Server, peer: Option<IpAddr>, lease: &AuthorizationLease, quota: bool) {
    let error = server.try_acquire_session(peer, lease).err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    assert!(AuthenticationFailure::from_io(&error).is_none());
    assert_eq!(
        error.to_string().contains("device session quota"),
        quota,
        "{error}"
    );
}

#[tokio::test]
async fn a_device_at_its_quota_displaces_its_own_longest_quiet_session() {
    let server = server(4);
    let (a, b) = (device(0xa), device(0xb));
    let other: Vec<_> = (0..2)
        .map(|_| server.try_acquire_session(v4(1), &b).unwrap())
        .collect();
    for permit in &other {
        permit.quiet_for(secs(600));
    }
    // A's sessions, on whatever addresses, quiet for 30 s, 10 s, 0 s, 6 s.
    let held: Vec<_> = [v4(1), v6(), v4(2), v4(1)]
        .into_iter()
        .map(|peer| server.try_acquire_session(peer, &a).unwrap())
        .collect();
    held[0].quiet_for(secs(30));
    held[1].quiet_for(secs(10));
    held[3].quiet_for(secs(6));
    // Each new session takes the slot of the one quiet for longest, from
    // any address, even its own.
    let mut new = Vec::new();
    for (displaced, peer) in [(0, v4(3)), (1, v4(1)), (3, v4(3))] {
        new.push(server.try_acquire_session(peer, &a).unwrap());
        assert!(held[displaced].is_displaced(), "session {displaced}");
        assert_eq!(counts(&server, 0xa, None).1, 4);
        assert_eq!(counts(&server, 0xb, None).1, 2);
    }
    assert!(!held[2].is_displaced());
    // Everything left carried traffic within QUIET: refused for the quota.
    refused(&server, v4(3), &a, true);
    // A displaced session ends as an idle one does.
    let error = held[0].displaced().await;
    assert_eq!(error.kind(), idle_timeout().kind());
    assert_eq!(error.to_string(), idle_timeout().to_string());
    // Dropping a displaced permit returns nothing twice; the quiet sessions
    // of the other device were never touched.
    drop(held);
    assert_eq!(counts(&server, 0xa, None).1, 3);
    assert!(other.iter().all(|permit| !permit.is_displaced()));
    assert_eq!(counts(&server, 0xb, None).1, 2);
    drop((new, other));
    assert!(server.sessions.ledger.lock().unwrap().is_empty());
}

#[test]
fn sessions_active_within_quiet_mean_a_refusal() {
    let server = server(3);
    let a = device(0xa);
    let held: Vec<_> = (0..3)
        .map(|_| server.try_acquire_session(v4(1), &a).unwrap())
        .collect();
    // Quiet, but for less than QUIET.
    for permit in &held {
        permit.quiet_for(QUIET - Duration::from_millis(500));
    }
    refused(&server, v4(2), &a, true);
    // Quiet for long, then traffic again.
    held[0].quiet_for(secs(60));
    held[0].touch();
    refused(&server, v4(2), &a, true);
    assert!(held.iter().all(|permit| !permit.is_displaced()));
    assert_eq!(counts(&server, 0xa, v4(1)), (3, 3, 3));
    drop(held);
    assert!(server.sessions.ledger.lock().unwrap().is_empty());
}

/// A QUIC datagram session counts its connection's receipts from the client.
/// From an address that is gone they stop: quiet for 6 s, it is displaced.
/// A session whose connection still receives is not.
#[tokio::test]
async fn a_quic_session_whose_connection_stopped_receiving_is_displaced() {
    use std::sync::atomic::{AtomicU64, Ordering};
    let server = server(2);
    let a = device(0xa);
    let old = server.try_acquire_session(v4(1), &a).unwrap();
    let live = server.try_acquire_session(v4(2), &a).unwrap();
    old.quiet_for(secs(6));
    live.quiet_for(secs(6));
    let receipts = AtomicU64::new(0);
    let watch = async {
        tokio::join!(
            old.touch_on_receipts(|| 7, Duration::from_millis(10)),
            live.touch_on_receipts(
                || receipts.fetch_add(1, Ordering::Relaxed),
                Duration::from_millis(10),
            ),
        )
    };
    let _ = tokio::time::timeout(Duration::from_millis(80), watch).await;
    let new = server.try_acquire_session(v4(2), &a).unwrap();
    assert!(old.is_displaced());
    assert!(!live.is_displaced());
    // Both remaining sessions are active now: refused for the quota.
    refused(&server, v4(2), &a, true);
    drop((old, live, new));
    assert!(server.sessions.ledger.lock().unwrap().is_empty());
}

#[test]
fn displacement_never_lifts_the_peer_or_global_bound() {
    let server = limited(4, 2, 3);
    let (a, b, c) = (device(0xa), device(0xb), device(0xc));
    let old = server.try_acquire_session(v4(1), &a).unwrap();
    old.quiet_for(secs(60));
    let mut new: Vec<_> = (0..2)
        .map(|_| server.try_acquire_session(v4(2), &a).unwrap())
        .collect();
    // A is at its quota and v4(2) at its peer bound: refused, nothing moves.
    refused(&server, v4(2), &a, false);
    assert!(!old.is_displaced());
    // From v4(1) the quiet session's own slot is reused.
    new.push(server.try_acquire_session(v4(1), &a).unwrap());
    assert!(old.is_displaced());
    assert_eq!(counts(&server, 0xa, v4(1)), (3, 3, 1));
    // The global bound: B takes the last slot, C is refused for capacity and
    // A, all active, for its quota.
    let last = server.try_acquire_session(v4(9), &b).unwrap();
    refused(&server, v4(8), &c, false);
    refused(&server, v4(3), &a, true);
    drop((old, new, last));
    assert!(server.sessions.ledger.lock().unwrap().is_empty());
}

#[tokio::test]
async fn traffic_through_a_touching_stream_keeps_its_session() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let server = server(1);
    let a = device(0xa);
    let permit = server.try_acquire_session(v4(1), &a).unwrap();
    let (mut near, mut far) = tokio::io::duplex(64);
    permit.quiet_for(secs(60));
    permit.touching(&mut near).write_all(b"x").await.unwrap();
    refused(&server, v4(2), &a, true);
    permit.quiet_for(secs(60));
    far.write_all(b"y").await.unwrap();
    let mut byte = [0; 1];
    permit
        .touching(&mut near)
        .read_exact(&mut byte)
        .await
        .unwrap();
    refused(&server, v4(2), &a, true);
    permit.quiet_for(secs(60));
    let next = server.try_acquire_session(v4(2), &a).unwrap();
    assert!(permit.is_displaced());
    drop((permit, next));
    assert!(server.sessions.ledger.lock().unwrap().is_empty());
}

/// Counterweight for audit finding 5: one device on several addresses at
/// once, rotating among them and hopping from address to address, with
/// sessions going quiet and ending at random. Its sessions never exceed its
/// quota, the relay never exceeds its bound, only that device's own quiet
/// sessions are ever displaced, and the other device's quiet sessions stay.
#[test]
fn rotating_addresses_never_lift_the_quota_or_touch_another_device() {
    let quota = 6;
    let server = server(quota);
    let (a, b) = (device(0xa), device(0xb));
    let other: Vec<_> = (0..3)
        .map(|_| server.try_acquire_session(v4(1), &b).unwrap())
        .collect();
    let addresses = [v4(1), v4(2), v6(), v4(3)];
    let mut held: Vec<SessionPermit> = Vec::new();
    let mut seed = 0x2545_f491_u32;
    let (mut displaced, mut refusals) = (0, 0);
    for step in 0..2000usize {
        for permit in &other {
            permit.quiet_for(secs(600));
        }
        let peer = if step < 1000 {
            addresses[step % 3]
        } else {
            addresses[(step / 37) % addresses.len()]
        };
        seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        let roll = seed >> 24;
        if roll < 16 && !held.is_empty() {
            let index = (seed as usize >> 8) % held.len();
            drop(held.remove(index));
        } else if roll < 96 && !held.is_empty() {
            let index = (seed as usize >> 4) % held.len();
            held[index].quiet_for(secs(u64::from(roll % 20)));
        }
        match server.try_acquire_session(peer, &a) {
            Ok(permit) => held.push(permit),
            Err(_) => refusals += 1,
        }
        let gone = held.iter().filter(|permit| permit.is_displaced()).count();
        assert!(
            gone <= 1,
            "step {step}: one admission displaces at most one"
        );
        displaced += gone;
        held.retain(|permit| !permit.is_displaced());
        let ledger = server.sessions.ledger.lock().unwrap();
        let own = ledger.devices.get(&[0xa; 32]).copied().unwrap_or(0);
        assert!(own <= quota, "step {step}: {own} sessions");
        assert_eq!(own, held.len(), "step {step}: ledger and holders agree");
        assert_eq!(ledger.devices[&[0xb; 32]], 3);
        assert!(ledger.total <= 64);
        drop(ledger);
        assert!(other.iter().all(|permit| !permit.is_displaced()));
    }
    assert!(
        displaced > 0 && refusals > 0,
        "{displaced} displaced, {refusals} refused"
    );
    drop((held, other));
    assert!(server.sessions.ledger.lock().unwrap().is_empty());
}
