//! Controlled-filter stand for the fallback outer Geneva rung.
//!
//! ```text
//! one enrolled relay, `relay.outer_geneva.activation = fallback`
//!   carrier 0 (Chrome path): fault proxy A (the censor) -> direct relay
//!   carrier 1 (Geneva rung): same relay address, selected request
//!                            -> stand path G (pass-through) -> direct relay
//! ```
//!
//! The censor acts only on the plain Chrome flow; the rung's flow is the one
//! a working strategy would make pass. The native NFQUEUE step is replaced by
//! the test path in `geneva_outer_stand`; everything above it is product
//! code. Oracles: exact echo, one destination accept per session (no replay),
//! no destination dial outside the tunnel, rung dials counted separately.
use super::super::geneva_outer_stand::{self as stand, Registration};
use super::*;
use aegis_core::relay_geneva::{OuterGenevaActivation, RelayOuterGenevaSettings};
use std::net::Ipv4Addr;

fn fallback_request() -> RelayOuterGenevaSettings {
    RelayOuterGenevaSettings {
        strategy: "[IP:ttl:64]-duplicate(,)-|".into(),
        interface: "eth0".into(),
        local_address: Ipv4Addr::new(192, 0, 2, 2),
        local_mac: [2, 0, 0, 0, 0, 2],
        next_hop_mac: [2, 0, 0, 0, 0, 3],
        outbound_queue: 414,
        inbound_queue: 415,
        socket_mark: 0xae9,
        max_duration_secs: 900,
        activation: OuterGenevaActivation::Fallback,
    }
}

struct Rung {
    relay: RelaySettings,
    g: FaultProxy,
    path: Registration,
}

impl Rung {
    fn dials(&self) -> usize {
        self.path.stats.dials.load(Ordering::SeqCst)
    }
}

/// A one-relay profile: the case carrier failover could not serve before
/// the fallback rung (it needed two endpoints).
async fn rung(stack: &Stack, failover: CarrierFailoverSettings) -> Rung {
    let mut relay = stack.relay(Some(failover));
    relay.endpoints = vec![stack.a.endpoint(RELAY_NAME)];
    relay.outer_geneva = Some(fallback_request());
    set_test_network(&relay, NetworkKey::UNKNOWN);
    let g = FaultProxy::start(stack.direct_address).await;
    let path = stand::register(stack.a.address(), g.address());
    Rung { relay, g, path }
}

#[tokio::test]
async fn chrome_block_moves_the_same_session_to_the_rung_and_later_sessions_start_there() {
    let stack = Stack::new().await;
    let target = tcp_echo().await;
    let r = rung(&stack, policy()).await;
    let plan = super::super::effective_relay_tcp_endpoints(&r.relay);
    assert_eq!(
        plan.iter().map(|e| e.outer_geneva).collect::<Vec<_>>(),
        [false, true]
    );
    stack.a.set(Fault::ResetAfterClientHello).await;
    let data = payload(48 * 1024, 7);
    let started = Instant::now();
    assert!(round_trip(&r.relay, &target, &data).await.unwrap() == data);
    let switch = started.elapsed();
    assert!(switch < Duration::from_secs(4), "{switch:?}");
    // Only the outer ClientHello reached the censor; the session continued
    // on the rung before authentication, carrying its bytes exactly once.
    assert_eq!((stack.a.resets(), stack.a.forwarded()), (1, 0));
    assert_eq!((r.dials(), r.g.forwarded()), (1, 1));
    assert_eq!(target.accepted.load(Ordering::SeqCst), 1);
    assert_eq!(
        inspect(&r.relay, |c| c.last_signal(NetworkKey::UNKNOWN, 0)),
        Some(CarrierSignal::HandshakeReset)
    );
    assert_eq!(
        inspect(&r.relay, |c| c.active(NetworkKey::UNKNOWN)),
        Some(1)
    );

    // The blocked Chrome carrier cools down; the next session starts on the
    // rung without touching the censor again.
    let started = Instant::now();
    assert!(round_trip(&r.relay, &target, b"second").await.unwrap() == b"second");
    assert!(started.elapsed() < Duration::from_millis(CONNECT_TIMEOUT_MS));
    assert_eq!(stack.a.accepted(), 1);
    assert_eq!((r.dials(), r.g.forwarded()), (2, 2));
    assert_eq!(target.accepted.load(Ordering::SeqCst), 2);
    assert_no_native_dial(&target);
    eprintln!("stand: chrome block -> rung switch {switch:?}");
}

#[tokio::test]
async fn syn_drop_on_the_chrome_path_reaches_the_rung_after_one_timeout() {
    let stack = Stack::new().await;
    let target = tcp_echo().await;
    let r = rung(&stack, policy()).await;
    stack.a.set(Fault::DropSyn).await;
    let started = Instant::now();
    assert!(round_trip(&r.relay, &target, b"syn").await.unwrap() == b"syn");
    let switch = started.elapsed();
    // One establishment timeout on the Chrome carrier, then the rung.
    assert!(
        switch < Duration::from_millis(CONNECT_TIMEOUT_MS + 2_500),
        "{switch:?}"
    );
    assert_eq!(stack.a.forwarded(), 0);
    assert_eq!((r.dials(), r.g.forwarded()), (1, 1));
    assert_eq!(
        inspect(&r.relay, |c| c.last_signal(NetworkKey::UNKNOWN, 0)),
        Some(CarrierSignal::DialTimeout)
    );
    assert_eq!(target.accepted.load(Ordering::SeqCst), 1);
    assert_no_native_dial(&target);
    eprintln!("stand: syn drop -> rung switch {switch:?}");
}

/// A failure after the Chrome session opened is never moved to the rung:
/// its bytes are not replayed. Only the next session uses the rung.
#[tokio::test]
async fn open_chrome_session_freeze_is_not_replayed_on_the_rung() {
    let stack = Stack::new().await;
    let target = tcp_echo().await;
    let r = rung(&stack, policy()).await;
    let (mut app, client) = local_pair().await;
    let settings = r.relay.clone();
    let port = target.address.port();
    let session = tokio::spawn(async move {
        super::super::run_relay_tunnel(
            client,
            &settings,
            "127.0.0.1".into(),
            port,
            None,
            None,
            None,
        )
        .await
    });
    app.write_all(b"before freeze").await.unwrap();
    let mut echoed = [0; 13];
    tokio::time::timeout(Duration::from_secs(5), app.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echoed, b"before freeze");
    assert_eq!((stack.a.forwarded(), r.dials()), (1, 0));

    stack.a.set(Fault::Freeze).await;
    app.write_all(b"held by the frozen path").await.unwrap();
    let error = tokio::time::timeout(Duration::from_secs(8), session)
        .await
        .expect("liveness must end a frozen session")
        .unwrap()
        .unwrap_err();
    assert!(format!("{error:#}").contains("session_freeze"), "{error:#}");
    assert_eq!((r.dials(), r.g.accepted()), (0, 0), "no replay on the rung");
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), app.read_to_end(&mut rest)).await;
    assert!(rest.is_empty());

    assert!(round_trip(&r.relay, &target, b"after").await.unwrap() == b"after");
    assert_eq!((r.dials(), r.g.forwarded()), (1, 1));
    assert_eq!(target.accepted.load(Ordering::SeqCst), 2);
    assert_no_native_dial(&target);
}

#[tokio::test]
async fn chrome_path_returns_after_the_block_lifts_through_one_trial() {
    super::super::test_clock::wall_timeout(Duration::from_secs(60), return_through_one_trial())
        .await
        .unwrap();
}

async fn return_through_one_trial() {
    let stack = Stack::new().await;
    let target = tcp_echo().await;
    let r = rung(
        &stack,
        CarrierFailoverSettings {
            base_cooldown_ms: 800,
            ..policy()
        },
    )
    .await;
    let clock = super::super::test_clock::FrozenClock::new();
    stack.a.set(Fault::ResetAfterClientHello).await;
    assert!(round_trip(&r.relay, &target, b"one").await.unwrap() == b"one");
    assert_eq!((stack.a.accepted(), r.g.forwarded()), (1, 1));

    // The block lifts. After the cooldown one trial goes to the Chrome
    // carrier, succeeds, and traffic stays there; the rung goes idle.
    stack.a.set(Fault::Pass).await;
    tokio::time::advance(Duration::from_millis(900)).await;
    assert!(round_trip(&r.relay, &target, b"two").await.unwrap() == b"two");
    assert_eq!((stack.a.forwarded(), r.g.forwarded()), (1, 1));
    assert_eq!(
        inspect(&r.relay, |c| c.active(NetworkKey::UNKNOWN)),
        Some(0)
    );
    assert!(round_trip(&r.relay, &target, b"three").await.unwrap() == b"three");
    assert_eq!((stack.a.forwarded(), r.g.forwarded(), r.dials()), (2, 1, 1));
    assert_eq!(target.accepted.load(Ordering::SeqCst), 3);
    assert_no_native_dial(&target);
    clock.finish().await;
}

/// UDP stays on its own carriers: no rung exists there, and a blocked Chrome
/// path fails closed instead of reaching the TCP engine.
#[tokio::test]
async fn udp_never_takes_the_rung_and_fails_closed_when_its_carrier_is_blocked() {
    let stack = Stack::new().await;
    let r = rung(&stack, policy()).await;
    let plan = super::super::udp_endpoint_attempts(&r.relay, false);
    assert_eq!(plan.len(), 1);
    assert!(plan
        .iter()
        .all(|attempt| attempt.family == TunnelTransportFamily::GrpcDatagram));
    let target = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = target.local_addr().unwrap().port();
    stack.a.set(Fault::DropSyn).await;
    let (outbound, rx) = tokio::sync::mpsc::channel(4);
    let (tx, mut inbound) = tokio::sync::mpsc::channel(4);
    outbound.send(b"first".to_vec()).await.unwrap();
    let settings = r.relay.clone();
    let flow = tokio::spawn(async move {
        super::super::run_relay_udp_flow(&settings, "127.0.0.1", port, rx, tx).await
    });
    let result = tokio::time::timeout(Duration::from_secs(10), flow)
        .await
        .expect("a blocked single carrier must end the flow")
        .unwrap();
    assert!(result.is_err());
    assert!(inbound.try_recv().is_err());
    assert_eq!((r.dials(), r.g.accepted()), (0, 0));
    let mut buffer = [0; 16];
    assert!(
        target.try_recv_from(&mut buffer).is_err(),
        "no direct datagram"
    );
}
