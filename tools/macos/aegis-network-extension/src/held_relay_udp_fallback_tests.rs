//! The real HeldRelayServices selector crosses an owned UDP blackhole to H2.
use super::*;
use crate::bound_relay_policy::BoundRelayPolicy;

#[test]
fn held_udp_open_crosses_quic_blackhole_to_h2_once() {
    // The packet filter gate is process-global. Isolate its arm from other
    // unit tests, including a parallel harness, just as a provider process is.
    const CHILD: &str = "AEGIS_UDP_FALLBACK_FIXTURE";
    if std::env::var_os(CHILD).is_none() {
        let name = concat!(
            module_path!(),
            "::held_udp_open_crosses_quic_blackhole_to_h2_once"
        )
        .split_once("::")
        .unwrap()
        .1;
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture", "--test-threads=1"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        return;
    }
    runtime().block_on(async {
        fallback_case(false).await;
        fallback_case(true).await;
    });
}

/// Four more flows than a standalone session dials at once: the last get a
/// permit with a tenth of their budget left. UDP is dead, so every one
/// of them goes over HTTP/2, the queued ones without holding QUIC to blame.
#[test]
fn a_queued_udp_open_still_crosses_to_h2() {
    const CHILD: &str = "AEGIS_UDP_FALLBACK_FIXTURE";
    if std::env::var_os(CHILD).is_none() {
        let name = concat!(module_path!(), "::a_queued_udp_open_still_crosses_to_h2")
            .split_once("::")
            .unwrap()
            .1;
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture", "--test-threads=1"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let out = String::from_utf8_lossy(&output.stdout);
        let err = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{out}\n{err}");
        assert!(out.contains("1 passed"));
        return;
    }
    runtime().block_on(with_fallback(async |service, _, crypto| {
        service.limiter.bind_standalone();
        let mut opens = tokio::task::JoinSet::new();
        for n in 0..14u16 {
            let service = service.clone();
            opens.spawn(async move {
                let opened = service
                    .open_udp_traced("echo.test".into(), 3478 + n, super::web::Lane::Flow)
                    .await;
                opened.map_err(|(error, _)| error.to_string()).map(drop)
            });
        }
        let opened = opens.join_all().await;
        let failed: Vec<_> = opened.iter().filter(|open| open.is_err()).collect();
        assert!(failed.is_empty(), "{failed:?}");
        assert!(!crypto.carrier_failed());
        14
    }));
}

/// `known`: the QUIC pin has just answered twice in a row without datagrams.
async fn fallback_case(known: bool) {
    with_fallback(async |service, blocked, crypto| {
        // Route 0 of the signed program is the QUIC pin.
        let rests = service.udp_absent(|pins| {
            let (pin, now) = (pins.entry(0).or_default(), std::time::Instant::now());
            for _ in 0..if known { 2 } else { 0 } {
                pin.answered(now);
            }
            pin.rests(now)
        });
        assert_eq!(rests, Some(known));
        exchange(service, (blocked, known), crypto).await;
        1
    })
    .await;
}

/// A service whose QUIC pin is a UDP black hole and whose second pin serves
/// HTTP/2. `run` returns how many flows that one must have served.
async fn with_fallback(
    run: impl AsyncFnOnce(
        &Arc<HeldRelayServices>,
        &tokio::net::UdpSocket,
        &PreparedCryptoInputs,
    ) -> usize,
) {
    let blocked = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let listener = TestRelay::bind();
    let peer = listener.local_addr().unwrap();
    let tree = ReadyTree::pooled_amended(peer, &[blocked.local_addr().unwrap()], |profile| {
        profile["carrier_program"] = serde_json::json!({"routes":[
            {"channel":"masque_quic","endpoint_index":1},
            {"channel":"direct_h2","endpoint_index":0}
        ]});
    });
    let relay = TestRelay::spawn_streams(
        listener,
        RelayIdentity::for_tree(&tree),
        PoolConfig {
            target: Target::Echo,
            ..PoolConfig::default()
        },
    );
    let mut captured = CapturedAppGroupInputs::capture_test_root(tree.root()).unwrap();
    let policy = BoundRelayPolicy::capture(&mut captured).unwrap();
    let payload = captured.captured_crypto_payload().unwrap();
    let mut crypto = PreparedCryptoInputs::from_snapshot(policy, payload).unwrap();
    crypto.select_carrier(1, None).unwrap();
    let crypto = Arc::new(crypto);
    let gate = WorkGate::new();
    let limiter = EstablishLimiter::new(AuthBackoff::default());
    let interface = RelayInterface::loopback_for_test();
    let pins = EpochPins::pinned_for_test(interface.clone());
    let relays = crate::leak_guard::PeerSet::one(Some(peer.into()));
    let arm = crate::leak_guard::LEAK_GUARD.arm_pins(&relays, false);
    pins.set_leak_arm(arm);
    let pool = FlowPool::new(
        peer,
        interface,
        crypto.clone(),
        (limiter.clone(), gate.clone()),
        (pins, 0),
    )
    .unwrap();
    let (bridge, _) = jumping_bridge();
    bridge
        .grant_until(bridge.clock_ns().unwrap() + 60 * SECOND_NS)
        .unwrap();
    let service = Arc::new(HeldRelayServices::new(Arc::new(NoEvents), bridge, pool).unwrap());
    let served = run(&service, &blocked, &crypto).await;
    assert_eq!(relay.streams(), served);
    drop(service);
    gate.stop_async(Duration::from_secs(2)).await.unwrap();
    assert_eq!(gate.flows(), 0);
    assert_eq!(gate.tasks_left(), 0);
    assert_eq!(limiter.live(), 0);
    assert!(crate::leak_guard::LEAK_GUARD.disarm(arm));
}

async fn exchange(
    service: &HeldRelayServices,
    (blocked, known): (&tokio::net::UdpSocket, bool),
    crypto: &PreparedCryptoInputs,
) {
    let result = tokio::time::timeout(
        Duration::from_secs(8),
        service.open_udp_traced("echo.test".into(), 3478, super::web::Lane::Flow),
    )
    .await
    .unwrap();
    let (mut data, guard, live) = result.map_err(|(error, _)| error).unwrap();
    // Both candidate services were visited, in signed order. H2 alone saw Open.
    let mut initial = [0; 65535];
    let sent = tokio::time::timeout(Duration::from_millis(100), blocked.recv(&mut initial)).await;
    if known {
        assert!(sent.is_err(), "a pin without UDP was asked again");
    } else {
        assert!(sent.unwrap().unwrap() >= 1200, "QUIC was never attempted");
    }
    assert!(!crypto.carrier_failed());
    assert_eq!(
        crypto.selected_channel().unwrap(),
        aegis_core::carrier_program::CarrierChannel::DirectH2
    );
    for size in [160, 1400, 160] {
        let payload = vec![0x63; size];
        secure_channel::datagram::write(&mut data, &payload)
            .await
            .unwrap();
        assert_eq!(
            tokio::time::timeout(
                Duration::from_secs(2),
                secure_channel::datagram::read(&mut data)
            )
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
            payload
        );
    }
    drop((data, guard, live));
}
