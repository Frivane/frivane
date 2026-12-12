//! Sessions over enrolled QUIC whose relay or path fails them: a revoked
//! device, a relay that keeps no renewal channel, one that drops or stalls a
//! kept one, UDP blocked under an open session, and a re-pin amid dials.
use crate::{
    own_server_dns_burst_tests::burst,
    provider_session::{
        relay::{loopback, production_bridge, recorder, runtime, start_armed_within},
        SessionHandle, SessionPhase,
    },
    provider_session_body::{spawn_link, tests::saved, EpochPins, LinkOptions},
    quic_session_tests::{alone_in, names, relays, Relays, RTT},
    relay_socket::RelayInterface,
    session_rebuild::{tests::Host, PRODUCTION},
    test_relay::quic::Refreshes,
};
use aegis_client::packet_engine::services::RelayServices;
use std::{
    sync::{atomic::Ordering, mpsc, Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// What a relay grants at most, and a moment to notice its end.
const LEASE: Duration = Duration::from_millis(3_100);

fn alone(name: &str) -> bool {
    alone_in(module_path!(), name)
}

fn started(relays: &Relays) -> SessionHandle {
    let (trace, _) = recorder();
    let (session, phases, held) = start_armed_within(
        &relays.tree,
        production_bridge(),
        trace,
        Duration::from_secs(8),
    );
    held.0.limiter().mark_epoch_running();
    // Both outlive the session in every test here.
    std::mem::forget((phases, held));
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(session.refusal(), None);
    session
}

/// How long the session lasts, at most `limit`.
fn lasts(session: &SessionHandle, limit: Duration) -> Duration {
    let began = Instant::now();
    while began.elapsed() < limit && session.refusal().is_none() {
        std::thread::sleep(Duration::from_millis(10));
    }
    began.elapsed()
}

/// A kept renewal channel gives a revoked device nothing: the relay judges
/// every renewal anew, so access ends with the last lease, as it did when
/// each renewal dialed.
#[test]
fn a_revoked_device_loses_access_with_its_last_lease() {
    if !alone("a_revoked_device_loses_access_with_its_last_lease") {
        return;
    }
    // On a kept channel, and on a dial for each renewal.
    for mode in [Refreshes::Kept, Refreshes::Unknown] {
        let relays = relays();
        let served = relays.quic.served();
        served.refreshes(mode);
        let session = started(&relays);
        served.revoke();
        let acks = served.acks.load(Ordering::SeqCst);
        let lasted = lasts(&session, Duration::from_secs(8));
        println!(
            "QUICSESSION revoked, {mode:?}: access ended after {lasted:?}, session {:?}",
            session.refusal()
        );
        assert!(session.refusal().is_some(), "kept its session");
        assert!(lasted <= LEASE, "{lasted:?}");
        assert!(served.acks.load(Ordering::SeqCst) <= acks + 1);
    }
}

/// A relay without version 2 ends the channel that asks for it. The session
/// asks twice, then renews on a dial each, as before.
#[test]
fn a_relay_that_keeps_no_channel_is_renewed_by_dials() {
    if !alone("a_relay_that_keeps_no_channel_is_renewed_by_dials") {
        return;
    }
    let relays = relays();
    let served = relays.quic.served();
    served.refreshes(Refreshes::Unknown);
    let mut session = started(&relays);
    let before = served.acks.load(Ordering::SeqCst);
    let lasted = lasts(&session, Duration::from_secs(8));
    let acks = served.acks.load(Ordering::SeqCst) - before;
    println!(
        "QUICSESSION no version 2: {acks} ACKs in {lasted:?}, {} ACK connections, session {:?}",
        served.ack_connections.load(Ordering::SeqCst),
        session.refusal()
    );
    assert_eq!(session.refusal(), None);
    assert!(acks >= 5, "{acks}");
    assert!(session.try_join(Duration::from_secs(3)));
}

/// A kept channel that ends, or that stays open and says nothing, costs its
/// renewal a dial and not the session its lease.
#[test]
fn a_failed_renewal_channel_is_replaced_by_a_dial() {
    if !alone("a_failed_renewal_channel_is_replaced_by_a_dial") {
        return;
    }
    let relays = relays();
    let served = relays.quic.served();
    let mut session = started(&relays);
    for (mode, name) in [(Refreshes::CutOnce, "cut"), (Refreshes::Silent, "silent")] {
        let dialed = served.ack_connections.load(Ordering::SeqCst);
        served.refreshes(mode);
        let lasted = lasts(&session, Duration::from_secs(6));
        let dials = served.ack_connections.load(Ordering::SeqCst) - dialed;
        println!(
            "QUICSESSION channel {name}: {dials} dials in {lasted:?}, session {:?}",
            session.refusal()
        );
        assert_eq!(session.refusal(), None, "{name}");
        assert!(dials >= 1, "{name}");
    }
    assert!(session.try_join(Duration::from_secs(3)));
}

/// UDP stops for good under an open session. Its lease runs out, and the
/// rebuild that follows comes up over HTTP/2 by itself and answers DNS.
#[test]
fn udp_blocked_mid_session_comes_back_over_h2() {
    if !alone("udp_blocked_mid_session_comes_back_over_h2") {
        return;
    }
    let relays = relays();
    let mut host = Host::start(relays.tree.clone(), None, PRODUCTION);
    host.pinned.auth_backoff().mark_running();
    std::thread::sleep(Duration::from_secs(2));
    let patience = Duration::from_secs(8);
    let got = burst(host.probe.bridge(), &names(5), (5, 41_000), patience);
    assert_eq!((got.times.len(), relays.h2.streams()), (5, 0));
    relays.quic.served().blackhole(true);
    let began = Instant::now();
    assert!(host.tick_until(Duration::from_secs(10), |host| host.reasserting));
    let lost = began.elapsed();
    let back = host.tick_until(Duration::from_secs(40), |host| host.swaps == 1);
    let back = back.then(|| began.elapsed());
    println!("QUICSESSION UDP blocked: lost after {lost:?}, back over H2 after {back:?}");
    assert!(back.is_some_and(|back| back < Duration::from_secs(15)));
    let got = burst(host.probe.bridge(), &names(20), (5, 42_000), patience);
    println!(
        "QUICSESSION UDP blocked: {} of 20 answered over H2, median {:?}",
        got.times.len(),
        got.percentile(50)
    );
    assert_eq!(got.times.len(), 20);
    assert!(relays.h2.streams() > 0);
    assert!(host.stop().is_some());
}

/// The network changes while twenty-four flows are being dialed. None of
/// them had asked the relay for a carrier, so the rebuilt session's first
/// flow does not wait for them.
#[test]
fn a_re_pin_amid_dials_does_not_hold_the_next_sessions_flows() {
    if !alone("a_re_pin_amid_dials_does_not_hold_the_next_sessions_flows") {
        return;
    }
    let relays = relays();
    let pins = EpochPins::default();
    let mut first_flow = Vec::new();
    for round in 0..3 {
        let claim = crate::app_group::CapturedAppGroupInputs::capture_test_root(relays.tree.root());
        let (phase_tx, phases) = mpsc::channel();
        let (armed_tx, armed) = mpsc::channel();
        let armed_tx = Mutex::new(armed_tx);
        let mut session = spawn_link(
            saved(&relays.tree),
            claim.unwrap(),
            move |phase| {
                let _ = phase_tx.send(phase);
            },
            (None, production_bridge()),
            LinkOptions {
                pinned: Some(pins.clone()),
                armed: Some(Arc::new(move |services, gate| {
                    let _ = armed_tx.lock().unwrap().send((services, gate));
                })),
                ..LinkOptions::default()
            },
        )
        .unwrap();
        let ready = phases.recv_timeout(Duration::from_secs(8)).ok();
        assert_eq!(ready, Some(SessionPhase::Ready), "{:?}", session.refusal());
        let (services, gate) = armed.recv_timeout(Duration::from_secs(1)).unwrap();
        let echo = |port: u16| {
            let (services, settings) = (services.clone(), services.signed_relay());
            async move {
                let (mut app, local) = loopback().await;
                let flow = tokio::spawn(async move {
                    let _ = services
                        .tcp(local, &settings, "echo.test".into(), port)
                        .await;
                });
                let _ = app.write_all(b"held").await;
                let opened = app.read_exact(&mut [0; 4]).await.is_ok();
                flow.abort();
                opened
            }
        };
        runtime().block_on(async {
            let began = Instant::now();
            let opened = echo(7_000).await;
            first_flow.push((opened, began.elapsed()));
            if round < 2 {
                let flows: Vec<_> = (0..24).map(|n| tokio::spawn(echo(7_100 + n))).collect();
                tokio::time::sleep(Duration::from_millis(250)).await;
                pins.repin(&RelayInterface::loopback_for_test());
                flows.iter().for_each(|flow| flow.abort());
            }
        });
        assert_eq!(session.refusal().filter(|_| round == 2), None);
        drop((services, gate));
        assert!(session.try_join(Duration::from_secs(5)));
    }
    println!("QUICSESSION re-pin: first flow of each session {first_flow:?}");
    for (opened, took) in first_flow {
        assert!(opened && took < 12 * RTT, "{took:?}");
    }
}
