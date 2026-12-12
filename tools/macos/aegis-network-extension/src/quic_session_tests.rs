//! Whole sessions over enrolled QUIC against a local relay one real round
//! trip away: what a DNS question costs there, and what a burst of work or a
//! path that completes no new dial does to the session and its carrier.
use crate::{
    own_server_dns_burst_tests::burst,
    provider_session::relay::{loopback, production_bridge, recorder, runtime, start_armed_within},
    test_fixture::ReadyTree,
    test_relay::{
        pool::{PoolConfig, PooledRelay},
        quic::QuicRelay,
        AckReply, RelayIdentity, TestRelay,
    },
};
use aegis_client::packet_engine::services::RelayServices;
use std::{
    sync::{atomic::Ordering, Arc},
    time::{Duration, Instant},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The path to the measured relay: 167 to 192 ms.
pub(crate) const RTT: Duration = Duration::from_millis(180);

/// The leak guard is process-global and refuses the UDP of every relay but
/// the armed one's, so each test runs alone, as a provider process does.
/// Whether the caller is that process.
pub(crate) fn alone(name: &str) -> bool {
    alone_in(module_path!(), name)
}

pub(crate) fn alone_in(module: &str, name: &str) -> bool {
    const CHILD: &str = "AEGIS_QUIC_SESSION_FIXTURE";
    if std::env::var_os(CHILD).is_some() {
        return true;
    }
    let module = module.split_once("::").unwrap().1;
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            &format!("{module}::{name}"),
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD, "1")
        .output()
        .unwrap();
    let (out, err) = (
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(output.status.success(), "{out}\n{err}");
    assert!(out.contains("1 passed"), "{out}");
    for line in out.lines().filter(|line| line.contains("QUICSESSION")) {
        println!("{line}");
    }
    false
}

/// The own-server profile: QUIC first, HTTP/2 of the same relay behind it.
pub(crate) struct Relays {
    pub(crate) tree: Arc<ReadyTree>,
    pub(crate) quic: QuicRelay,
    pub(crate) h2: PooledRelay,
}

pub(crate) fn relays() -> Relays {
    // One port for both, as an own server listens.
    let listener = TestRelay::bind();
    let address = listener.local_addr().unwrap();
    let tree = ReadyTree::pooled_amended(address, &[address], |profile| {
        profile["carrier_program"] = serde_json::json!({"routes":[
            {"channel":"masque_quic","endpoint_index":1},
            {"channel":"direct_h2","endpoint_index":0}
        ]});
        profile["macos_packet"] = serde_json::json!({
            "dns_servers": ["198.19.255.2", "fd00:ae61::2"], "dns_upstream": "9.9.9.9:53",
            "idle_ms": 120_000, "max_flows": 256, "mtu": 1280});
    });
    let quic = QuicRelay::spawn(&tree, address, RTT);
    let h2 = TestRelay::spawn_streams(
        listener,
        RelayIdentity::for_tree(&tree),
        PoolConfig {
            reply: Some(AckReply::for_tree(&tree)),
            ..PoolConfig::default()
        },
    );
    Relays {
        tree: Arc::new(tree),
        quic,
        h2,
    }
}

pub(crate) fn names(count: usize) -> Vec<String> {
    (0..count)
        .map(|n| format!("name-{n}.example.test"))
        .collect()
}

/// A hundred different questions, twenty at a time: all are answered, on the
/// carrier the session began on, and one costs no more than it does over a
/// pooled HTTP/2 connection (a stream's 200, its inner TLS and Open, the
/// exchange itself: three round trips), not a QUIC connection of its own.
#[test]
fn a_dns_burst_over_quic_keeps_the_session_and_costs_no_connection_each() {
    if !alone("a_dns_burst_over_quic_keeps_the_session_and_costs_no_connection_each") {
        return;
    }
    let relays = relays();
    let served = relays.quic.served().clone();
    let (trace, _) = recorder();
    let (mut session, _phases, held) = start_armed_within(
        &relays.tree,
        production_bridge(),
        trace,
        Duration::from_secs(8),
    );
    // As the provider does once the system applied its settings.
    held.0.limiter().mark_epoch_running();
    let probe = session.probe();
    std::thread::sleep(Duration::from_secs(2));
    for (count, parallel, port) in [(5, 1, 41_000), (100, 20, 42_000)] {
        let got = burst(
            probe.bridge(),
            &names(count),
            (parallel, port),
            Duration::from_secs(8),
        );
        println!(
            "QUICSESSION dns {count} by {parallel}: answered {}, median {:?}, p90 {:?}, \
             DNS opens {}, connections {}, over H2 {}, session {:?}",
            got.times.len(),
            got.percentile(50),
            got.percentile(90),
            served.opens(53).len(),
            served.connections.load(Ordering::SeqCst),
            relays.h2.streams(),
            session.refusal(),
        );
        assert_eq!(session.refusal(), None);
        assert_eq!(relays.h2.streams(), 0, "the session left QUIC");
        assert_eq!(got.times.len(), count, "answers were lost");
        assert!(got.percentile(50) <= 3 * RTT, "{:?}", got.percentile(50));
        assert!(got.percentile(90) <= 4 * RTT, "{:?}", got.percentile(90));
    }
    assert!(served.opens(53).len() <= 2, "a connection per question");
    // A resolver that leaves questions unanswered is asked again.
    served.drop_every_nth_question(7);
    let got = burst(
        probe.bridge(),
        &names(21),
        (7, 43_000),
        Duration::from_secs(8),
    );
    assert_eq!(got.times.len(), 21, "{:?}", got.refused);
    assert_eq!(session.refusal(), None);
    assert_eq!(relays.h2.streams(), 0);
    assert!(session.try_join(Duration::from_secs(3)));
}

/// More flows than the session may establish within one connect budget, as
/// applications reopen theirs after a rebuild. The last of them are out of
/// time when their turn comes: that says nothing about the carrier, so the
/// session stays up and on QUIC.
#[test]
fn flows_that_waited_out_their_budget_do_not_condemn_quic() {
    if !alone("flows_that_waited_out_their_budget_do_not_condemn_quic") {
        return;
    }
    let relays = relays();
    let (trace, _) = recorder();
    let (mut session, _phases, (services, gate)) = start_armed_within(
        &relays.tree,
        production_bridge(),
        trace,
        Duration::from_secs(8),
    );
    let settings = services.signed_relay();
    let opened = runtime().block_on(async {
        let mut flows = tokio::task::JoinSet::new();
        for n in 0..90u16 {
            let (services, settings) = (services.clone(), settings.clone());
            flows.spawn(async move {
                let (mut app, local) = loopback().await;
                let flow = tokio::spawn(async move {
                    let _ = services
                        .tcp(local, &settings, "echo.test".into(), 7_000 + n)
                        .await;
                });
                let echoed = async {
                    app.write_all(b"held").await?;
                    let mut back = [0; 4];
                    app.read_exact(&mut back).await
                };
                let opened = tokio::time::timeout(Duration::from_secs(7), echoed).await;
                flow.abort();
                matches!(opened, Ok(Ok(_)))
            });
        }
        let mut opened = 0;
        while let Some(flow) = flows.join_next().await {
            opened += usize::from(flow.unwrap());
        }
        opened
    });
    println!(
        "QUICSESSION flows 90: opened {opened}, over H2 {}, session {:?}",
        relays.h2.streams(),
        session.refusal()
    );
    assert_eq!(session.refusal(), None, "the queue condemned the carrier");
    assert_eq!(relays.h2.streams(), 0);
    assert!(opened >= 20, "{opened}");
    drop((services, gate));
    assert!(session.try_join(Duration::from_secs(3)));
}

/// The lease is renewed on the connection that already works, so a path on
/// which no new dial completes for longer than a lease does not end it, and
/// an idle session does not open two connections a second.
#[test]
fn the_lease_outlives_a_path_that_completes_no_new_dial() {
    if !alone("the_lease_outlives_a_path_that_completes_no_new_dial") {
        return;
    }
    let relays = relays();
    let served = relays.quic.served().clone();
    let (trace, _) = recorder();
    let (mut session, _phases, _held) = start_armed_within(
        &relays.tree,
        production_bridge(),
        trace,
        Duration::from_secs(8),
    );
    std::thread::sleep(Duration::from_secs(4));
    let idle = served.ack_connections.load(Ordering::SeqCst);
    let acks = served.acks.load(Ordering::SeqCst);
    served.drop_strangers(true);
    let began = Instant::now();
    while began.elapsed() < Duration::from_secs(8) && session.refusal().is_none() {
        std::thread::sleep(Duration::from_millis(20));
    }
    println!(
        "QUICSESSION lease: {idle} ACK connections and {acks} ACKs in 4 s, {} ACKs after, \
         held {:?} without a dial, session {:?}",
        served.acks.load(Ordering::SeqCst) - acks,
        began.elapsed(),
        session.refusal()
    );
    assert_eq!(session.refusal(), None, "the lease needed a new connection");
    assert!(idle <= 3, "{idle} connections for {acks} ACKs");
    assert!(session.try_join(Duration::from_secs(3)));
}
