//! Exploration of a transport family must never hold a user's flow.
//!
//! x64-live-20 (12 Dec 2026): after a client restart new TCP flows waited
//! about a minute while the tunnel check and DNS passed. The relay logged
//! QUIC connections that never completed; earlier windows had no QUIC
//! attempt at all. The adaptive transport order (on by default) ranks a
//! family that has no trials at reward + 1.0 under UCB, above a family that
//! succeeded every time, so once the configured family has 8 trials the
//! untried MasqueDerived goes first and each new flow waits for its connect
//! deadline before falling back.
//!
//! Here the relay's QUIC address drops every datagram, as a censor does.
//! User flows run the product loop: order from
//! `calibrated_relay_settings_for_session`, the tunnel, then
//! `learn_relay_outcomes` into the Brain.
//!
//! A flow is held when it spends a second or more in attempts that did not
//! carry before the one that did (or never gets an attempt that carries):
//! that is the wait exploration adds. The first connection of a busy test
//! host can itself take over a second (1.1–1.25 s seen on macOS, 13.12)
//! without any other family tried; that is printed, not counted.
//!
//! Not built with `legacy-challenge-v1`: that raw-only mode admits the
//! LegacyTls family alone and refuses any other order, so there is no
//! family to explore or rotate (CI 49118978069, linux-arm64).
#![cfg(not(feature = "legacy-challenge-v1"))]
use super::*;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;

/// Reads and discards every datagram: a QUIC handshake to it never ends.
async fn udp_sink() -> (std::net::SocketAddr, JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut buffer = [0u8; 2048];
        while socket.recv_from(&mut buffer).await.is_ok() {}
    });
    (address, task)
}

async fn tcp_echo() -> (u16, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buffer = [0u8; 1024];
                while let Ok(n) = stream.read(&mut buffer).await {
                    if n == 0 || stream.write_all(&buffer[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (port, task)
}

/// One user flow as the relay runtime runs it.
struct Flow {
    /// From the first write to its echo.
    wall: Duration,
    /// Spent in attempts that did not carry before the one that did; the
    /// whole wall time when no attempt carried.
    explored: Duration,
    first: Option<TunnelTransportFamily>,
}

async fn user_flow(
    relay: &aegis_core::RelaySettings,
    brain: &Brain,
    store: &AsyncStateStore,
    port: u16,
) -> Flow {
    let dst: std::net::SocketAddr = ([127, 0, 0, 1], port).into();
    let settings =
        calibrated_relay_settings_for_session(relay, brain, store, "127.0.0.1", port, dst).await;
    let order = settings.transport_priority.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut app = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (client, _) = listener.accept().await.unwrap();
    let (outcome_tx, mut outcome_rx) = tokio::sync::mpsc::unbounded_channel();
    let tunnel = tokio::spawn(async move {
        relay::run_relay_tunnel(
            client,
            &settings,
            "127.0.0.1".into(),
            port,
            None,
            None,
            Some(&outcome_tx),
        )
        .await
    });
    let started = Instant::now();
    app.write_all(b"flow").await.unwrap();
    let mut echoed = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(30), app.read_exact(&mut echoed))
        .await
        .expect("no echo within 30 s")
        .expect("echo failed");
    let waited = started.elapsed();
    assert_eq!(&echoed, b"flow");
    app.shutdown().await.unwrap();
    drop(app);
    let _ = tokio::time::timeout(Duration::from_secs(10), tunnel).await;
    let key = StrategyKey::for_target(dst, "127.0.0.1", port, Some("127.0.0.1"), port == 443);
    // Keep what the tunnel reported, so a held flow names the attempt it waited on.
    let mut attempts = Vec::new();
    while let Some(outcome) = outcome_rx.recv().await {
        attempts.push(outcome);
    }
    let carried = attempts
        .iter()
        .position(|outcome| matches!(outcome.signal, aegis_core::signals::FailSignal::Success));
    let explored = match carried {
        Some(index) => attempts[..index]
            .iter()
            .map(|outcome| outcome.timing.attempt_duration)
            .sum(),
        None => waited,
    };
    if waited >= Duration::from_secs(1) {
        for outcome in &attempts {
            eprintln!(
                "ЗАДЕРЖАН поток (порядок {order:?}): попытка {:?}, сигнал {:?}, отправлено {}, время {:?}",
                outcome.transport, outcome.signal, outcome.bytes_sent, outcome.timing
            );
        }
    }
    let first = attempts.first().map(|outcome| outcome.transport);
    let (replay_tx, mut replay_rx) = tokio::sync::mpsc::unbounded_channel();
    for outcome in attempts {
        let _ = replay_tx.send(outcome);
    }
    drop(replay_tx);
    learn_relay_outcomes(brain, &key, &mut replay_rx).await;
    Flow {
        wall: waited,
        explored,
        first,
    }
}

struct Run {
    /// Exploration wait per flow (see [`Flow::explored`]).
    waits: Vec<Duration>,
    /// Wall time per flow, for the median.
    walls: Vec<Duration>,
    explored_first: usize,
}

/// The one wait a family never tried may add (review R2): its leading trial
/// is bounded by the trial connect deadline, plus scheduling slack.
const TRIAL_HOLD_LIMIT: Duration =
    Duration::from_millis(crate::relay_order_proven::TRIAL_CONNECT_MS + 200);

impl Run {
    /// Asserts that exploration held no flow but the one leading trial of
    /// the dropped QUIC family, and that the trial kept its short deadline.
    fn assert_only_the_trial_held(&self) {
        let held = self.held();
        assert_eq!(
            self.explored_first, 1,
            "MasqueDerived must lead exactly one flow (its trial); held (flow, ms): {held:?}"
        );
        assert!(
            held.len() <= 1
                && held
                    .iter()
                    .all(|(_, ms)| *ms <= TRIAL_HOLD_LIMIT.as_millis()),
            "user flows held by exploration beyond the one short trial (flow, ms): {held:?}"
        );
    }

    fn held(&self) -> Vec<(usize, u128)> {
        self.waits
            .iter()
            .enumerate()
            .filter(|(_, wait)| **wait >= Duration::from_secs(1))
            .map(|(index, wait)| (index + 1, wait.as_millis()))
            .collect()
    }

    fn report(&self, name: &str) {
        let total: Duration = self
            .waits
            .iter()
            .filter(|wait| **wait >= Duration::from_secs(1))
            .sum();
        let mut sorted = self.walls.clone();
        sorted.sort();
        let slow: Vec<(usize, u128)> = self
            .walls
            .iter()
            .enumerate()
            .filter(|(_, wall)| **wall >= Duration::from_secs(1))
            .map(|(index, wall)| (index + 1, wall.as_millis()))
            .collect();
        eprintln!(
            "ИССЛЕДОВАНИЕ {name}: потоков {}, MasqueDerived первым {}, задержаны исследованием ≥ 1 с: {:?} (всего {} мс), медиана {} мс, потоки ≥ 1 с по часам: {:?}",
            self.waits.len(),
            self.explored_first,
            self.held(),
            total.as_millis(),
            sorted[sorted.len() / 2].as_millis(),
            slow
        );
    }
}

async fn flows(
    relay: &aegis_core::RelaySettings,
    brain: &Brain,
    store: &AsyncStateStore,
    port: u16,
    count: usize,
) -> Run {
    let mut run = Run {
        waits: Vec::new(),
        walls: Vec::new(),
        explored_first: 0,
    };
    for _ in 0..count {
        let flow = user_flow(relay, brain, store, port).await;
        if flow.first == Some(TunnelTransportFamily::MasqueDerived) {
            run.explored_first += 1;
        }
        run.waits.push(flow.explored);
        run.walls.push(flow.wall);
    }
    run
}

async fn stand(epsilon: f64) -> (Settings, Brain, AsyncStateStore, u16, [JoinHandle<()>; 3]) {
    stand_with_order(
        epsilon,
        vec![
            TunnelTransportFamily::GrpcStream,
            TunnelTransportFamily::MasqueDerived,
        ],
    )
    .await
}

async fn stand_with_order(
    epsilon: f64,
    order: Vec<TunnelTransportFamily>,
) -> (Settings, Brain, AsyncStateStore, u16, [JoinHandle<()>; 3]) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (mut cfg, server) = crate::tests::start_local_masque_server().await;
    let (sink, sink_task) = udp_sink().await;
    let (port, echo_task) = tcp_echo().await;
    cfg.relay.masque_server = Some(sink.to_string());
    // gRPC carries; QUIC to the relay is dropped.
    cfg.relay.transport_priority = order;
    assert!(cfg.relay.policy.adaptive_transport, "default is on");
    assert!(
        cfg.relay.policy.rotate_transports_per_session,
        "default is on"
    );
    let store = AsyncStateStore::ephemeral();
    let brain = Brain::new(
        epsilon,
        relay_transport_order_keys(&cfg.relay.transport_priority),
        store.clone(),
    );
    (cfg, brain, store, port, [server, sink_task, echo_task])
}

/// RED before the fix: from the ninth flow on the untried MasqueDerived is
/// put first and flows wait for its connect deadline (5 s by default). Since
/// review R2 it leads one flow, its trial, for at most the trial deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exploring_a_dropped_family_never_holds_a_user_flow() {
    let (cfg, brain, store, port, tasks) = stand(0.0).await;
    let run = flows(&cfg.relay, &brain, &store, port, 24).await;
    run.report("эпсилон 0");
    for task in tasks {
        task.abort();
    }
    run.assert_only_the_trial_held();
}

/// The product's epsilon (0.1) shuffles the order for a tenth of the flows
/// whatever was learned; measured beside the deterministic run.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn random_exploration_never_holds_a_user_flow() {
    let (cfg, brain, store, port, tasks) = stand(0.1).await;
    let run = flows(&cfg.relay, &brain, &store, port, 40).await;
    run.report("эпсилон 0.1");
    for task in tasks {
        task.abort();
    }
    run.assert_only_the_trial_held();
}

/// A client restart keeps the Brain's state (the store); the new process
/// must not lead its first flows into the family that never carried.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restart_does_not_lead_flows_back_into_a_dropped_family() {
    let (cfg, brain, store, port, tasks) = stand(0.0).await;
    let before = flows(&cfg.relay, &brain, &store, port, 16).await;
    before.report("до перезапуска");
    let restarted = Brain::new(
        0.0,
        relay_transport_order_keys(&cfg.relay.transport_priority),
        store.clone(),
    );
    let after = flows(&cfg.relay, &restarted, &store, port, 8).await;
    after.report("после перезапуска");
    for task in tasks {
        task.abort();
    }
    assert!(
        after.held().is_empty(),
        "flows held after the restart (flow, ms): {:?}",
        after.held()
    );
}

/// The relay profile rotated the configured order once per 15-minute drift
/// epoch, after the Brain's order was set; for half the epochs that put the
/// dropped QUIC family first and every flow of the epoch waited for it.
/// Configuring `[MasqueDerived, GrpcStream]` is that rotation in any epoch:
/// only the first flow of a cold start, which has nothing proven and follows
/// the configured order, may wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rotated_order_never_holds_a_flow_after_the_first() {
    let (cfg, brain, store, port, tasks) = stand_with_order(
        0.1,
        vec![
            TunnelTransportFamily::MasqueDerived,
            TunnelTransportFamily::GrpcStream,
        ],
    )
    .await;
    let run = flows(&cfg.relay, &brain, &store, port, 24).await;
    run.report("QUIC первым в заданном порядке");
    for task in tasks {
        task.abort();
    }
    let later: Vec<_> = run
        .held()
        .into_iter()
        .filter(|(flow, _)| *flow > 1)
        .collect();
    assert!(
        later.is_empty(),
        "flows after the first held (flow, ms): {later:?}"
    );
    // The cold start follows the configured order and waits for QUIC: the
    // measure sees the wait this test guards against.
    assert!(
        run.held().first().is_some_and(|(flow, _)| *flow == 1),
        "the cold start's wait for the dropped QUIC family was not counted: {:?}",
        run.held()
    );
}

/// The rotation still varies the shape, but only between families that
/// carried: QUIC is dropped, gRPC and WebSocket have carried before. With a
/// one-second drift epoch the first family of the flows changes during the
/// run; no flow starts on QUIC and none waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rotation_drifts_between_proven_families_and_never_holds_a_flow() {
    let (mut cfg, brain, store, port, tasks) = stand_with_order(
        0.0,
        vec![
            TunnelTransportFamily::MasqueDerived,
            TunnelTransportFamily::HttpsWs,
            TunnelTransportFamily::GrpcStream,
        ],
    )
    .await;
    cfg.relay.policy.drift_epoch_secs = 1;
    store
        .update(|snapshot| {
            for (strategy, trials, successes) in [
                ("masque_derived", 6, 0),
                ("https_ws", 9, 9),
                ("grpc_stream", 9, 9),
            ] {
                snapshot.strategy_stats.insert(
                    format!("earlier|{strategy}"),
                    aegis_core::state_v2::StrategyStatsV2 {
                        trials,
                        successes,
                        ..Default::default()
                    },
                );
            }
        })
        .await;
    let mut waits = Vec::new();
    let mut walls = Vec::new();
    let mut firsts = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        let flow = user_flow(&cfg.relay, &brain, &store, port).await;
        waits.push(flow.explored);
        walls.push(flow.wall);
        firsts.push(flow.first);
        let seen = |family| firsts.contains(&Some(family));
        if firsts.len() >= 8
            && seen(TunnelTransportFamily::HttpsWs)
            && seen(TunnelTransportFamily::GrpcStream)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    for task in tasks {
        task.abort();
    }
    let count = |family| {
        firsts
            .iter()
            .filter(|first| **first == Some(family))
            .count()
    };
    let run = Run {
        waits,
        walls,
        explored_first: count(TunnelTransportFamily::MasqueDerived),
    };
    run.report(&format!(
        "поворот среди проверенных (первым WebSocket {}, gRPC {})",
        count(TunnelTransportFamily::HttpsWs),
        count(TunnelTransportFamily::GrpcStream)
    ));
    assert_eq!(run.explored_first, 0, "QUIC first: {firsts:?}");
    assert!(run.held().is_empty(), "held (flow, ms): {:?}", run.held());
    assert!(
        count(TunnelTransportFamily::HttpsWs) > 0 && count(TunnelTransportFamily::GrpcStream) > 0,
        "the shape never drifted between the proven families: {firsts:?}"
    );
}
