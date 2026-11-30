//! Real native device TLS/H2, independent proxy/target listeners and churn.
//! Local socket custody only; not installed DEB/pcap or cross-host attestation.
use super::tests::{pool, stats, Task};
use super::*;
use aegis_client::routing_export::RoutingExport;
use aegis_core::routing_export::{DialStage, ExportConfig, Record, RoutingEvent, Work};
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

fn proxy(listener: TcpListener, upstream: String, accepted: Arc<AtomicUsize>) -> Task {
    Task(tokio::spawn(async move {
        let mut sockets = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                connection = listener.accept() => {
                    let (mut downstream, _) = connection.unwrap();
                    accepted.fetch_add(1, Ordering::SeqCst);
                    let upstream = upstream.clone();
                    sockets.spawn(async move {
                        let mut upstream = TcpStream::connect(upstream).await.unwrap();
                        let _ = tokio::io::copy_bidirectional(&mut downstream, &mut upstream).await;
                    });
                }
                Some(result) = sockets.join_next() => { result.unwrap(); }
            }
        }
    }))
}

async fn selected_exchange(selection: &Selection, target: &TcpListener) {
    selection.rank(selection.pool.clone()).unwrap();
    let ticket = selection
        .attempt(&selection.pool[0].server)
        .unwrap()
        .unwrap();
    let selected =
        super::super::relay_settings_for_endpoint(&selection.settings, &selection.pool[0]);
    let local = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut app = TcpStream::connect(local.local_addr().unwrap())
        .await
        .unwrap();
    let (mut client, _) = local.accept().await.unwrap();
    let counters = super::super::RelaySessionCounters::default();
    let flow = super::super::secure::run_with_endpoint(
        &mut client,
        &selected,
        "127.0.0.1".into(),
        target.local_addr().unwrap().port(),
        None,
        &counters,
        Some(&ticket),
        None,
        None,
    );
    let application = async {
        app.write_all(b"ping").await.unwrap();
        app.shutdown().await.unwrap();
        let mut bytes = Vec::new();
        app.read_to_end(&mut bytes).await.unwrap();
        assert_eq!(bytes, b"pong");
    };
    let peer = async {
        let (mut socket, _) = target.accept().await.unwrap();
        let mut bytes = Vec::new();
        socket.read_to_end(&mut bytes).await.unwrap();
        assert_eq!(bytes, b"ping");
        socket.write_all(b"pong").await.unwrap();
        socket.shutdown().await.unwrap();
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        let (result, (), ()) = tokio::join!(flow, application, peer);
        result.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn native_export_corresponds_to_independent_listener_restart_and_deadline() {
    let directory = tempfile::tempdir().unwrap();
    let (mut settings, _servers) = pool(directory.path()).await;
    let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = front.local_addr().unwrap();
    let backup = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = settings.relay.endpoints[0].server.clone();
    let accepted = Arc::new(AtomicUsize::new(0));
    let mut front_task = proxy(front, upstream.clone(), accepted.clone());
    settings.relay.endpoints[0].server = address.to_string();
    settings.relay.server = address.to_string();
    settings.relay.endpoints[1].server = backup.local_addr().unwrap().to_string();
    settings.relay.connect_timeout_ms = 20_000;
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut selection = prepare(
        &settings.relay,
        "127.0.0.1",
        target.local_addr().unwrap().port(),
        "tcp",
    )
    .unwrap()
    .unwrap();
    let path = directory.path().join("native.jsonl");
    selection.learner = selection.learner.with_research_export(Arc::new(
        RoutingExport::open(&ExportConfig {
            path: path.clone(),
            max_bytes: 1024 * 1024,
            works: vec![Work::NonStationaryBandits],
        })
        .unwrap(),
    ));
    selected_exchange(&selection, &target).await;
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
    front_task.0.abort();
    assert!((&mut front_task.0).await.unwrap_err().is_cancelled());
    // Churn is owned by the listener, not declared by the learner. Closing the
    // proxy also closes its active pooled TLS/H2 socket.
    tokio::task::yield_now().await;
    selection.rank(selection.pool.clone()).unwrap();
    let ticket = selection
        .attempt(&selection.pool[0].server)
        .unwrap()
        .unwrap();
    let selected = super::super::relay_settings_for_endpoint(&settings.relay, &selection.pool[0]);
    let local = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let _app = TcpStream::connect(local.local_addr().unwrap())
        .await
        .unwrap();
    let (mut client, _) = local.accept().await.unwrap();
    let counters = super::super::RelaySessionCounters::default();
    let error = super::super::secure::run_with_endpoint(
        &mut client,
        &selected,
        "127.0.0.1".into(),
        target.local_addr().unwrap().port(),
        None,
        &counters,
        Some(&ticket),
        None,
        None,
    )
    .await
    .unwrap_err();
    assert!(super::super::secure::retryable_pre_auth_failure(&error));
    ticket.pre_auth_failure();
    drop(ticket);
    assert!(selection
        .attempt(&selection.pool[0].server)
        .unwrap()
        .is_none());
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
    let front = TcpListener::bind(address).await.unwrap();
    let _restarted = proxy(front, upstream, accepted.clone());
    tokio::time::sleep(Duration::from_millis(1050)).await;
    selected_exchange(&selection, &target).await;
    assert_eq!(accepted.load(Ordering::SeqCst), 2);
    assert_eq!(stats(&selection), vec![(3, 2.0 / 3.0), (0, 0.0)]);
    // Exhaustion must refuse before an additional dial, not invent an outcome.
    selection.set_deadline(tokio::time::Instant::now());
    assert!(selection.attempt(&selection.pool[0].server).is_err());
    assert_eq!(accepted.load(Ordering::SeqCst), 2);
    assert!(
        tokio::time::timeout(Duration::from_millis(100), backup.accept())
            .await
            .is_err()
    );
    let rows: Vec<Record> = std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let connected = rows
        .iter()
        .filter(|r| {
            matches!(
                r.observation,
                RoutingEvent::Dial {
                    stage: DialStage::Connected,
                    ..
                }
            )
        })
        .count();
    let failed = rows
        .iter()
        .filter(|r| {
            matches!(
                r.observation,
                RoutingEvent::Dial {
                    stage: DialStage::Failed,
                    ..
                }
            )
        })
        .count();
    assert_eq!((connected, failed), (2, 1));
    assert_eq!(
        rows.iter()
            .filter(|r| matches!(
                r.observation,
                RoutingEvent::Outcome {
                    reward: Some(1),
                    ..
                }
            ))
            .count(),
        2
    );
}
