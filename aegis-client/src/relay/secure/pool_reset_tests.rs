use super::*;

/// Соединение пула без сети: клиент HTTP/2 поверх канала в памяти.
async fn pooled(liveness: Option<std::sync::Arc<ConnectionLiveness>>) -> SharedOuter {
    let (io, _peer) = tokio::io::duplex(64 * 1024);
    let (client, connection) = h2::client::handshake(io).await.expect("h2 preface");
    let state = std::sync::Arc::new(std::sync::atomic::AtomicU8::new(CONNECTION_RUNNING));
    let driver = Driver(tokio::spawn(async move {
        let _ = connection.await;
    }));
    SharedOuter {
        sender: std::sync::Mutex::new(client),
        send: send_stall::ConnectionSend::new(std::sync::Arc::clone(&state), None, 0),
        state,
        ping: std::sync::Mutex::new(None),
        driver,
        active: std::sync::Arc::new(AtomicUsize::new(0)),
        saturated: std::sync::Arc::new(AtomicBool::new(false)),
        silent: std::sync::Arc::new(AtomicBool::new(false)),
        quiet: std::sync::Arc::new(std::sync::Mutex::new(Quiet { since: None })),
        traffic_rtt: std::sync::Mutex::new(None),
        liveness: std::sync::Mutex::new(liveness),
    }
}

fn hub() -> std::sync::Arc<ConnectionLiveness> {
    let (notes, watch) = tokio::sync::watch::channel(LivenessNote::Quiet);
    std::sync::Arc::new(ConnectionLiveness {
        subscribers: AtomicUsize::new(1),
        notes,
        watch,
        reported_collapse: AtomicU64::new(0),
        reported_freeze: AtomicBool::new(false),
    })
}

#[tokio::test]
async fn network_change_freezes_subscribers_and_closes_silently() {
    let hub = hub();
    let mut watch = hub.watch.clone();
    let shared = pooled(Some(std::sync::Arc::clone(&hub))).await;
    abandon(&shared);
    assert!(
        shared.silent.load(Ordering::Acquire),
        "закрытие пишет в сокет"
    );
    assert_eq!(shared.state.load(Ordering::Acquire), CONNECTION_FAILED);
    watch.changed().await.expect("hub open");
    assert!(matches!(*watch.borrow(), LivenessNote::Freeze));
    let handle = shared.driver.0.abort_handle();
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while !handle.is_finished() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("задача HTTP/2 не прервана");
    assert!(
        try_reserve(&shared).is_none(),
        "снятое соединение выдаёт потоки"
    );
}

#[tokio::test]
async fn network_change_without_subscribers_still_fails_the_connection() {
    let shared = pooled(None).await;
    abandon(&shared);
    assert!(shared.silent.load(Ordering::Acquire));
    assert_eq!(shared.state.load(Ordering::Acquire), CONNECTION_FAILED);
    assert!(try_reserve(&shared).is_none());
}
