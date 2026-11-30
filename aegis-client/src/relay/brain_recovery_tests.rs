//! Minimal reproductions of live findings 8 and 9 (23 November 2026).
//! Both run the product's outer connection reuse, which the older failover
//! tests do not enable.
use super::*;

async fn reused_session(relay: &RelaySettings, port: u16, client: TcpStream) -> anyhow::Result<()> {
    super::super::secure::reuse_outer_scope(super::super::run_relay_tunnel(
        client,
        relay,
        "127.0.0.1".into(),
        port,
        None,
        None,
        None,
    ))
    .await
}

fn spawn_session(
    relay: &RelaySettings,
    port: u16,
    client: TcpStream,
) -> tokio::task::JoinHandle<anyhow::Result<()>> {
    let relay = relay.clone();
    tokio::spawn(async move { reused_session(&relay, port, client).await })
}

/// One short session on the pooled connection, finished before returning.
async fn short(relay: &RelaySettings, port: u16) {
    let (mut app, client) = local_pair().await;
    let session = spawn_session(relay, port, client);
    app.write_all(b"short").await.unwrap();
    app.shutdown().await.unwrap();
    let mut echoed = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), app.read_to_end(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(echoed, b"short");
    tokio::time::timeout(Duration::from_secs(10), session)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

/// A session that stays open, proven by one echo.
async fn long(
    relay: &RelaySettings,
    port: u16,
) -> (TcpStream, tokio::task::JoinHandle<anyhow::Result<()>>) {
    let (mut app, client) = local_pair().await;
    let session = spawn_session(relay, port, client);
    app.write_all(b"long").await.unwrap();
    let mut echoed = [0; 4];
    tokio::time::timeout(Duration::from_secs(10), app.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    (app, session)
}

/// A forwarder that holds both directions of the connections accepted so
/// far; connections accepted later pass.
struct FlowFreezer {
    address: SocketAddr,
    accepted: Arc<AtomicUsize>,
    frozen_below: Arc<AtomicUsize>,
    _task: Owned,
}

impl FlowFreezer {
    async fn start(upstream: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let frozen_below = Arc::new(AtomicUsize::new(0));
        let (count, below) = (accepted.clone(), frozen_below.clone());
        let task = Owned(tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let index = count.fetch_add(1, Ordering::SeqCst);
                let below = below.clone();
                tokio::spawn(async move {
                    let Ok(server) = TcpStream::connect(upstream).await else {
                        return;
                    };
                    let (cr, cw) = client.into_split();
                    let (sr, sw) = server.into_split();
                    tokio::join!(
                        hold_copy(cr, sw, index, below.clone()),
                        hold_copy(sr, cw, index, below)
                    );
                });
            }
        }));
        Self {
            address,
            accepted,
            frozen_below,
            _task: task,
        }
    }

    fn freeze_open(&self) {
        self.frozen_below
            .store(self.accepted.load(Ordering::SeqCst), Ordering::SeqCst);
    }
}

async fn hold_copy(
    mut from: tokio::net::tcp::OwnedReadHalf,
    mut to: tokio::net::tcp::OwnedWriteHalf,
    index: usize,
    frozen_below: Arc<AtomicUsize>,
) {
    let mut buffer = vec![0; 16 * 1024];
    loop {
        let n = match from.read(&mut buffer).await {
            Ok(0) | Err(_) => 0,
            Ok(n) => n,
        };
        while index < frozen_below.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        if n == 0 {
            let _ = to.shutdown().await;
            return;
        }
        if to.write_all(&buffer[..n]).await.is_err() {
            return;
        }
    }
}

/// Finding 9: only the open TCP connection is frozen and the second carrier
/// drops SYNs; a new TCP connection to the first carrier passes. A failed
/// establishment on the reused connection must retire it, so a later session
/// dials a new one. RED: no second connection is dialed while the first has
/// an open stream.
#[tokio::test]
async fn an_establishment_timeout_on_a_reused_connection_retires_it() {
    let stack = Stack::new().await;
    let target = tcp_echo().await;
    let freezer = FlowFreezer::start(stack.a.address()).await;
    let mut settings = policy();
    // Keep finding 8 out of this test.
    settings.liveness_interval_ms = 0;
    let mut relay = stack.relay(Some(settings));
    relay.server = freezer.address.to_string();
    relay.endpoints[0].server = freezer.address.to_string();
    set_test_network(&relay, NetworkKey::UNKNOWN);
    stack.b.set(Fault::DropSyn).await;
    let port = target.address.port();
    let (mut original_app, original_session) = long(&relay, port).await;
    assert_eq!(freezer.accepted.load(Ordering::SeqCst), 1);
    freezer.freeze_open();
    let mut opened = false;
    for _ in 0..4 {
        let (mut app, client) = local_pair().await;
        let session = spawn_session(&relay, port, client);
        app.write_all(b"after").await.unwrap();
        let mut echoed = [0; 5];
        let read = tokio::time::timeout(Duration::from_secs(6), app.read_exact(&mut echoed)).await;
        session.abort();
        if matches!(read, Ok(Ok(_))) && &echoed == b"after" {
            opened = true;
            break;
        }
    }
    assert!(
        opened,
        "no session opened on a fresh connection; connections dialed: {}",
        freezer.accepted.load(Ordering::SeqCst)
    );
    assert!(freezer.accepted.load(Ordering::SeqCst) >= 2);
    freezer.frozen_below.store(0, Ordering::SeqCst);
    original_app.write_all(b"still").await.unwrap();
    let mut echo = [0; 5];
    tokio::time::timeout(Duration::from_secs(3), original_app.read_exact(&mut echo))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echo, b"still", "retirement must preserve the live stream");
    original_session.abort();
}

/// The first owner exits; every remaining stream must still share liveness.
#[tokio::test]
async fn pooled_liveness_outlives_first_session_and_closes_all_frozen_streams() {
    let stack = Stack::new().await;
    let target = tcp_echo().await;
    let relay = stack.relay(Some(policy()));
    let port = target.address.port();
    short(&relay, port).await;
    let (_app1, mut session1) = long(&relay, port).await;
    let (_app2, mut session2) = long(&relay, port).await;
    assert_eq!(stack.a.forwarded(), 1, "all streams reuse one TCP");
    stack.a.set(Fault::Freeze).await;
    let ended = tokio::time::timeout(Duration::from_millis(4750), async {
        tokio::join!(&mut session1, &mut session2)
    })
    .await;
    session1.abort();
    session2.abort();
    let (one, two) = ended.expect("connection liveness must close every frozen stream");
    for result in [one, two] {
        assert!(result.unwrap().is_err(), "a frozen stream cannot succeed");
    }
    stack.a.set(Fault::Pass).await;
    let mut recovery = relay.clone();
    recovery.carrier_failover = None;
    short(&recovery, port).await;
    assert_eq!(
        stack.a.forwarded(),
        2,
        "a frozen connection cannot be issued again"
    );
}
