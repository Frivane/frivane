//! The relay counts a device handshake until it has read our last flight, not
//! until the target answers. Flows to silent addresses must not hold the
//! places new flows need.
use super::*;
use std::sync::atomic::AtomicU64;

/// An address whose accept queue is full: the kernel drops every further SYN.
struct Silent {
    target: SocketAddr,
    _listener: TcpListener,
    _queued: tokio::task::JoinSet<()>,
}

impl Silent {
    async fn start() -> Self {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = socket.listen(1).unwrap();
        let target = listener.local_addr().unwrap();
        let mut queued = tokio::task::JoinSet::new();
        for _ in 0..8 {
            queued.spawn(async move {
                let _queued = TcpStream::connect(target).await;
                std::future::pending::<()>().await;
            });
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let probe = TcpStream::connect(target);
        assert!(
            tokio::time::timeout(Duration::from_millis(500), probe)
                .await
                .is_err(),
            "the target answers; the test proves nothing"
        );
        Self {
            target,
            _listener: listener,
            _queued: queued,
        }
    }
}

/// A path whose one-way delay can change while it carries traffic. Only the
/// first connection's delay changes: what it delays then races with
/// handshakes on the others.
async fn path(upstream: SocketAddr, half_ms: Arc<AtomicU64>) -> (SocketAddr, Owned) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let steady = Arc::new(AtomicU64::new(half_ms.load(Ordering::SeqCst)));
        let mut first = true;
        while let Ok((client, _)) = listener.accept().await {
            let half_ms = if std::mem::take(&mut first) {
                half_ms.clone()
            } else {
                steady.clone()
            };
            let Ok(server) = TcpStream::connect(upstream).await else {
                continue;
            };
            let _ = client.set_nodelay(true);
            let _ = server.set_nodelay(true);
            let (cr, cw) = client.into_split();
            let (sr, sw) = server.into_split();
            tokio::spawn(delayed(cr, sw, half_ms.clone()));
            tokio::spawn(delayed(sr, cw, half_ms.clone()));
        }
    });
    (address, Owned(task))
}

async fn delayed(
    mut read: tokio::net::tcp::OwnedReadHalf,
    mut write: tokio::net::tcp::OwnedWriteHalf,
    half_ms: Arc<AtomicU64>,
) {
    let (send, mut arrive) =
        tokio::sync::mpsc::unbounded_channel::<(tokio::time::Instant, Vec<u8>)>();
    tokio::spawn(async move {
        while let Some((at, bytes)) = arrive.recv().await {
            tokio::time::sleep_until(at).await;
            if write.write_all(&bytes).await.is_err() {
                return;
            }
        }
        let _ = write.shutdown().await;
    });
    let mut buf = vec![0u8; 64 * 1024];
    while let Ok(n) = read.read(&mut buf).await {
        let half = Duration::from_millis(half_ms.load(Ordering::SeqCst));
        let at = tokio::time::Instant::now() + half;
        if n == 0 || send.send((at, buf[..n].to_vec())).is_err() {
            break;
        }
    }
}

async fn silent_flow(relay: RelaySettings, target: SocketAddr) {
    super::super::secure::reuse_outer_scope(async move {
        let pair = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _app = TcpStream::connect(pair.local_addr().unwrap())
            .await
            .unwrap();
        let (local, _) = pair.accept().await.unwrap();
        let (host, port) = (target.ip().to_string(), target.port());
        let _ = super::super::run_relay_tunnel(local, &relay, host, port, None, None, None).await;
    })
    .await;
}

struct Case {
    silent: usize,
    devices: usize,
    stall: bool,
}

struct Outcome {
    /// Seconds each new flow took to its first echo; `None` past 19 s.
    new: Vec<Option<f32>>,
    /// Relays, one per device, whose estimate a budget refusal turned off.
    estimate_off: usize,
}

impl Outcome {
    fn line(&self) -> String {
        let times: Vec<String> = self
            .new
            .iter()
            .map(|time| time.map_or("timeout".into(), |time| format!("{time:.1}")))
            .collect();
        format!(
            "estimate_off={} new=[{}]",
            self.estimate_off,
            times.join(" ")
        )
    }

    fn slowest(&self) -> f32 {
        self.new
            .iter()
            .map(|time| time.unwrap_or(f32::INFINITY))
            .fold(0.0, f32::max)
    }
}

/// `silent` flows to a silent address per device, then twelve new flows to
/// an echo, one every 400 ms. Every device sits behind the same address.
async fn measure(case: Case) -> Outcome {
    let fixture = IdentityFixture::new().unwrap();
    let mut cfg = direct_server(&fixture);
    cfg.transport
        .inner_tls
        .as_mut()
        .unwrap()
        .handshake_timeout_ms = 5_000;
    let (server, _server) = start_server(cfg).await;
    let half = Arc::new(AtomicU64::new(50));
    let silent = Silent::start().await;
    let mut relays = Vec::new();
    let mut paths = Vec::new();
    for _ in 0..case.devices {
        let (address, task) = path(server, half.clone()).await;
        paths.push(task);
        let mut relay = client(&fixture, None);
        relay.server = address.to_string();
        relay.connect_timeout_ms = 15_000;
        tcp_exchanges(&relay, 1).await;
        relays.push(relay);
    }
    let mut flows = tokio::task::JoinSet::new();
    for relay in &relays {
        for _ in 0..case.silent {
            flows.spawn(silent_flow(relay.clone(), silent.target));
        }
    }
    if case.stall {
        // Handshakes are done at the client; its last flight is still on a
        // path that has just become forty times slower.
        tokio::time::sleep(Duration::from_millis(120)).await;
        half.store(2_000, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(3_000)).await;
        half.store(50, Ordering::SeqCst);
    } else {
        tokio::time::sleep(Duration::from_millis(700)).await;
    }
    let mut new = tokio::task::JoinSet::new();
    for n in 0..12 {
        let relay = relays[n % relays.len()].clone();
        new.spawn(async move {
            let started = Instant::now();
            let done = tokio::time::timeout(Duration::from_secs(19), tcp_exchanges(&relay, 1));
            (n, done.await.ok().map(|_| started.elapsed().as_secs_f32()))
        });
        tokio::time::sleep(Duration::from_millis(400)).await;
    }
    let mut times = vec![None; 12];
    while let Some(done) = new.join_next().await {
        let (n, time) = done.unwrap();
        times[n] = time;
    }
    let estimate_off = relays
        .iter()
        .filter(|relay| !super::super::secure::handshake_estimate_on(&relay.server))
        .count();
    flows.abort_all();
    while flows.join_next().await.is_some() {}
    Outcome {
        new: times,
        estimate_off,
    }
}

async fn one_device(silent: usize, limit: f32) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let outcome = measure(Case {
        silent,
        devices: 1,
        stall: false,
    })
    .await;
    println!("silent={silent} {}", outcome.line());
    assert_eq!(outcome.estimate_off, 0, "{}", outcome.line());
    // Before: 16 silent flows held new ones 4.8 s, 40 held them 15 s, and
    // after 100 none opened within 19 s.
    assert!(outcome.slowest() < limit, "{}", outcome.line());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sixteen_silent_flows_do_not_hold_new_ones() {
    one_device(16, 2.0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forty_silent_flows_do_not_hold_new_ones() {
    one_device(40, 2.0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hundred_silent_flows_do_not_stop_new_ones() {
    one_device(100, 4.0).await;
}

/// Two devices behind one address take more than the relay's sixteen places.
/// The refused handshakes are retried once and the estimate goes off.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refusal_for_the_budget_is_retried_and_turns_the_estimate_off() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let outcome = measure(Case {
        silent: 40,
        devices: 2,
        stall: false,
    })
    .await;
    println!("silent=40 devices=2 {}", outcome.line());
    assert!(outcome.estimate_off >= 1, "{}", outcome.line());
    assert!(
        outcome.new.iter().all(Option::is_some),
        "{}",
        outcome.line()
    );
}

/// The numbers for the record: every case, including a path that stalls
/// right after the handshakes, when the estimate is too early.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measurement, about three minutes"]
async fn compare() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    for (silent, devices, stall) in [
        (0, 1, false),
        (16, 1, false),
        (40, 1, false),
        (100, 1, false),
        (16, 2, false),
        (40, 2, false),
        (16, 1, true),
        (40, 1, true),
        (100, 1, true),
    ] {
        let outcome = tokio::spawn(measure(Case {
            silent,
            devices,
            stall,
        }))
        .await
        .unwrap();
        println!(
            "RESULT silent={silent} devices={devices} stall={stall} {}",
            outcome.line()
        );
    }
}
