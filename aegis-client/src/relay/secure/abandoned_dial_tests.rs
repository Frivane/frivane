//! Enrolled QUIC dials whose network goes away, against the real relay: which
//! of its two counts per peer IP they hold, and for how long. The macOS
//! provider's permits after a network change rest on these numbers
//! (`establish_outer.rs` there).
use super::*;
use aegis_client::prepared_enrolled_quic::{
    pre_auth_transport_failure, HeldQuicConnection, PreparedQuicClient,
};
use std::sync::atomic::{AtomicBool, Ordering};

const DIAL: Duration = Duration::from_secs(5);

fn client(lab: &Lab) -> PreparedQuicClient {
    let credentials = lab.settings.inner_tls.as_ref().unwrap();
    PreparedQuicClient::from_held(
        &std::fs::read(&lab._identity.outer_ca).unwrap(),
        &std::fs::read(&credentials.cert).unwrap(),
        &std::fs::read(&credentials.key).unwrap(),
    )
    .unwrap()
}

/// The way of one dial to the relay, which ends when `gone` is set: neither
/// side hears of the other again. Its address for the relay is 127.0.0.1.
async fn network(lab: &mut Lab, gone: Arc<AtomicBool>) -> std::net::SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let up = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    up.connect(lab.quic).await.unwrap();
    let address = socket.local_addr().unwrap();
    lab.tasks.0.spawn(async move {
        let (mut there, mut back) = ([0; 2048], [0; 2048]);
        let mut client = None;
        while !gone.load(Ordering::SeqCst) {
            tokio::select! {
                read = socket.recv_from(&mut there) => {
                    let (read, from) = read?;
                    client = Some(from);
                    if !gone.load(Ordering::SeqCst) {
                        up.send(&there[..read]).await?;
                    }
                }
                read = up.recv(&mut back) => {
                    if let Some(client) = client {
                        socket.send_to(&back[..read?], client).await?;
                    }
                }
            }
        }
        Ok(())
    });
    address
}

/// `dials` that lose their network at the end of the outer handshake, before
/// they ask for a carrier.
async fn abandon(lab: &mut Lab, client: &PreparedQuicClient, dials: usize) {
    for _ in 0..dials {
        let gone = Arc::new(AtomicBool::new(false));
        let peer = network(lab, gone.clone()).await;
        let ask = move || {
            gone.store(true, Ordering::SeqCst);
            false
        };
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let dialed = client
            .connect_asking(peer, "site.test", socket, (DIAL, ask), Arc::new(()))
            .await;
        let error = dialed.err().expect("withdrawn").to_string();
        assert!(error.contains("withdrawn before CONNECT"), "{error}");
    }
}

async fn dial(lab: &Lab, client: &PreparedQuicClient) -> anyhow::Result<HeldQuicConnection> {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .connect(lab.quic, "site.test", socket, DIAL, Arc::new(()))
        .await
}

/// `carriers` are open already, so that the relay holds a place of both counts for
/// each, then authenticate on all of them.
async fn authenticate(lab: &Lab, carriers: Vec<HeldQuicConnection>) -> usize {
    let credentials = lab.settings.inner_tls.as_ref().unwrap();
    let identity = secure_channel::Client::load(credentials).unwrap();
    // The relay takes the inner place right after its 200.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut opened = Vec::new();
    for carrier in carriers {
        let (stream, driver) = carrier.into_parts();
        let driver = Driver(tokio::spawn(async move {
            let _ = driver.await;
        }));
        let inner = tokio::time::timeout(DIAL, identity.connect(stream)).await;
        opened.extend(inner.unwrap().ok().map(|inner| (inner, driver)));
    }
    opened.len()
}

/// Each case is what the provider's permits allow at worst: twelve dials
/// stranded by one network change and a whole session after its first 6 s;
/// twelve each of two devices and their two times four within those 6 s; the
/// thirty of three changes and the renewals after them.
#[tokio::test]
async fn abandoned_outer_handshakes_leave_the_relays_handshakes_free() {
    let limits = aegis_server::config::ServerLimits::default();
    assert_eq!(limits.max_unauthenticated_connections_per_ip, 32);
    assert_eq!(limits.read_timeout_ms, 30_000);
    for (abandoned, opened) in [(12, 12), (24, 8), (30, 2)] {
        let mut lab = Lab::new().await;
        let client = client(&lab);
        let began = std::time::Instant::now();
        abandon(&mut lab, &client, abandoned).await;
        let mut carriers = Vec::new();
        for _ in 0..opened {
            carriers.push(dial(&lab, &client).await.unwrap());
        }
        let authenticated = authenticate(&lab, carriers).await;
        println!("abandoned {abandoned}, then at once {opened}: {authenticated} authenticated");
        assert_eq!(authenticated, opened);
        assert!(began.elapsed() < Duration::from_secs(25), "holds ran out");
    }
}

/// A place before authentication stays held until the relay's read timeout,
/// and the dial after the 32nd is refused: to the client the same as a
/// carrier that does not work.
#[tokio::test]
async fn the_thirty_third_dial_is_refused_until_the_read_timeout() {
    let mut lab = Lab::configured(false, |cfg| cfg.limits.read_timeout_ms = 10_000).await;
    let client = client(&lab);
    let began = std::time::Instant::now();
    abandon(&mut lab, &client, 32).await;
    let error = dial(&lab, &client).await.err().expect("refused");
    assert_eq!(pre_auth_transport_failure(&error), Some(false), "{error:#}");
    assert!(began.elapsed() < Duration::from_secs(9), "holds ran out");
    tokio::time::sleep_until((began + Duration::from_secs(21)).into()).await;
    let carrier = dial(&lab, &client).await.unwrap();
    assert_eq!(authenticate(&lab, vec![carrier]).await, 1);
}

/// A carrier that was asked for holds one of the 16: why the provider counts
/// such dials for as long as that handshake may last.
#[tokio::test]
async fn an_asked_carrier_holds_one_of_sixteen_handshakes() {
    let lab = Lab::new().await;
    let client = client(&lab);
    let mut carriers = Vec::new();
    for _ in 0..18 {
        // The relay ends the one beyond its bound right after its 200.
        carriers.extend(dial(&lab, &client).await.ok());
    }
    assert_eq!(authenticate(&lab, carriers).await, 16);
}
