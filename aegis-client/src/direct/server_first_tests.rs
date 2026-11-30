//! Server-first route over actual loopback TCP (audit F46). The client stays
//! silent; only an explicitly admitted destination port may be dialled, the
//! target speaks first, and no substitute first payload is sent upstream.

use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::{timeout, Duration};

const GREETING: &[u8] = b"220 fixture ready\r\n";

fn fixture_brain() -> Arc<Brain> {
    Arc::new(Brain::new(
        0.0,
        vec!["passthrough".into()],
        aegis_core::AsyncStateStore::ephemeral(),
    ))
}

async fn fixture_tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ingress = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (captured, _) = listener.accept().await.unwrap();
    (ingress, captured)
}

fn admitted(port: u16, budget_ms: u64) -> DirectSettings {
    DirectSettings {
        strategies: vec!["passthrough".into()],
        first_chunk_timeout_ms: budget_ms,
        server_first_ports: vec![port],
        ..DirectSettings::default()
    }
}

fn literal(dst: SocketAddr) -> ConnectTarget {
    ConnectTarget {
        host: dst.ip().to_string(),
        port: dst.port(),
    }
}

#[derive(Clone, Copy, Debug)]
enum Entry {
    Direct,
    Auto,
}

async fn handle(
    entry: Entry,
    captured: TcpStream,
    dst: SocketAddr,
    brain: Arc<Brain>,
    direct: &DirectSettings,
    relay: &RelaySettings,
) -> anyhow::Result<()> {
    match entry {
        Entry::Direct => {
            handle_direct(
                captured,
                literal(dst),
                dst,
                brain,
                direct,
                DirectFallbackContext {
                    relay,
                    terminal_policy: DirectTerminalPolicy::PreserveDirectFailure,
                },
                None,
            )
            .await
        }
        Entry::Auto => {
            // Auto keeps an IP-literal target on its direct route.
            handle_auto(
                captured,
                literal(dst),
                dst,
                brain,
                direct,
                DirectFallbackContext {
                    relay,
                    terminal_policy: DirectTerminalPolicy::RelayOrFailClosed,
                },
                None,
            )
            .await
        }
    }
}

async fn greeting_reaches_silent_client(entry: Entry) {
    let (mut ingress, captured) = fixture_tcp_pair().await;
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dst = target.local_addr().unwrap();
    // The product budget is short so the silent phase ends quickly; the outer
    // watchdog only bounds the fixture.
    let direct = admitted(dst.port(), 50);
    let relay = RelaySettings::default();
    let outcome = timeout(Duration::from_secs(5), async {
        tokio::try_join!(
            async {
                handle(entry, captured, dst, fixture_brain(), &direct, &relay)
                    .await
                    .map_err(|error| format!("handler: {error:#}"))
            },
            async {
                let target_side = async {
                    let (mut remote, _) = target.accept().await?;
                    remote.write_all(GREETING).await?;
                    // The first upstream bytes are the client's own reply.
                    let mut first_upstream = [0u8; 6];
                    remote.read_exact(&mut first_upstream).await?;
                    remote.write_all(b"221 bye\r\n").await?;
                    remote.shutdown().await?;
                    let mut remainder = Vec::new();
                    remote.read_to_end(&mut remainder).await?;
                    Ok::<_, std::io::Error>((first_upstream, remainder))
                };
                target_side
                    .await
                    .map_err(|error| format!("target: {error}"))
            },
            async {
                let client_side = async {
                    // The client writes nothing before the server greeting.
                    let mut greeting = [0u8; GREETING.len()];
                    ingress.read_exact(&mut greeting).await?;
                    ingress.write_all(b"QUIT\r\n").await?;
                    let mut response = Vec::new();
                    ingress.read_to_end(&mut response).await?;
                    ingress.shutdown().await?;
                    Ok::<_, std::io::Error>((greeting, response))
                };
                client_side
                    .await
                    .map_err(|error| format!("client: {error}"))
            },
        )
    })
    .await
    .expect("server-first fixture exceeded outer watchdog");
    let ((), (first_upstream, remainder), (greeting, response)) =
        outcome.unwrap_or_else(|error| panic!("{entry:?} server-first route failed: {error}"));
    assert_eq!(greeting, GREETING);
    assert_eq!(&first_upstream, b"QUIT\r\n", "substitute payload upstream");
    assert!(remainder.is_empty(), "unexpected extra upstream bytes");
    assert_eq!(response, b"221 bye\r\n");
}

#[tokio::test]
async fn server_first_greeting_reaches_silent_client_in_direct() {
    greeting_reaches_silent_client(Entry::Direct).await;
}

#[tokio::test]
async fn server_first_greeting_reaches_silent_client_in_auto() {
    greeting_reaches_silent_client(Entry::Auto).await;
}

#[tokio::test]
async fn server_first_cancellation_closes_upstream_and_ingress_without_tasks() {
    let (mut ingress, captured) = fixture_tcp_pair().await;
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dst = target.local_addr().unwrap();
    let direct = admitted(dst.port(), 50);
    let relay = RelaySettings::default();
    let brain = fixture_brain();
    let metrics = tokio::runtime::Handle::current().metrics();
    let tasks_before = metrics.num_alive_tasks();
    let mut handler = Box::pin(handle(Entry::Direct, captured, dst, brain, &direct, &relay));
    // Drive the route until the greeting is delivered; the session is then in
    // its untimed relay phase, so cancellation is the only exit.
    let mut remote = tokio::select! {
        result = &mut handler => panic!("route ended before cancellation: {result:?}"),
        remote = async {
            let (mut remote, _) = target.accept().await.unwrap();
            remote.write_all(GREETING).await.unwrap();
            let mut greeting = [0u8; GREETING.len()];
            ingress.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, GREETING);
            remote
        } => remote,
    };
    assert_eq!(
        metrics.num_alive_tasks(),
        tasks_before,
        "server-first route spawned a task"
    );
    drop(handler);
    let mut byte = [0u8; 1];
    assert_eq!(
        timeout(Duration::from_secs(1), remote.read(&mut byte))
            .await
            .expect("upstream stayed open after cancellation")
            .unwrap(),
        0
    );
    assert_eq!(
        timeout(Duration::from_secs(1), ingress.read(&mut byte))
            .await
            .expect("ingress stayed open after cancellation")
            .unwrap(),
        0
    );
    assert_eq!(metrics.num_alive_tasks(), tasks_before);
}

#[tokio::test]
async fn server_first_silent_target_is_bounded_and_closes_both_sides() {
    let (mut ingress, captured) = fixture_tcp_pair().await;
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dst = target.local_addr().unwrap();
    let direct = admitted(dst.port(), 50);
    let relay = RelaySettings::default();
    let (handled, accepted) = timeout(Duration::from_secs(5), async {
        tokio::join!(
            handle(
                Entry::Direct,
                captured,
                dst,
                fixture_brain(),
                &direct,
                &relay
            ),
            target.accept()
        )
    })
    .await
    .expect("silent server-first route exceeded outer watchdog");
    let error = handled.expect_err("nobody spoke; the route must end");
    assert!(
        error.to_string().starts_with("direct_server_first_silent:"),
        "unexpected phase: {error}"
    );
    let (mut remote, _) = accepted.unwrap();
    let mut byte = [0u8; 1];
    assert_eq!(
        timeout(Duration::from_secs(1), remote.read(&mut byte))
            .await
            .expect("upstream stayed open")
            .unwrap(),
        0
    );
    assert_eq!(
        timeout(Duration::from_secs(1), ingress.read(&mut byte))
            .await
            .expect("ingress stayed open")
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn server_first_needs_explicit_port_admission_outside_hybrid() {
    for (case, hybrid, admit_other_port) in [("other port", false, true), ("hybrid", true, false)] {
        let (mut ingress, captured) = fixture_tcp_pair().await;
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dst = target.local_addr().unwrap();
        let port = if admit_other_port {
            dst.port().wrapping_add(1).max(1)
        } else {
            dst.port()
        };
        let direct = DirectSettings {
            hybrid_geneva: hybrid,
            ..admitted(port, 25)
        };
        let relay = RelaySettings::default();
        let error = timeout(
            Duration::from_secs(1),
            handle(
                Entry::Direct,
                captured,
                dst,
                fixture_brain(),
                &direct,
                &relay,
            ),
        )
        .await
        .unwrap_or_else(|_| panic!("{case}: first read was not bounded"))
        .expect_err("silent client without admission must be refused");
        assert!(
            error
                .to_string()
                .starts_with("direct_initial_read_timeout:"),
            "{case}: unexpected phase: {error}"
        );
        let mut byte = [0u8; 1];
        assert_eq!(
            timeout(Duration::from_millis(200), ingress.read(&mut byte))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert!(
            timeout(Duration::from_millis(50), target.accept())
                .await
                .is_err(),
            "{case}: refused silent client dialled the target"
        );
    }
}

#[tokio::test]
async fn server_first_admission_keeps_eof_before_payload_outbound_free() {
    let (mut ingress, captured) = fixture_tcp_pair().await;
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dst = target.local_addr().unwrap();
    let direct = admitted(dst.port(), 500);
    let relay = RelaySettings::default();
    ingress.shutdown().await.unwrap();
    timeout(
        Duration::from_secs(1),
        handle(
            Entry::Direct,
            captured,
            dst,
            fixture_brain(),
            &direct,
            &relay,
        ),
    )
    .await
    .expect("EOF must end the first read")
    .expect("EOF before payload is not an error");
    assert!(
        timeout(Duration::from_millis(50), target.accept())
            .await
            .is_err(),
        "EOF before payload dialled the admitted target"
    );
}
