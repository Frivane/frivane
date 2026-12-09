//! One refused target, every enrolled carrier, the real accounting path:
//! relay server, `run_relay_tunnel`, its outcome sink, the Brain consumer.

use super::super::{run_relay_tunnel, RelayLearningDisposition, RelayOutcome};
use super::*;
use aegis_core::brain::carrier_failover::CarrierState;
use aegis_core::signals::FailSignal;
use aegis_core::{AsyncStateStore, Brain, StateSnapshot, StrategyKey};

const REFUSAL: &str = "secure relay rejected target";

struct Session {
    error: anyhow::Error,
    outcomes: Vec<RelayOutcome>,
    learned: StateSnapshot,
}

/// A target that refuses at the relay, run through the production consumer.
async fn session(relay: &RelaySettings) -> Session {
    let port = closed_tcp().await.port();
    let pair = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let app = TcpStream::connect(pair.local_addr().unwrap())
        .await
        .unwrap();
    let (local, _) = pair.accept().await.unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let error = tokio::time::timeout(
        Duration::from_secs(20),
        run_relay_tunnel(
            local,
            relay,
            "127.0.0.1".into(),
            port,
            None,
            None,
            Some(&tx),
        ),
    )
    .await
    .expect("a refused target ends the session")
    .expect_err("a refused target must not open");
    drop((tx, app));
    let mut outcomes = Vec::new();
    while let Some(outcome) = rx.recv().await {
        outcomes.push(outcome);
    }

    let store = AsyncStateStore::ephemeral();
    let brain = Brain::new(0.0, vec!["grpc_stream".into()], store.clone());
    let host = "refused.example.invalid";
    let dst: SocketAddr = "203.0.113.51:443".parse().unwrap();
    let key = StrategyKey::for_target(dst, host, 443, Some(host), true);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    for outcome in &outcomes {
        tx.send(outcome.clone()).unwrap();
    }
    drop(tx);
    crate::learn_relay_outcomes(&brain, &key, &mut rx).await;
    Session {
        error,
        outcomes,
        learned: store.snapshot().await,
    }
}

fn trials(learned: &StateSnapshot) -> (u64, u64, u64) {
    let sum = |field: fn(&aegis_core::StrategyStatsV2) -> u64| {
        learned.strategy_stats.values().map(field).sum::<u64>()
    };
    (
        sum(|stats| stats.trials),
        sum(|stats| stats.dpi_blocks),
        sum(|stats| stats.successes),
    )
}

/// `dead_first`: the program starts with a direct pin that is not listening.
/// That dial is a real failure and stays the only recorded sample.
async fn assert_refusal_is_neutral(name: &str, relay: &RelaySettings, dead_first: bool) {
    relay.validate_inner_tls_transport().unwrap();
    let Session {
        error,
        outcomes,
        learned,
    } = session(relay).await;
    assert!(format!("{error:#}").contains(REFUSAL), "{name}: {error:#}");
    let (refused, earlier) = outcomes.split_last().expect("one attempt at least");
    assert_eq!(
        refused.learning,
        RelayLearningDisposition::TargetRefused,
        "{name}: {:?}",
        refused.signal
    );
    assert_eq!(refused.signal, FailSignal::Unknown, "{name}");
    assert_eq!(
        (refused.bytes_sent, refused.bytes_received_observed),
        (0, 0),
        "{name}"
    );
    let dial_failures = u64::from(dead_first);
    assert_eq!(earlier.len() as u64, dial_failures, "{name}");
    for dial in earlier {
        assert_eq!(dial.learning_signal(), Some(&FailSignal::RemoteRefused));
    }
    assert_eq!(trials(&learned), (dial_failures, 0, 0), "{name}");
}

fn program(relay: &mut RelaySettings, channel: CarrierChannel, carrier: SocketAddr) {
    let web = relay.web_response.clone();
    let bridge = relay.https_bridge.clone();
    relay.endpoints = vec![endpoint(relay.server.parse().unwrap()), endpoint(carrier)];
    relay.carrier_program = Some(CarrierProgramSettings {
        routes: vec![
            CarrierRoute {
                channel: CarrierChannel::DirectH2,
                endpoint_index: 0,
            },
            CarrierRoute {
                channel,
                endpoint_index: 1,
            },
        ],
        bridge: bridge.map(|bridge| BridgeDeclaration {
            authority: bridge.authority,
            path: bridge.path,
            enrollment_path: bridge.enrollment_path,
        }),
        web_response: web.map(|web| WebResponseDeclaration {
            fetch_post: None,
            authority: web.authority,
            descriptor_path: web.descriptor_path,
            allowed_ingress_ips: web.allowed_ingress_ips,
        }),
        ech_scope: None,
        fronted_ech_authority: None,
    });
}

async fn behind_a_dead_direct_pin(fixture: &IdentityFixture) -> RelaySettings {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut relay = client(fixture, None);
    relay.server = closed_tcp().await.to_string();
    relay
}

#[tokio::test]
async fn direct_h2_target_refusal_is_not_a_carrier_outcome() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fixture = IdentityFixture::new().unwrap();
    let (address, _server) = start_server(direct_server(&fixture)).await;
    let mut relay = client(&fixture, None);
    relay.server = address.to_string();
    assert_refusal_is_neutral("direct h2", &relay, false).await;
}

#[tokio::test]
async fn https_ws_target_refusal_is_not_a_carrier_outcome() {
    let fixture = IdentityFixture::new().unwrap();
    let mut relay = behind_a_dead_direct_pin(&fixture).await;
    let mut cfg = direct_server(&fixture);
    cfg.transport.secure_websocket_path = Some(aegis_core::carrier_program::SECURE_WS_PATH.into());
    let (address, _server) = start_server(cfg).await;
    program(&mut relay, CarrierChannel::HttpsWs, address);
    assert_refusal_is_neutral("https ws", &relay, true).await;
}

#[tokio::test]
async fn https_bridge_target_refusal_is_not_a_carrier_outcome() {
    let fixture = IdentityFixture::new().unwrap();
    let mut relay = behind_a_dead_direct_pin(&fixture).await;
    let credential = fixture.directory.path().join("bridge-credential");
    aegis_core::secret_file::write_private_new(&credential, &[b'b'; 64]).unwrap();
    let policy = aegis_core::https_bridge::ClientSettings {
        authority: "site.test".into(),
        path: "/private/stream".into(),
        enrollment_path: "/private/enroll".into(),
        credential_file: credential,
    };
    let mut cfg = direct_server(&fixture);
    cfg.transport.https_bridge = Some(aegis_core::https_bridge::ServerSettings {
        carrier: policy.clone(),
        site_html: "<!doctype html><title>Owned site</title>".into(),
    });
    let (address, _server) = start_server(cfg).await;
    relay.https_bridge = Some(policy);
    program(&mut relay, CarrierChannel::OwnHttpsBridge, address);
    assert_refusal_is_neutral("https bridge", &relay, true).await;
}

#[tokio::test]
async fn web_response_target_refusal_is_not_a_carrier_outcome() {
    let fixture = IdentityFixture::new().unwrap();
    let mut relay = behind_a_dead_direct_pin(&fixture).await;
    let mut harness = Harness::new(&fixture, 8_000).await.unwrap();
    relay.web_response = Some(WebResponseSettings {
        tcp_rotation: Default::default(),
        authority: "site.test".into(),
        descriptor_path: "/private/descriptor".into(),
        allowed_ingress_ips: vec!["127.0.0.1".parse().unwrap()],
        credential_file: fixture.admission_file.clone(),
    });
    program(&mut relay, CarrierChannel::WebResponse, harness.bootstrap());
    assert_refusal_is_neutral("web response", &relay, true).await;
    harness.finish().await.unwrap();
}

#[tokio::test]
async fn enrolled_quic_target_refusal_is_not_a_carrier_outcome() {
    let fixture = IdentityFixture::new().unwrap();
    let mut relay = behind_a_dead_direct_pin(&fixture).await;
    let (address, _server) = start_server(enrolled_quic_config(&fixture)).await;
    program(&mut relay, CarrierChannel::MasqueQuic, address);
    // The byte races the end of the server session; once is not enough.
    for round in 0..20 {
        let started = Instant::now();
        assert_refusal_is_neutral(&format!("enrolled quic {round}"), &relay, true).await;
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "a delivered refusal does not wait for the 20 s write timeout"
        );
    }
}

/// The relay keeps serving the same device after it refused a target. The
/// refusal is remembered neither against the carrier nor as its success.
#[tokio::test]
async fn refused_target_leaves_the_carrier_healthy() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fixture = IdentityFixture::new().unwrap();
    let (direct, _direct) = start_server(direct_server(&fixture)).await;
    let (quic, _quic) = start_server(enrolled_quic_config(&fixture)).await;
    let mut relay = client(&fixture, Some(failover()));
    h2_then_quic(&mut relay, direct, quic);
    set_test_network(&relay, NetworkKey::UNKNOWN);
    assert_refusal_is_neutral("failover pool", &relay, false).await;
    let remembered = |relay: &RelaySettings| {
        inspect(relay, |controller| {
            (
                controller.active(NetworkKey::UNKNOWN),
                controller.state(NetworkKey::UNKNOWN, 0, Instant::now()),
            )
        })
    };
    // Neutral in the carrier memory too: not blocked and not proven healthy.
    assert_eq!(remembered(&relay), (None, CarrierState::Closed));
    tcp_round_trip(&relay, b"after-the-refusal").await;
    assert_eq!(remembered(&relay), (Some(0), CarrierState::Closed));
}

/// Negative control on the same path: a carrier cut after the ClientHello is
/// still a block signal and still reaches the Brain.
#[tokio::test]
async fn cut_carrier_is_still_a_block_signal() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fixture = IdentityFixture::new().unwrap();
    let (address, _server) = start_server(direct_server(&fixture)).await;
    let proxy = FaultProxy::start(address).await;
    proxy.set(Fault::ResetAfterClientHello).await;
    let mut relay = client(&fixture, None);
    relay.server = proxy.address().to_string();
    let cut = session(&relay).await;
    assert!(
        !format!("{:#}", cut.error).contains(REFUSAL),
        "{:#}",
        cut.error
    );
    let outcome = cut.outcomes.last().unwrap();
    assert_eq!(
        outcome.learning_signal(),
        Some(&FailSignal::HandshakeMismatch)
    );
    assert_eq!(trials(&cut.learned), (1, 1, 0));
}

/// A web server on the relay's certificate that answers every request 404.
async fn foreign_endpoint(fixture: &IdentityFixture) -> (SocketAddr, Owned) {
    let tls = aegis_server::tls::load_server_config(&fixture.outer_ca, &fixture.outer_key).unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(tls);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = Owned(tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let Ok(tls) = acceptor.accept(socket).await else {
                continue;
            };
            let Ok(mut connection) = h2::server::handshake(tls).await else {
                continue;
            };
            while let Some(Ok((_request, mut respond))) = connection.accept().await {
                let response = http::Response::builder().status(404).body(()).unwrap();
                let _ = respond.send_response(response, true);
            }
        }
    }));
    (address, task)
}

/// Negative control: an endpoint that answers but is not the relay (a decoy or
/// a block page: the request is answered, the inner session never starts) is
/// still a block signal.
#[tokio::test]
async fn answered_but_foreign_endpoint_is_still_a_block_signal() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fixture = IdentityFixture::new().unwrap();
    let (address, _endpoint) = foreign_endpoint(&fixture).await;
    let mut relay = client(&fixture, None);
    relay.server = address.to_string();
    let answered = session(&relay).await;
    let outcome = answered.outcomes.last().unwrap();
    assert_eq!(
        outcome.learning_signal(),
        Some(&FailSignal::HandshakeMismatch),
        "{:#}",
        answered.error
    );
    assert_eq!(trials(&answered.learned), (1, 1, 0));
}
