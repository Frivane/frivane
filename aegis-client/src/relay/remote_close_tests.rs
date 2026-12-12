//! Closing a TCP session through every carrier of the real client and relay.
//!
//! A program behind the tunnel must learn that the target closed as soon as it
//! would without the tunnel, and lose no byte doing so. Each scenario runs the
//! product path ([`super::run_relay_tunnel`]) against an `aegis_server` relay
//! and a loopback target; a carrier that keeps the program waiting fails here.

mod scenario_tests;

use super::secure::tests::configs;
use aegis_core::carrier_program::{
    CarrierChannel, CarrierProgramSettings, CarrierRoute, SECURE_QUIC_AUTHORITY, SECURE_WS_PATH,
};
use aegis_core::{RelayEndpointSettings, RelaySettings, RelayTlsBackend, TunnelTransportFamily};
use scenario_tests::Scenario;
use std::time::Duration;

/// Far below the relay's 3 s idle limit in this fixture, so that limit can
/// never be mistaken for a delivered close.
const CLOSE_LIMIT: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Carrier {
    /// Shared-token carriers, chosen by `relay.transport_priority`.
    LegacyTls,
    HttpsWs,
    GrpcStream,
    MasqueDerived,
    /// Enrolled carriers: the same `grpc_stream` family with device inner TLS.
    EnrolledH2,
    EnrolledWs,
    EnrolledQuic,
}

use Carrier::*;

const EVERY: &[Carrier] = &[
    LegacyTls,
    HttpsWs,
    GrpcStream,
    MasqueDerived,
    EnrolledH2,
    EnrolledWs,
    EnrolledQuic,
];

impl Carrier {
    /// The raw-only challenge build refuses every other shared-token carrier
    /// before dialing, so an all-features run covers the rest of them only.
    fn refused_by_this_build(self) -> bool {
        cfg!(feature = "legacy-challenge-v1")
            && matches!(self, HttpsWs | GrpcStream | MasqueDerived)
    }
}

/// One relay and the client settings that reach it over one carrier.
struct Stand {
    relay: RelaySettings,
    stop: tokio::sync::oneshot::Sender<()>,
    server: tokio::task::JoinHandle<anyhow::Result<()>>,
    _directory: tempfile::TempDir,
}

impl Stand {
    async fn start(carrier: Carrier, backend: RelayTlsBackend) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        // A cold system trust store must not count against the scenario.
        super::tls_backend::load_roots(None).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let (settings, mut server) = configs(directory.path(), "127.0.0.1:0");
        let mut relay = settings.relay;
        relay.tls_backend = backend;
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let quic = udp.local_addr().unwrap().to_string();
        server.transport.quic_listen = Some(quic.clone());
        match carrier {
            Carrier::EnrolledWs => {
                server.auth_token.clear();
                server.transport.secure_websocket_path = Some(SECURE_WS_PATH.into());
            }
            Carrier::EnrolledQuic => {
                server.auth_token.clear();
                server.transport.secure_quic_authority = Some(SECURE_QUIC_AUTHORITY.into());
            }
            Carrier::EnrolledH2 => {}
            // A relay with device inner TLS refuses the shared token.
            _ => server.transport.inner_tls = None,
        }
        let shared_token = server.auth_token.clone();
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let (stop, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(aegis_server::run_server_with_udp_socket_and_shutdown(
            server,
            udp,
            ready_tx,
            async {
                let _ = stop_rx.await;
            },
        ));
        let tcp = match tokio::time::timeout(Duration::from_secs(10), ready_rx).await {
            Ok(Ok(address)) => address.to_string(),
            other => panic!("{carrier:?}: relay is not ready: {other:?}"),
        };
        relay.server = tcp.clone();
        let family = match carrier {
            Carrier::LegacyTls => Some(TunnelTransportFamily::LegacyTls),
            Carrier::HttpsWs => Some(TunnelTransportFamily::HttpsWs),
            Carrier::GrpcStream => Some(TunnelTransportFamily::GrpcStream),
            Carrier::MasqueDerived => {
                relay.masque_server = Some(quic.clone());
                Some(TunnelTransportFamily::MasqueDerived)
            }
            Carrier::EnrolledH2 => None,
            Carrier::EnrolledWs => {
                route_through(&mut relay, CarrierChannel::HttpsWs, tcp);
                None
            }
            Carrier::EnrolledQuic => {
                route_through(&mut relay, CarrierChannel::MasqueQuic, quic);
                None
            }
        };
        if let Some(family) = family {
            relay.inner_tls = None;
            relay.udp_transport_priority = None;
            relay.auth_token = shared_token;
            relay.transport_priority = vec![family];
        }
        relay.validate_inner_tls_transport().unwrap();
        Self {
            relay,
            stop,
            server,
            _directory: directory,
        }
    }

    async fn finish(self) {
        let _ = self.stop.send(());
        tokio::time::timeout(Duration::from_secs(10), self.server)
            .await
            .expect("relay shutdown deadline")
            .expect("relay task")
            .expect("relay result");
    }
}

/// A signed route program needs a direct route first; nothing listens there,
/// so the session falls through to `channel`.
fn route_through(relay: &mut RelaySettings, channel: CarrierChannel, server: String) {
    let endpoint = |server: String| RelayEndpointSettings {
        server,
        server_name: "localhost".into(),
        masque_server: None,
        masque_server_name: None,
    };
    relay.endpoints = vec![endpoint("127.0.0.1:9".into()), endpoint(server)];
    relay.server = relay.endpoints[0].server.clone();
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
        bridge: None,
        web_response: None,
        ech_scope: None,
        fronted_ech_authority: None,
    });
}

/// Runs `scenario` over all `carriers` and reports each before failing.
async fn run(scenario: Scenario, carriers: &[Carrier]) {
    let mut backends = vec![RelayTlsBackend::Rustls];
    if super::tls_backend::chrome_like_tls_compiled_in() {
        backends.push(RelayTlsBackend::ChromeLikeExperimental);
    }
    let mut failed = Vec::new();
    for backend in backends {
        for &carrier in carriers {
            if carrier.refused_by_this_build() {
                eprintln!("remote-close: {scenario:?} {carrier:?} {backend:?}: not run, refused");
                continue;
            }
            let stand = Stand::start(carrier, backend).await;
            let started = std::time::Instant::now();
            let outcome = scenario.run(&stand.relay).await;
            eprintln!(
                "remote-close: {scenario:?} {carrier:?} {backend:?}: {} in {} ms",
                outcome.as_ref().err().map_or("ok", String::as_str),
                started.elapsed().as_millis()
            );
            if let Err(error) = outcome {
                failed.push(format!("{carrier:?} {backend:?}: {error}"));
            }
            stand.finish().await;
        }
    }
    assert!(
        failed.is_empty(),
        "{scenario:?} failed over:\n{}",
        failed.join("\n")
    );
}

#[tokio::test]
async fn program_sees_the_target_close() {
    run(Scenario::TargetCloses, EVERY).await;
}

#[tokio::test]
async fn large_response_before_the_close_arrives_whole() {
    run(Scenario::LargeResponseThenClose, EVERY).await;
}

#[tokio::test]
async fn target_sees_the_program_close() {
    run(Scenario::ProgramCloses, EVERY).await;
}

#[tokio::test]
async fn response_continues_after_the_program_finished_sending() {
    run(Scenario::ProgramHalfCloses, EVERY).await;
}

#[tokio::test]
async fn upload_continues_after_the_target_finished_sending() {
    run(Scenario::TargetHalfCloses, EVERY).await;
}

#[tokio::test]
async fn target_sees_the_program_reset() {
    run(Scenario::ProgramResets, EVERY).await;
}

#[tokio::test]
async fn program_sees_the_target_reset_after_sending_more() {
    run(Scenario::TargetResetsThenProgramSends, EVERY).await;
}

#[tokio::test]
async fn program_sees_the_target_reset() {
    let carriers = [LegacyTls, EnrolledH2, EnrolledWs, EnrolledQuic];
    run(Scenario::TargetResets, &carriers).await;
}

#[tokio::test]
#[ignore = "known gap: the relay tells these carriers nothing about a target reset"]
async fn program_sees_the_target_reset_known_gap() {
    let carriers = [HttpsWs, GrpcStream, MasqueDerived];
    run(Scenario::TargetResets, &carriers).await;
}

#[tokio::test]
async fn upload_ending_after_the_target_arrives_whole() {
    let carriers = [LegacyTls, HttpsWs];
    run(Scenario::UploadEndsAfterTheTarget, &carriers).await;
}

/// The client sends everything and closes the connection. The relay then
/// cancels the request, with whatever it has not yet written to the target.
/// Most runs lose nothing, so a pass here proves little.
#[tokio::test]
#[ignore = "known gap: the relay drops upload bytes it still holds when the client closes"]
async fn upload_ending_after_the_target_grpc_known_gap() {
    run(Scenario::UploadEndsAfterTheTarget, &[GrpcStream]).await;
}

#[tokio::test]
#[ignore = "known gap: the client closes these carriers before the last upload bytes leave"]
async fn upload_ending_after_the_target_known_gap() {
    let carriers = [MasqueDerived, EnrolledH2, EnrolledWs, EnrolledQuic];
    run(Scenario::UploadEndsAfterTheTarget, &carriers).await;
}
