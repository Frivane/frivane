//! What the runtime events say about an enrolled QUIC carrier: a silent path
//! is a dial timeout, and the transport named is the one that was on the wire.

use super::quic_handshake_trust::{quic_then_h2, session};
use super::*;
use crate::tests::{ensure_runtime_jsonl_path, read_jsonl_records, RUNTIME_JSONL_LOCK};
use aegis_core::brain::carrier_failover::CarrierSignal;

/// The `field` of every `event` record about `server` after `start`.
fn recorded(start: usize, event: &str, server: SocketAddr, field: &str) -> Vec<String> {
    let records = read_jsonl_records(ensure_runtime_jsonl_path());
    records[start..]
        .iter()
        .filter(|record| {
            record["event_code"] == event && record["fields"]["relay_server"] == server.to_string()
        })
        .map(|record| record["fields"][field].as_str().unwrap_or("").to_owned())
        .collect()
}

#[tokio::test]
async fn a_silent_quic_path_is_a_dial_timeout_of_the_quic_carrier() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let _guard = RUNTIME_JSONL_LOCK.lock().await;
    let path = ensure_runtime_jsonl_path();
    // Below Quinn's own handshake patience the client's budget ends the dial;
    // above it Quinn does.
    for connect_timeout_ms in [1_500, 6_000] {
        let fixture = IdentityFixture::new().unwrap();
        let (server, _server) = start_server(enrolled_quic_config(&fixture)).await;
        let direct = FaultProxy::start(server).await;
        let udp = GatedUdp::bind("127.0.0.1:0".parse().unwrap(), server)
            .await
            .unwrap();
        let quic = udp.address;
        udp.block(true);
        let mut relay = client(&fixture, Some(failover()));
        relay.connect_timeout_ms = connect_timeout_ms;
        quic_then_h2(&mut relay, quic, direct.address());
        let start = read_jsonl_records(path).len();
        assert_eq!(session(&relay, b"silent").await, Ok(b"silent".to_vec()));
        assert_eq!(
            inspect(&relay, |controller| {
                controller.last_signal(NetworkKey::UNKNOWN, 0)
            }),
            Some(CarrierSignal::DialTimeout),
            "{connect_timeout_ms}"
        );
        for (event, server, field, expected) in [
            (
                "relay_transport_selected",
                quic,
                "transport",
                "MasqueDerived",
            ),
            ("relay_transport_failed", quic, "transport", "MasqueDerived"),
            (
                "relay_transport_failed",
                quic,
                "relay_error_kind",
                "quic_timed_out",
            ),
            (
                "relay_session_succeeded",
                direct.address(),
                "chosen_transport",
                "GrpcStream",
            ),
        ] {
            assert_eq!(
                recorded(start, event, server, field),
                [expected],
                "{connect_timeout_ms}: {event}.{field}"
            );
        }
    }
}

#[tokio::test]
async fn a_session_carried_by_quic_names_quic() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let _guard = RUNTIME_JSONL_LOCK.lock().await;
    let path = ensure_runtime_jsonl_path();
    let fixture = IdentityFixture::new().unwrap();
    let (server, _server) = start_server(enrolled_quic_config(&fixture)).await;
    let direct = FaultProxy::start(server).await;
    let quic = UdpForward::start(server).await;
    let mut relay = client(&fixture, Some(failover()));
    quic_then_h2(&mut relay, quic.address, direct.address());
    let start = read_jsonl_records(path).len();
    assert_eq!(
        session(&relay, b"over-quic").await,
        Ok(b"over-quic".to_vec())
    );
    udp_round_trip(&relay, b"over-quic-udp").await;
    assert_eq!(direct.accepted(), 0);
    let named = recorded(
        start,
        "relay_session_succeeded",
        quic.address,
        "chosen_transport",
    );
    assert_eq!(named, ["MasqueDerived", "MasqueDerived"]);
}
