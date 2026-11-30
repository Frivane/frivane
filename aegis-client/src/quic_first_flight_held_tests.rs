use super::*;
#[path = "quic_first_flight_test_support.rs"]
mod support;

fn actual_config() -> (quinn::ClientConfig, quinn::EndpointConfig) {
    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let prepared = PreparedQuicClient::from_held_for_backend_selection(
        cert.pem().as_bytes(),
        cert.pem().as_bytes(),
        key_pair.serialize_pem().as_bytes(),
        aegis_core::RelayTlsBackend::ChromeLikeExperimental,
        Some(aegis_chrome_profile::active_browser_profile_id()),
    )
    .unwrap();
    let authority =
        crate::relay_endpoint_policy::transport_authority_for_host("127.0.0.1", "QUIC SNI")
            .unwrap();
    (
        prepared.fresh_config(&authority).unwrap(),
        enrolled_quic_endpoint_config_for_selection(prepared.selected_id.as_deref()).unwrap(),
    )
}

#[tokio::test]
async fn quic_first_flight_own_server_held_shape() {
    let (config, endpoint) = actual_config();
    support::assert_shape(&support::capture(config, endpoint, false).await);
}
#[tokio::test]
async fn quic_first_flight_own_server_held_retries() {
    let (config, endpoint) = actual_config();
    support::assert_timing(&support::capture(config, endpoint, true).await);
}

#[tokio::test]
#[ignore = "requires external approved private lab UDP recorder and explicit loopback peer"]
async fn capture_client_initial_probe() {
    let (crypto, endpoint) = actual_config();
    support::external_probe(crypto, endpoint).await;
}
