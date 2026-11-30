use super::*;
#[path = "../../quic_first_flight_test_support.rs"]
mod support;

fn config(path: u8) -> (quinn::ClientConfig, quinn::EndpointConfig) {
    let fixture = crate::carrier::local_auth_tests::IdentityFixture::new().unwrap();
    let mut settings = RelaySettings {
        server: "127.0.0.1:9".into(),
        server_name: "127.0.0.1".into(),
        ca_cert: Some(fixture.outer_ca.clone()),
        tls_backend: RelayTlsBackend::ChromeLikeExperimental,
        ..Default::default()
    };
    let authority = aegis_client::relay_endpoint_policy::transport_authority_for_host(
        "127.0.0.1",
        "server_name",
    )
    .unwrap();
    let mut config = if path == 0 {
        settings.inner_tls = Some(fixture.client.clone());
        enrolled_h3_client_config(&settings, &authority).unwrap()
    } else {
        if path == 2 {
            settings.browser_profile_id =
                Some(aegis_chrome_profile::active_browser_profile_id().into());
        }
        masque_quic_client_config(&settings, &authority).unwrap()
    };
    config
        .transport_config(super::super::masque::masque_transport_config(&settings, None).unwrap());
    let endpoint = if path == 0 {
        aegis_client::prepared_enrolled_quic::enrolled_quic_endpoint_config_for_selection(
            settings.browser_profile_id.as_deref(),
        )
        .unwrap()
    } else {
        super::super::masque::masque_endpoint_config_for_settings(&settings)
            .unwrap()
            .unwrap()
    };
    (config, endpoint)
}

async fn check(path: u8, timing: bool) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (config, endpoint) = config(path);
    let flight = support::capture(config, endpoint, timing).await;
    if timing {
        support::assert_timing(&flight)
    } else {
        support::assert_shape(&flight)
    }
}

#[tokio::test]
async fn quic_first_flight_enrolled_shape() {
    check(0, false).await;
}
#[tokio::test]
async fn quic_first_flight_enrolled_retries() {
    check(0, true).await;
}
#[tokio::test]
async fn quic_first_flight_masque_shape() {
    check(1, false).await;
}
#[tokio::test]
async fn quic_first_flight_masque_retries() {
    check(1, true).await;
}
#[tokio::test]
async fn quic_first_flight_signed_masque_shape() {
    check(2, false).await;
}
#[tokio::test]
async fn quic_first_flight_signed_masque_retries() {
    check(2, true).await;
}

#[tokio::test]
async fn quic_first_flight_rustls_carrier_retains_standard_initial() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fixture = crate::carrier::local_auth_tests::IdentityFixture::new().unwrap();
    let settings = RelaySettings {
        server_name: "127.0.0.1".into(),
        ca_cert: Some(fixture.outer_ca.clone()),
        inner_tls: Some(fixture.client.clone()),
        tls_backend: RelayTlsBackend::Rustls,
        ..Default::default()
    };
    let authority = aegis_client::relay_endpoint_policy::transport_authority_for_host(
        "127.0.0.1",
        "server_name",
    )
    .unwrap();
    let config = enrolled_h3_client_config(&settings, &authority).unwrap();
    let endpoint = aegis_client::prepared_enrolled_quic::enrolled_quic_endpoint_config().clone();
    let flight = support::capture(config, endpoint, false).await;
    support::assert_standard(&flight);
}

#[tokio::test]
#[ignore = "requires external approved private lab UDP recorder and explicit loopback peer"]
async fn capture_client_initial_probe() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let path = match std::env::var("AEGIS_QUIC_FIRST_FLIGHT_CARRIER").as_deref() {
        Ok("enrolled") => 0,
        Ok("masque") => 1,
        Ok("signed-masque") => 2,
        _ => panic!("explicit lab carrier required"),
    };
    let (crypto, endpoint) = config(path);
    support::external_probe(crypto, endpoint).await;
}
