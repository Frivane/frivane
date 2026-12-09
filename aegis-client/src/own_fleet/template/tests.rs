use super::*;
use aegis_core::{
    carrier_program::{BridgeDeclaration, CarrierChannel, CarrierProgramSettings, CarrierRoute},
    RelayEndpointSettings,
};

fn direct() -> RelaySettings {
    RelaySettings {
        server: "192.0.2.1:443".into(),
        server_name: "relay.example.invalid".into(),
        ..Default::default()
    }
}

#[test]
fn explicit_same_origin_quic_override_is_a_supported_direct_template() {
    let mut settings = direct();
    settings.endpoints.push(RelayEndpointSettings {
        server: settings.server.clone(),
        server_name: settings.server_name.clone(),
        masque_server: Some(settings.server.clone()),
        masque_server_name: Some(settings.server_name.clone()),
    });
    assert!(validate_template(&settings).is_ok());
}

#[test]
fn same_socket_with_an_independent_quic_tls_name_is_not_the_same_origin() {
    let mut settings = direct();
    settings.masque_server_name = Some("other.example.invalid".into());
    assert!(validate_template(&settings).is_err());
}

#[test]
fn signed_private_bridge_intent_is_refused_even_before_sidecar_loading() {
    let mut settings = direct();
    settings.carrier_program = Some(CarrierProgramSettings {
        routes: vec![CarrierRoute {
            channel: CarrierChannel::OwnHttpsBridge,
            endpoint_index: 0,
        }],
        bridge: Some(BridgeDeclaration {
            authority: "bridge.example.invalid".into(),
            path: "/traffic".into(),
            enrollment_path: "/enroll".into(),
        }),
        web_response: None,
        ech_scope: None,
        fronted_ech_authority: None,
    });
    assert!(validate_template(&settings).is_err());
}

#[test]
fn independent_cdn_endpoint_keeps_an_explicit_refusal() {
    let mut settings = direct();
    settings.endpoints.push(RelayEndpointSettings {
        server: "192.0.2.99:443".into(),
        server_name: "cdn.example.invalid".into(),
        masque_server: None,
        masque_server_name: None,
    });
    let error = validate_template(&settings).unwrap_err();
    assert!(error.to_string().contains("independent"));
}
