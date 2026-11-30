use super::*;
use aegis_core::https_bridge::Purpose;

#[test]
fn held_renewal_route_comes_from_metadata_and_legacy_resets_the_traffic_mount() {
    let mut carrier = RelaySettings {
        server: "192.0.2.1:443".into(),
        server_name: "192.0.2.1".into(),
        secure_grpc_path: Some("/private-traffic-mount".into()),
        ..Default::default()
    };
    apply(
        &mut carrier,
        &serde_json::json!({"grpc_path":"/private-enrollment-mount"}),
    )
    .unwrap();
    let request = aegis_client::prepared_outer_tls::h2_carrier_request_from_held(
        &carrier,
        None,
        Purpose::Enrollment,
    )
    .unwrap();
    assert_eq!(request.uri().path(), "/private-enrollment-mount");
    apply(&mut carrier, &serde_json::json!({})).unwrap();
    let request = aegis_client::prepared_outer_tls::h2_carrier_request_from_held(
        &carrier,
        None,
        Purpose::Enrollment,
    )
    .unwrap();
    assert_eq!(
        request.uri().path(),
        aegis_core::enrollment_route::LEGACY_PATH
    );
    assert!(apply(&mut carrier, &serde_json::json!({"grpc_path":null})).is_err());
    assert!(apply(&mut carrier, &serde_json::json!({"grpc_path":"/bad?query"})).is_err());
}
