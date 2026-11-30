use super::*;

#[test]
fn enrollment_request_uses_its_profile_mount_and_never_downgrades_an_invalid_mount() {
    let relay = RelaySettings {
        server: "192.0.2.1:443".into(),
        server_name: "192.0.2.1".into(),
        secure_grpc_path: Some("/some-private-enrollment-mount".into()),
        ..Default::default()
    };
    let request = h2_carrier_request_from_held(&relay, None, Purpose::Enrollment).unwrap();
    assert_eq!(request.uri().path(), "/some-private-enrollment-mount");
    let legacy = RelaySettings {
        secure_grpc_path: None,
        ..relay.clone()
    };
    assert_eq!(
        h2_carrier_request_from_held(&legacy, None, Purpose::Enrollment)
            .unwrap()
            .uri()
            .path(),
        secure_channel::enrollment_tls::GRPC_PATH
    );
    let invalid = RelaySettings {
        secure_grpc_path: Some("/bad?query".into()),
        ..relay
    };
    assert!(h2_carrier_request_from_held(&invalid, None, Purpose::Enrollment).is_err());
}
