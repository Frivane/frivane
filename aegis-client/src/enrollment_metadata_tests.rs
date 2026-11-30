use super::*;

#[test]
fn fresh_route_survives_metadata_render_and_legacy_absence_stays_absent() {
    let base = serde_json::json!({"protocol":"aegis-enrollment-v1", "authority_server":"192.0.2.1:443",
        "outer_server_name":"192.0.2.1", "inner_server_name":"192.0.2.1",
        "automatic_renewal":true,"renewal_policy":"same-key-v1"});
    let mut routed = base.clone();
    routed["grpc_path"] = "/some-private-enrollment-mount".into();
    let metadata: EnrollmentMetadata = serde_json::from_value(routed).unwrap();
    metadata.validate(WideProductMode::FullWideTun).unwrap();
    assert_eq!(
        metadata.grpc_path.as_deref(),
        Some("/some-private-enrollment-mount")
    );
    let legacy: EnrollmentMetadata = serde_json::from_value(base).unwrap();
    assert!(legacy.grpc_path.is_none());
    let mut invalid = serde_json::to_value(legacy).unwrap();
    invalid["grpc_path"] = "/bad?query".into();
    assert!(serde_json::from_value::<EnrollmentMetadata>(invalid.clone()).is_err());
    invalid["grpc_path"] = serde_json::Value::Null;
    assert!(serde_json::from_value::<EnrollmentMetadata>(invalid).is_err());
}
