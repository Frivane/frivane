use super::*;
use std::path::Path;

#[test]
fn exact_enrollment_route_is_separate_from_traffic_and_not_a_generic_pipe() {
    let path = "/some-private-enrollment-mount";
    let request = |method, uri: &str| {
        http::Request::builder()
            .method(method)
            .version(http::Version::HTTP_2)
            .uri(uri)
            .header("content-type", "application/grpc")
            .body(())
            .unwrap()
    };
    assert!(admits(
        path,
        "192.0.2.1",
        &request(
            http::Method::POST,
            "https://192.0.2.1/some-private-enrollment-mount"
        )
    ));
    for (method, uri) in [
        (
            http::Method::GET,
            "https://192.0.2.1/some-private-enrollment-mount",
        ),
        (
            http::Method::POST,
            "https://192.0.2.1/some-private-enrollment-mount?alias",
        ),
        (
            http::Method::POST,
            "https://192.0.2.2/some-private-enrollment-mount",
        ),
        (
            http::Method::POST,
            "https://192.0.2.1/enrollment.v1.Authority/Exchange",
        ),
        (
            http::Method::POST,
            "http://192.0.2.1/some-private-enrollment-mount",
        ),
    ] {
        assert!(!admits(path, "192.0.2.1", &request(method, uri)));
    }
    let mut duplicate = request(
        http::Method::POST,
        "https://192.0.2.1/some-private-enrollment-mount",
    );
    duplicate.headers_mut().append(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/grpc"),
    );
    assert!(!admits(path, "192.0.2.1", &duplicate));
    let mut host = request(
        http::Method::POST,
        "https://192.0.2.1/some-private-enrollment-mount",
    );
    host.headers_mut().insert(
        http::header::HOST,
        http::HeaderValue::from_static("192.0.2.2"),
    );
    assert!(!admits(path, "192.0.2.1", &host));
    let mut upgrade = request(
        http::Method::POST,
        "https://192.0.2.1/some-private-enrollment-mount",
    );
    upgrade
        .extensions_mut()
        .insert(h2::ext::Protocol::from("websocket"));
    assert!(!admits(path, "192.0.2.1", &upgrade));
}

#[test]
fn same_tuple_plan_closes_public_issuer_only_when_profile_explicitly_opted_in() {
    let legacy = serde_json::json!({"relay_server":"192.0.2.1:443",
        "enrollment":{"authority_server":"192.0.2.1:9445"}});
    let old = crate::same_tuple::plan(&legacy, 9445).unwrap();
    assert_eq!(old["listen"], "0.0.0.0:9445");
    assert_eq!(old["public_ports"], serde_json::json!([443, 9445]));
    let mut same = legacy.clone();
    // Minimal projection of profile_bytes -> bind_profile output. The IP is
    // certificate/HTTP authority identity, not a requirement to emit DNS SNI.
    same["secure_grpc_path"] = "/a-private-traffic-mount".into();
    same["enrollment"]["authority_server"] = "192.0.2.1:443".into();
    same["enrollment"]["grpc_path"] = "/a-private-enrollment-mount".into();
    same["enrollment"]["outer_server_name"] = "192.0.2.1".into();
    let plan = crate::same_tuple::plan(&same, 9445).unwrap();
    assert_eq!(plan["listen"], "127.0.0.1:9445");
    assert_eq!(plan["public_ports"], serde_json::json!([443]));
    assert!(crate::same_tuple::plan(&same, 443).is_err());
    let rendered = crate::same_tuple::transport(&same, Path::new("/etc/aegis-own"), 9445).unwrap();
    let parsed: toml::Value = toml::from_str(&rendered).unwrap();
    assert_eq!(
        parsed["transport"]["own_enrollment"]["upstream"]["authority_address"].as_str(),
        Some("127.0.0.1:9445")
    );
    let authority = parsed["transport"]["own_enrollment"]["authority"]
        .as_str()
        .unwrap();
    let name = parsed["transport"]["own_enrollment"]["upstream"]["server_name"]
        .as_str()
        .unwrap();
    assert_eq!(authority, "192.0.2.1");
    assert_eq!(name, authority);
    // An IP certificate identity is not a DNS SNI requirement.
    assert!(matches!(
        rustls::pki_types::ServerName::try_from(name.to_owned()),
        Ok(rustls::pki_types::ServerName::IpAddress(_))
    ));
}

#[test]
fn same_tuple_transport_does_not_invent_a_missing_enrollment_identity() {
    let profile = serde_json::json!({"relay_server":"192.0.2.1:443",
        "secure_grpc_path":"/a-private-traffic-mount",
        "enrollment":{"authority_server":"192.0.2.1:443",
            "grpc_path":"/a-private-enrollment-mount"}});
    let error =
        crate::same_tuple::transport(&profile, Path::new("/etc/aegis-own"), 9445).unwrap_err();
    assert_eq!(error.to_string(), "enrollment identity missing");
}
