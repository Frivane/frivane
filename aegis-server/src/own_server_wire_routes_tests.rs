use super::*;

#[test]
fn only_the_installed_secure_mount_is_rendered_and_legacy_is_disabled() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("bundle.json");
    std::fs::write(&file, br#"{"secure_grpc_path":"/bQw24_hU9GN7rk-hn5sj"}"#).unwrap();
    let rendered = render(&file).unwrap();
    assert!(rendered.contains("disable_legacy_paths = true"));
    assert!(rendered.contains("secure_grpc_path = \"/bQw24_hU9GN7rk-hn5sj\""));
    assert!(rendered.contains("grpc_path_pool = []"));
    assert!(!rendered.contains(aegis_core::secure_channel::GRPC_PATH));
    let config: crate::config::TransportConfig = toml::from_str(&rendered).unwrap();
    for path in [
        "",
        "/socket",
        "/ws",
        "/realtime/connect",
        "/rpc.Tunnel/Open",
        "/cdn.tunnel.v1.Session/Open",
        "/grpc.gateway.v1.Proxy/Connect",
    ] {
        assert!(!config.accepts_websocket_path(path));
        assert!(!config.accepts_grpc_path(path));
    }
    assert_eq!(config.accepted_masque_paths().count(), 0);
}

#[test]
fn old_profile_retains_its_enrolled_mount_but_cannot_reenable_shared_token_routes() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("bundle.json");
    std::fs::write(&file, b"{}").unwrap();
    let rendered = render(&file).unwrap();
    assert!(!rendered.contains("secure_grpc_path ="));
    assert!(rendered.contains("disable_legacy_paths = true"));
    for value in [
        br#"{"secure_grpc_path":null}"#.as_slice(),
        br#"{"secure_grpc_path":"/socket"}"#,
        br#"{"secure_grpc_path":"/1234567890123456?x=1"}"#,
    ] {
        std::fs::write(&file, value).unwrap();
        assert!(render(&file).is_err());
    }
}
