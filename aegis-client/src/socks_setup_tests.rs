use super::*;

#[test]
fn operator_publication_and_backup_are_private_and_retain_saved_settings() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("client.toml");
    let backup_path = dir.path().join("before.toml");
    let mut settings = Settings::default();
    secret_file::write_private_new(&path, toml::to_string(&settings).unwrap().as_bytes()).unwrap();
    backup(&path, &backup_path).unwrap();
    assert_eq!(
        std::fs::read(&path).unwrap(),
        std::fs::read(&backup_path).unwrap()
    );
    let mut steps = Vec::new();
    publish_switch(&path, &mut settings, true, &mut steps).unwrap();
    assert_ne!(settings.socks.listen.port(), 0);
    assert!(steps[0].contains("socks-credentials --config"));
    assert!(!steps[0].contains(settings.socks.auth_token.as_ref().unwrap()));
    let saved = std::fs::read(&path).unwrap();
    let before = settings.socks.auth_token.clone();
    let _occupied = TcpListener::bind(settings.socks.listen).unwrap();
    let mut loaded = load_settings(&path).unwrap();
    publish_switch(&path, &mut loaded, true, &mut steps).unwrap();
    assert_eq!(loaded.socks.listen, settings.socks.listen);
    assert_eq!(loaded.socks.auth_token, before);
    assert_eq!(std::fs::read(&path).unwrap(), saved);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for file in [&path, &backup_path] {
            assert_eq!(
                std::fs::metadata(file).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }
}
