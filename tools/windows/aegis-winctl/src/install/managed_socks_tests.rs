use super::*;

fn settings() -> Settings {
    let mut cfg = Settings {
        mode: Mode::Relay,
        ..Default::default()
    };
    cfg.ingress.primary = IngressPrimary::Socks5;
    cfg.ingress.allow_fallback = false;
    cfg.relay.server = "127.0.0.1:443".into();
    cfg.relay.auth_token = "0123456789abcdef".repeat(4);
    cfg
}

#[test]
fn f49_windows_managed_render_provisions_local_auth_and_preserves_it_on_upgrade() {
    let root = tempfile::tempdir().unwrap();
    let mut cfg = settings();
    let remote = cfg.relay.auth_token.clone();
    let (bytes, _) = render_settings(&mut cfg, root.path(), root.path()).unwrap();
    let mut rendered: Settings = toml::from_str(std::str::from_utf8(&bytes).unwrap()).unwrap();
    let token = rendered
        .socks
        .auth_token
        .clone()
        .expect("managed SOCKS requires local auth");
    assert_eq!(token.len(), 64);
    assert_ne!(token, remote);
    let (next, _) = render_settings(&mut rendered, root.path(), root.path()).unwrap();
    let next: Settings = toml::from_str(std::str::from_utf8(&next).unwrap()).unwrap();
    assert_eq!(next.socks.auth_token.as_deref(), Some(token.as_str()));
}

#[test]
fn f49_windows_rejects_unusable_local_credential_without_silent_rotation() {
    let root = tempfile::tempdir().unwrap();
    for (user, password) in [("", "kept"), ("kept", ""), ("kept", &"x".repeat(256))] {
        let mut cfg = settings();
        cfg.socks.auth_user = Some(user.into());
        cfg.socks.auth_token = Some(password.into());
        assert!(render_settings(&mut cfg, root.path(), root.path()).is_err());
        assert_eq!(cfg.socks.auth_token.as_deref(), Some(password));
    }
}
