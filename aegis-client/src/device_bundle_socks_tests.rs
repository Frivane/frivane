//! F49: actual standalone private rendering, not public profile mutation.
use super::*;

fn prepared() -> (tempfile::TempDir, tempfile::TempDir, BundleRenderArgs) {
    let bundle = tests::fixture();
    let root = tempfile::tempdir().unwrap();
    let identity = root.path().join("identity");
    let config = root.path().join("config");
    fs::create_dir(&identity).unwrap();
    fs::create_dir(&config).unwrap();
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let mut params = rcgen::CertificateParams::new(vec![]).unwrap();
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    let cert = params.self_signed(&key).unwrap();
    for (name, bytes) in [
        ("device.key", key.serialize_pem()),
        ("device.pem", cert.pem()),
    ] {
        enrollment::write_private_new(&identity.join(name), bytes.as_bytes()).unwrap();
    }
    for (from, to) in [("outer-ca.pem", "ca.pem"), ("inner-ca.pem", "inner-ca.pem")] {
        enrollment::write_private_new(
            &config.join(to),
            &fs::read(bundle.path().join(from)).unwrap(),
        )
        .unwrap();
    }
    let args = BundleRenderArgs {
        bundle_dir: bundle.path().into(),
        identity_dir: identity,
        output: config.join("aegis.toml"),
        config_dir: config,
        relay_geneva_request: None,
        relay_geneva_request_sha256: None,
        relay_geneva_profile_manifest: None,
        relay_geneva_profile_sha256: None,
        validate_only: false,
    };
    (bundle, root, args)
}

#[test]
fn f49_standalone_render_requires_fresh_local_auth_without_changing_public_profile() {
    let (_bundle, _root, args) = prepared();
    let public = fs::read(args.bundle_dir.join("bundle.json")).unwrap();
    let key = fs::read(args.identity_dir.join("device.key")).unwrap();
    render(&args).unwrap();
    let cfg: aegis_core::Settings =
        toml::from_str(&fs::read_to_string(&args.output).unwrap()).unwrap();
    assert_eq!(cfg.socks.listen.ip().to_string(), "127.0.0.1");
    assert_ne!(cfg.socks.listen.port(), 0);
    let _available = std::net::TcpListener::bind(cfg.socks.listen).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&args.output).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let path = cfg.socks.auth_file.as_ref().expect("private SOCKS record");
    assert_eq!(path, &args.identity_dir.join("socks-auth.json"));
    let auth = aegis_core::local_socks_auth::LocalSocksAuth::load(path).unwrap();
    let token = auth.password();
    assert_eq!(token.len(), 64);
    assert!(token.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(auth.username(), "aegis");
    assert!(cfg.socks.auth_token.is_none());
    assert_ne!(token, cfg.relay.auth_token);
    assert_eq!(
        fs::read(args.bundle_dir.join("bundle.json")).unwrap(),
        public
    );
    assert_eq!(fs::read(args.identity_dir.join("device.key")).unwrap(), key);
    let kept = fs::read(&args.output).unwrap();
    assert!(
        render(&args).is_err(),
        "existing private output must not be adopted or rotated"
    );
    assert_eq!(fs::read(&args.output).unwrap(), kept);
}

#[test]
fn f49_independent_standalone_renders_never_share_a_local_password() {
    let (_b1, _r1, a) = prepared();
    let (_b2, _r2, b) = prepared();
    render(&a).unwrap();
    render(&b).unwrap();
    let cfg =
        |p: &Path| toml::from_str::<aegis_core::Settings>(&fs::read_to_string(p).unwrap()).unwrap();
    let (a, b) = (cfg(&a.output), cfg(&b.output));
    let load_auth = |cfg: &aegis_core::Settings| {
        aegis_core::local_socks_auth::LocalSocksAuth::load(cfg.socks.auth_file.as_ref().unwrap())
            .unwrap()
    };
    assert_ne!(load_auth(&a).password(), load_auth(&b).password());
}

#[test]
fn f49_validate_only_does_not_publish_a_credential_or_pin_identity() {
    let (_bundle, _root, mut args) = prepared();
    args.validate_only = true;
    let key = fs::read(args.identity_dir.join("device.key")).unwrap();
    render(&args).unwrap();
    assert!(!args.output.exists());
    assert!(!args.identity_dir.join("bundle-profile.sha256").exists());
    assert!(!args.identity_dir.join("socks-auth.json").exists());
    assert_eq!(fs::read(args.identity_dir.join("device.key")).unwrap(), key);
}

#[tokio::test]
async fn device_socks_auth_rejects_no_credentials_at_real_listener() {
    use crate::ingress::{IngressBackend, Socks5FallbackBackend};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    let (_bundle, _root, args) = prepared();
    render(&args).unwrap();
    let profile = load(&args.bundle_dir).unwrap();
    let mut cfg = settings(&profile, &args.identity_dir, &args.config_dir).unwrap();
    cfg.socks.listen = "127.0.0.1:0".parse().unwrap();
    let backend = Socks5FallbackBackend::bind_from_settings(&cfg.socks)
        .await
        .unwrap();
    let addr = backend.local_addr().unwrap();
    let server = tokio::spawn(async move { backend.accept().await });
    let mut client = TcpStream::connect(addr).await.unwrap();
    client.write_all(&[5, 1, 0]).await.unwrap();
    let mut closed = [0; 1];
    assert_eq!(
        tokio::time::timeout(std::time::Duration::from_secs(2), client.read(&mut closed))
            .await
            .unwrap()
            .unwrap(),
        0,
        "no SOCKS bytes may be returned to a no-auth client"
    );
    assert!(server.await.unwrap().is_err());
}

#[test]
fn device_socks_auth_profiles_carry_only_a_private_reference() {
    let (_bundle, _root, args) = prepared();
    let mut profile = load(&args.bundle_dir).unwrap();
    profile.relay_server = "198.51.100.10:443".into();
    for schema in [
        "aegis_device_bundle_v2",
        "aegis_device_bundle_v3",
        "aegis_device_bundle_v4",
    ] {
        profile.schema = schema.into();
        profile.product_mode = Some("socks-only".into());
        profile.relay_endpoints = if schema.ends_with("v4") {
            Some(vec![aegis_client::device_bundle_profile::PublicEndpoint {
                server: profile.relay_server.clone(),
                server_name: profile.outer_server_name.clone(),
            }])
        } else {
            None
        };
        profile.enrollment = if schema.ends_with("v2") {
            None
        } else {
            Some(
                serde_json::from_value(serde_json::json!({
                    "protocol":"aegis-enrollment-v1", "authority_server":"authority.test:443",
                    "outer_server_name":"front.test", "inner_server_name":"enroll.test",
                    "automatic_renewal":true, "renewal_policy":"same-key-v1"
                }))
                .unwrap(),
            )
        };
        let cfg = settings(&profile, &args.identity_dir, &args.config_dir).unwrap();
        assert_eq!(
            cfg.socks.auth_file,
            Some(args.identity_dir.join("socks-auth.json"))
        );
        assert!(cfg.socks.auth_token.is_none());
    }
    render(&args).unwrap();
    let path = args.identity_dir.join("socks-auth.json");
    let bytes = fs::read(&path).unwrap();
    let mut update = args.clone();
    update.output = args.config_dir.join("updated.toml");
    render(&update).unwrap();
    assert_eq!(
        fs::read(path).unwrap(),
        bytes,
        "upgrade preserves the install credential"
    );
}
