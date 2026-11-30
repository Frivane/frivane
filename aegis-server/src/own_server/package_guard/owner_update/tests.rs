use super::*;

struct Fixture {
    _dir: tempfile::TempDir,
    layout: Layout,
    manifest: ReleaseManifest,
    request: PreserveRequest,
    digest: String,
    profile: String,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout {
            root: dir.path().join("root"),
            etc: dir.path().join("etc"),
            policy: dir.path().join("policy"),
        };
        for path in [&layout.root, &layout.etc, &layout.policy] {
            fs::create_dir(path).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        fs::create_dir(layout.etc.join("bundle")).unwrap();
        let profile =
            b"{\"secure_grpc_path\":\"/legacy-random\",\"name\":\"relay.aegis.invalid\"}\n";
        let ca = b"unchanged-test-ca";
        let identity = aegis_own_server_policy::profile_digest(profile, ca);
        for name in FILES {
            let value=match name {
                "server.toml"=>format!("listen = '127.0.0.1:443'\ncert = '/fixture/server.pem'\nkey = '/fixture/server.key'\nauth_token = '{}'\n",hex::encode((0u8..32).collect::<Vec<_>>())).into_bytes(),
                "authority.toml"=>format!("listen = '127.0.0.1:9445'\nouter_cert = '/etc/aegis-own/server.pem'\nouter_key = '/etc/aegis-own/server.key'\n[inner_tls]\ncert = '/etc/aegis-own/server.pem'\nkey = '/etc/aegis-own/server.key'\n[issuer]\nregistry = '/var/lib/aegis-own/registry.json'\nca_cert = '/etc/aegis-own/ca.pem'\nca_key = '/etc/aegis-own/ca.key'\nprofile_sha256 = '{identity}'\n").into_bytes(),
                "bundle/bundle.json"=>profile.to_vec(),_=>ca.to_vec(),
            };
            fs::write(layout.etc.join(name), value).unwrap();
        }
        fs::write(layout.etc.join("ca.pem"), ca).unwrap();
        let state = json!({"profile_sha256":identity,"advertise":"192.0.2.1","relay_port":443,"enroll_port":9445,"product_mode":"proxy"});
        fs::write(
            layout.root.join("state.json"),
            serde_json::to_vec(&state).unwrap(),
        )
        .unwrap();
        let mut manifest = super::super::tests::manifest(20);
        manifest.installer_sha256 = INSTALLED_INSTALLER_SHA256.into();
        Self {
            _dir: dir,
            layout,
            manifest,
            request: PreserveRequest {
                preserve_advertise: Some("192.0.2.1".into()),
                preserve_relay_port: Some(443),
                preserve_enroll_port: Some(9445),
                preserve_product_mode: Some("proxy".into()),
            },
            digest: "12".repeat(32),
            profile: identity,
        }
    }
    fn capture(&self) -> Saved {
        capture(&self.layout, &self.manifest, &self.digest, &self.request)
            .unwrap()
            .unwrap()
    }
    fn phase(&self) -> Phase {
        read_saved(&self.layout).unwrap().unwrap().phase
    }
}

#[test]
fn ownserver_rotation3_owner_prepare_preserve_exact_retry_and_receipt() {
    let f = Fixture::new();
    let saved = f.capture();
    assert_eq!(f.phase(), Phase::Prepared);
    preserve(&f.layout, &f.digest, &f.profile).unwrap();
    assert_eq!(f.phase(), Phase::Preserved);
    assert_eq!(f.capture().profile_hex, saved.profile_hex);
    assert_eq!(status_value(&f.layout).unwrap()["phase"], "preserved");
    finish_value(&f.layout, &f.digest).unwrap();
    assert_eq!(f.phase(), Phase::Committed);
    finish_value(&f.layout, &f.digest).unwrap();
    assert_eq!(
        fs::metadata(f.layout.policy.join(NAME)).unwrap().mode() & 0o777,
        0o600
    );
}

#[test]
fn ownserver_rotation3_owner_changed_p0_refuses_without_recapture_or_rollback() {
    let f = Fixture::new();
    let saved = f.capture();
    fs::write(f.layout.etc.join("bundle/bundle.json"), b"changed").unwrap();
    assert!(preserve(&f.layout, &f.digest, &f.profile).is_err());
    assert_eq!(f.phase(), Phase::RecoveryRequired);
    assert!(capture(&f.layout, &f.manifest, &f.digest, &f.request).is_err());
    assert_eq!(
        read_saved(&f.layout).unwrap().unwrap().profile_hex,
        saved.profile_hex
    );
    assert_eq!(
        fs::read(f.layout.etc.join("bundle/bundle.json")).unwrap(),
        b"changed"
    );
}

#[test]
fn ownserver_rotation3_owner_other_installer_or_requested_ip_port_refuses_before_snapshot() {
    let mut f = Fixture::new();
    f.manifest.installer_sha256 = "ab".repeat(32);
    assert!(capture(&f.layout, &f.manifest, &f.digest, &f.request).is_err());
    f.manifest.installer_sha256 = INSTALLED_INSTALLER_SHA256.into();
    f.request.preserve_relay_port = Some(8443);
    assert!(capture(&f.layout, &f.manifest, &f.digest, &f.request).is_err());
    assert!(read_saved(&f.layout).unwrap().is_none());
}

#[test]
fn ownserver_rotation3_owner_changed_config_needs_explicit_confirmed_recovery() {
    let f = Fixture::new();
    let saved = f.capture();
    fs::write(f.layout.etc.join("server.toml"), b"broken").unwrap();
    assert!(preserve(&f.layout, &f.digest, &f.profile).is_err());
    assert!(recover(&f.layout, &f.digest, &"ff".repeat(32), false).is_err());
    recover(&f.layout, &f.digest, &f.profile, false).unwrap();
    assert_eq!(f.phase(), Phase::P0Restored);
    verify(&f.layout, &saved).unwrap();
    preserve(&f.layout, &f.digest, &f.profile).unwrap();
}

#[test]
fn ownserver_rotation3_owner_recovery_never_restores_floors_registry_tombstones_or_route_epoch() {
    let f = Fixture::new();
    f.capture();
    let security = [
        f.layout.policy.join("package-floor.json"),
        f.layout.root.join("registry.json"),
        f.layout.root.join("revoked.json"),
        f.layout.root.join("route-epoch.json"),
    ];
    for path in &security {
        fs::write(path, b"newer security state").unwrap();
    }
    fs::remove_file(f.layout.etc.join("bundle/bundle.json")).unwrap();
    assert!(recover(&f.layout, &f.digest, &f.profile, true).is_err());
    recover(&f.layout, &f.digest, &f.profile, false).unwrap();
    for path in &security {
        assert_eq!(fs::read(path).unwrap(), b"newer security state");
    }
}

#[test]
fn ownserver_rotation3_owner_recovery_ca_change_and_missing_snapshot_fail_closed() {
    let f = Fixture::new();
    f.capture();
    fs::write(f.layout.etc.join("ca.pem"), b"new-trust").unwrap();
    assert!(recover(&f.layout, &f.digest, &f.profile, false).is_err());
    fs::remove_file(f.layout.policy.join(NAME)).unwrap();
    assert!(recover(&f.layout, &f.digest, &f.profile, false).is_err());
}

#[test]
fn ownserver_rotation3_owner_interrupted_recovery_retry_does_not_capture_partial_files() {
    let f = Fixture::new();
    let mut saved = f.capture();
    saved.phase = Phase::Recovering;
    write_saved(&f.layout, &saved).unwrap();
    fs::remove_file(f.layout.etc.join("authority.toml")).unwrap();
    assert!(capture(&f.layout, &f.manifest, &f.digest, &f.request).is_err());
    recover(&f.layout, &f.digest, &f.profile, false).unwrap();
    verify(&f.layout, &saved).unwrap();
    assert_eq!(f.phase(), Phase::P0Restored);
}

#[test]
fn ownserver_rotation3_owner_committed_or_other_pending_plan_cannot_recover() {
    let f = Fixture::new();
    let mut saved = f.capture();
    assert!(capture(&f.layout, &f.manifest, &"34".repeat(32), &f.request).is_err());
    saved.phase = Phase::Committed;
    write_saved(&f.layout, &saved).unwrap();
    assert!(recover(&f.layout, &f.digest, &f.profile, false).is_err());
    assert_eq!(status_value(&f.layout).unwrap()["phase"], "committed");
}

#[test]
fn ownserver_rotation3_owner_commit_requires_preserve_and_rechecks_exact_bytes() {
    let f = Fixture::new();
    f.capture();
    assert!(finish_value(&f.layout, &f.digest).is_err());
    preserve(&f.layout, &f.digest, &f.profile).unwrap();
    fs::write(
        f.layout.etc.join("authority.toml"),
        b"changed after preserve",
    )
    .unwrap();
    assert!(finish_value(&f.layout, &f.digest).is_err());
    assert_eq!(f.phase(), Phase::Preserved);
}

#[test]
fn ownserver_rotation3_owner_corrupt_snapshot_never_restores_unbound_profile_bytes() {
    let f = Fixture::new();
    let mut saved = f.capture();
    saved.profile_hex = hex::encode(b"corrupt");
    write_saved(&f.layout, &saved).unwrap();
    let before = fs::read(f.layout.etc.join("bundle/bundle.json")).unwrap();
    assert!(recover(&f.layout, &f.digest, &f.profile, false).is_err());
    assert_eq!(
        fs::read(f.layout.etc.join("bundle/bundle.json")).unwrap(),
        before
    );
}

#[test]
fn ownserver_rotation3_owner_symlink_recovery_target_is_not_followed() {
    use std::os::unix::fs::symlink;
    let f = Fixture::new();
    f.capture();
    let target = f.layout.etc.join("server.toml");
    fs::remove_file(&target).unwrap();
    let foreign = f.layout.root.join("foreign");
    fs::write(&foreign, b"untouched").unwrap();
    symlink(&foreign, &target).unwrap();
    assert!(recover(&f.layout, &f.digest, &f.profile, false).is_err());
    assert_eq!(fs::read(foreign).unwrap(), b"untouched");
    assert_eq!(f.phase(), Phase::Recovering);
}

#[test]
fn ownserver_rotation3_owner_installer_pin_matches_canonical_source() {
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../aegis-provision/installer/install-own-server.py");
    let bytes = fs::read(source).expect("read the canonical installer for the pin check");
    assert_eq!(
        hex::encode(Sha256::digest(&bytes)),
        INSTALLED_INSTALLER_SHA256,
        "installer changed: update the server pin before building the release package"
    );
}

#[test]
fn ownserver_rotation3_owner_installer_pin_rejects_other_manifest_before_snapshot() {
    let mut f = Fixture::new();
    f.manifest.installer_sha256 = "00".repeat(32);
    let error = capture(&f.layout, &f.manifest, &f.digest, &f.request)
        .err()
        .expect("a different installer must refuse before preserving P0");
    assert_eq!(
        error.to_string(),
        "owner migration needs the matching P0-preserving installer; existing server untouched"
    );
    assert!(read_saved(&f.layout).unwrap().is_none());
    f.manifest.installer_sha256 = INSTALLED_INSTALLER_SHA256.into();
    assert!(capture(&f.layout, &f.manifest, &f.digest, &f.request)
        .unwrap()
        .is_some());
}
