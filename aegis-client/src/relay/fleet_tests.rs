use super::*;

#[test]
fn startup_control_futures_stay_out_of_fleet_frames() {
    fn bytes<F: std::future::Future>(_: impl FnOnce() -> F) -> usize {
        std::mem::size_of::<F>()
    }

    // Measure the types without constructing or polling a network operation.
    let settings = RelaySettings::default();
    let expected = None::<aegis_client::online_expectation::OnlineExpectation>;
    let confirmation = bytes(|| policy_ack(&settings, expected.as_ref().unwrap()));
    let endpoint_confirmation =
        bytes(|| secure::policy_ack_server(&settings, expected.as_ref().unwrap()));
    let discovery = bytes(|| secure::fetch_fleet(&settings));
    let startup_settings = aegis_core::Settings::default();
    let supervisor =
        bytes(|| crate::device_renewal::Supervisor::start_in_session(None, &startup_settings));
    let prepared = bytes(|| {
        crate::device_renewal::PreparedIdentity::prepare_in_session(
            std::path::Path::new("/"),
            &startup_settings,
        )
    });
    eprintln!("startup owner future bytes: supervisor={supervisor}, prepared={prepared}");
    eprintln!(
        "startup control future bytes: fleet_ack={confirmation}, \
         endpoint_ack={endpoint_confirmation}, discovery={discovery}"
    );
    // The fleet cycle nests each operation in several debug poll frames on
    // the 1 MiB process main stack. Only small control owners belong there.
    for (name, size) in [
        ("fleet_ack", confirmation),
        ("endpoint_ack", endpoint_confirmation),
        ("discovery", discovery),
    ] {
        assert!(size <= 8 * 1024, "{name} future occupies {size} bytes");
    }
}

struct Script {
    calls: Vec<String>,
    authenticate: bool,
}
impl Operation for Script {
    type Output = ();
    async fn run(&mut self, settings: &RelaySettings) -> anyhow::Result<()> {
        self.calls.push(settings.server.clone());
        if self.calls.len() == 1 {
            if self.authenticate {
                authenticated(settings).await?;
            }
            let error = anyhow::Error::from(aegis_client::carrier_session::DialFailure::new(
                std::io::Error::from(std::io::ErrorKind::ConnectionRefused),
            ));
            if self.authenticate {
                assert!(!secure::retryable_pre_auth_failure(&error));
            }
            failed(&error, false);
            // TCP's telemetry terminal intentionally has no typed source.
            anyhow::bail!("terminal telemetry");
        }
        authenticated(settings).await?;
        Ok(())
    }
}

fn fixture() -> (tempfile::TempDir, RelaySettings) {
    fixture_at(now().unwrap())
}

fn fixture_at(clock: u64) -> (tempfile::TempDir, RelaySettings) {
    use aegis_core::own_fleet::{Manifest, Server, SignedManifest, SCHEMA};
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca = ca_params.self_signed(&ca_key).unwrap().pem();
    let pin = aegis_client::own_fleet::ca_digest(ca.as_bytes()).unwrap();
    let profile = "ab".repeat(32);
    for (name, bytes) in [
        (".lock", b"".as_slice()),
        ("bundle-profile.sha256", profile.as_bytes()),
        ("device-ca.pem", ca.as_bytes()),
    ] {
        aegis_core::secret_file::write_private_new(&dir.path().join(name), bytes).unwrap();
    }
    let signer_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let binding = aegis_client::own_fleet::Binding {
        version: 1,
        profile_sha256: "ab".repeat(32),
        fleet_id: "cd".repeat(32),
        signing_key: hex::encode(signer_key.public_key_raw()),
        mldsa65_key: None,
        device_ca_sha256: pin.clone(),
    };
    let server = |id: &str, address: &str| Server {
        id: id.into(),
        relay: address.parse().unwrap(),
        enrollment: "192.0.2.1:9445".parse().unwrap(),
        outer_server_name: "relay.example.invalid".into(),
        inner_server_name: "inner.example.invalid".into(),
        enrollment_server_name: "enroll.example.invalid".into(),
        outer_ca_sha256: pin.clone(),
        inner_ca_sha256: pin.clone(),
        device_ca_sha256: pin.clone(),
        role: Default::default(),
        exit_country: None,
    };
    let manifest = Manifest {
        home_exits: Vec::new(),
        schema: SCHEMA.into(),
        fleet_id: binding.fleet_id.clone(),
        revision: 1,
        issued_at_unix_secs: clock,
        expires_at_unix_secs: clock + 60,
        servers: vec![
            server("one", "192.0.2.1:443"),
            server("two", "192.0.2.2:443"),
        ],
    };
    let signer = rustls::crypto::ring::default_provider()
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            signer_key.serialize_der(),
        )))
        .unwrap()
        .choose_scheme(&[rustls::SignatureScheme::ED25519])
        .unwrap();
    let signature = hex::encode(signer.sign(&manifest.signing_bytes().unwrap()).unwrap());
    let bytes = serde_json::to_vec(&SignedManifest {
        manifest,
        signature,
    })
    .unwrap();
    aegis_client::own_fleet::install(dir.path(), binding, &bytes, clock).unwrap();
    let settings = RelaySettings {
        server: "192.0.2.1:443".into(),
        server_name: "relay.example.invalid".into(),
        ca_cert: Some(dir.path().join("device-ca.pem")),
        inner_tls: Some(aegis_core::secure_channel::ClientSettings {
            kx_floor: None,
            server_name: "inner.example.invalid".into(),
            server_ca: dir.path().join("device-ca.pem"),
            cert: dir.path().join("device.pem"),
            key: dir.path().join("device.key"),
        }),
        transport_priority: vec![TunnelTransportFamily::GrpcStream],
        udp_transport_priority: Some(Vec::new()),
        ..Default::default()
    };
    (dir, settings)
}

#[tokio::test]
async fn transport_exhaustion_advances_and_remembers_the_authenticated_server() {
    let (dir, settings) = fixture();
    let mut script = Script {
        calls: Vec::new(),
        authenticate: false,
    };
    walk(&settings, &mut script).await.unwrap();
    assert_eq!(script.calls, ["192.0.2.1:443", "192.0.2.2:443"]);
    assert_eq!(
        aegis_client::own_fleet::read(dir.path())
            .unwrap()
            .unwrap()
            .preferred
            .as_deref(),
        Some("two")
    );
}

#[tokio::test]
async fn no_server_retry_after_authentication_even_when_the_error_contains_a_transport_type() {
    let (_dir, settings) = fixture();
    let mut script = Script {
        calls: Vec::new(),
        authenticate: true,
    };
    assert!(walk(&settings, &mut script).await.is_err());
    assert_eq!(script.calls.len(), 1);
}

#[tokio::test]
async fn corrupt_state_stops_before_the_first_network_attempt() {
    let (dir, settings) = fixture();
    std::fs::write(dir.path().join(aegis_client::own_fleet::FILE), b"{}").unwrap();
    let mut script = Script {
        calls: Vec::new(),
        authenticate: false,
    };
    assert!(walk(&settings, &mut script).await.is_err());
    assert!(script.calls.is_empty());
}

struct Denied(usize);
impl Operation for Denied {
    type Output = ();
    async fn run(&mut self, _: &RelaySettings) -> anyhow::Result<()> {
        self.0 += 1;
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            aegis_core::secure_channel::AuthenticationFailure::DeviceNotAllowed,
        )
        .into())
    }
}

#[tokio::test]
async fn an_authorization_refusal_never_tries_another_server() {
    let (_dir, settings) = fixture();
    let mut denied = Denied(0);
    assert!(walk(&settings, &mut denied).await.is_err());
    assert_eq!(denied.0, 1);
}

struct Blocked(Vec<String>);
impl Operation for Blocked {
    type Output = ();
    async fn run(&mut self, settings: &RelaySettings) -> anyhow::Result<()> {
        self.0.push(settings.server.clone());
        Err(aegis_client::carrier_session::DialFailure::new(
            std::io::ErrorKind::ConnectionRefused.into(),
        )
        .into())
    }
}

#[tokio::test]
async fn a_full_network_failure_exhausts_each_server_once_without_a_direct_exit() {
    let (dir, settings) = fixture();
    let mut blocked = Blocked(Vec::new());
    assert!(walk(&settings, &mut blocked).await.is_err());
    assert_eq!(blocked.0, ["192.0.2.1:443", "192.0.2.2:443"]);
    assert!(aegis_client::own_fleet::read(dir.path())
        .unwrap()
        .unwrap()
        .preferred
        .is_none());
}

struct FetchFailure {
    calls: usize,
    kind: std::io::ErrorKind,
}
impl Operation for FetchFailure {
    type Output = Vec<u8>;
    async fn run(&mut self, settings: &RelaySettings) -> anyhow::Result<Vec<u8>> {
        self.calls += 1;
        if self.kind == std::io::ErrorKind::ConnectionRefused {
            return Err(aegis_client::carrier_session::DialFailure::new(self.kind.into()).into());
        }
        authenticated(settings).await?;
        Err(std::io::Error::from(self.kind).into())
    }
}

#[tokio::test]
async fn prepare_keeps_a_current_list_when_fetch_fails() {
    for (kind, expected_calls) in [
        (std::io::ErrorKind::ConnectionRefused, 2),
        (std::io::ErrorKind::Unsupported, 1),
        (std::io::ErrorKind::NotFound, 1),
    ] {
        let (dir, settings) = fixture();
        let before = aegis_client::own_fleet::read(dir.path()).unwrap().unwrap();
        let mut fetch = FetchFailure { calls: 0, kind };
        prepare(&settings, &mut fetch).await.unwrap();
        assert_eq!(fetch.calls, expected_calls);
        let after = aegis_client::own_fleet::load(&settings, now().unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(before.checkpoint.revision, after.checkpoint.revision);
        assert_eq!(
            before.verify(now().unwrap()).unwrap().servers(),
            after.verify(now().unwrap()).unwrap().servers()
        );
        let mut session = Script {
            calls: Vec::new(),
            authenticate: false,
        };
        walk(&settings, &mut session).await.unwrap();
        assert_eq!(session.calls.last().unwrap(), "192.0.2.2:443");
    }
}

#[tokio::test]
async fn prepare_does_not_fetch_or_accept_a_corrupt_saved_list() {
    let (dir, settings) = fixture();
    std::fs::write(dir.path().join(aegis_client::own_fleet::FILE), b"{}").unwrap();
    let mut fetch = FetchFailure {
        calls: 0,
        kind: std::io::ErrorKind::NotFound,
    };
    assert!(prepare(&settings, &mut fetch).await.is_err());
    assert_eq!(fetch.calls, 0);
}

struct AcceptedWithRememberFailure {
    path: std::path::PathBuf,
    calls: usize,
}
impl Operation for AcceptedWithRememberFailure {
    type Output = ();
    async fn run(&mut self, settings: &RelaySettings) -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        self.calls += 1;
        // Force a real custody failure in remember after the session is accepted.
        std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o644))?;
        assert!(aegis_client::own_fleet::remember(settings, now()?).is_err());
        let result = authenticated(settings).await;
        assert!(authentication_seen());
        std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o600))?;
        result
    }
}

#[tokio::test]
async fn remember_failure_does_not_destroy_an_accepted_connection() {
    let (dir, settings) = fixture();
    let mut accepted = AcceptedWithRememberFailure {
        path: dir.path().join(aegis_client::own_fleet::FILE),
        calls: 0,
    };
    walk(&settings, &mut accepted).await.unwrap();
    assert_eq!(accepted.calls, 1);
    // The failed preference write has not changed the installed generation.
    let state = aegis_client::own_fleet::read(dir.path()).unwrap().unwrap();
    assert_eq!(state.checkpoint.revision, 1);
}

#[tokio::test]
async fn prepare_does_not_fetch_or_accept_an_expired_saved_list() {
    let (_dir, settings) = fixture_at(now().unwrap() - 120);
    let mut fetch = FetchFailure {
        calls: 0,
        kind: std::io::ErrorKind::NotFound,
    };
    assert!(prepare(&settings, &mut fetch).await.is_err());
    assert_eq!(fetch.calls, 0);
}

/// Review SC-8: the in-process history belongs to one fleet binding. A
/// binding with the same server ids does not inherit the current server or the
/// samples of another one.
#[test]
fn preference_history_belongs_to_one_binding() {
    let mut slot = None;
    preference_for(&mut slot, "first").opened("a", 1_000, 100);
    assert_eq!(
        preference_for(&mut slot, "first").choose(&["a", "b"], 101),
        Some("a".to_owned())
    );
    assert_eq!(
        preference_for(&mut slot, "second").choose(&["a", "b"], 101),
        None
    );
    // Coming back to the first binding does not resurrect its old history.
    assert_eq!(
        preference_for(&mut slot, "first").choose(&["a", "b"], 101),
        None
    );
}

#[tokio::test]
async fn fixtures_with_equal_server_ids_have_distinct_bindings() {
    let (dir_a, _) = fixture();
    let (dir_b, _) = fixture();
    let a = aegis_client::own_fleet::read(dir_a.path())
        .unwrap()
        .unwrap();
    let b = aegis_client::own_fleet::read(dir_b.path())
        .unwrap()
        .unwrap();
    assert_ne!(binding_key(&a.binding), binding_key(&b.binding));
}

#[cfg(target_os = "linux")]
#[path = "fleet_netns_tests.rs"]
mod linux_wide;

#[cfg(target_os = "linux")]
#[path = "fleet_availability_tests.rs"]
mod availability;
