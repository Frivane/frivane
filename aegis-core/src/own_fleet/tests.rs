use super::*;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

fn key(seed: u8) -> rcgen::KeyPair {
    // Deterministic RFC8410 test key, never a deployment credential.
    let mut der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    der.extend_from_slice(&[seed; 32]);
    rcgen::KeyPair::from_pkcs8_der_and_sign_algo(
        &PrivatePkcs8KeyDer::from(der),
        &rcgen::PKCS_ED25519,
    )
    .unwrap()
}

pub(super) fn trust() -> Trust {
    Trust {
        fleet_id: "ab".repeat(32),
        signing_key: key(7).public_key_raw().try_into().unwrap(),
        mldsa65_key: None,
        device_ca_sha256: "cd".repeat(32),
    }
}

fn server(id: &str, address: &str) -> Server {
    Server {
        id: id.into(),
        relay: format!("{address}:443").parse().unwrap(),
        enrollment: format!("{address}:9445").parse().unwrap(),
        outer_server_name: "relay.example.invalid".into(),
        inner_server_name: "inner.example.invalid".into(),
        enrollment_server_name: "enroll.example.invalid".into(),
        outer_ca_sha256: "ef".repeat(32),
        inner_ca_sha256: "cd".repeat(32),
        device_ca_sha256: trust().device_ca_sha256,
        role: ServerRole::Direct,
        exit_country: None,
    }
}

pub(super) fn manifest() -> Manifest {
    Manifest {
        schema: SCHEMA.into(),
        fleet_id: trust().fleet_id,
        revision: 1,
        issued_at_unix_secs: 100,
        expires_at_unix_secs: 200,
        home_exits: Vec::new(),
        servers: vec![
            server("first", "192.0.2.1"),
            server("second", "192.0.2.2"),
            server("third", "[2001:db8::3]"),
        ],
    }
}

pub(super) fn signed(manifest: Manifest) -> Vec<u8> {
    let message = manifest.signing_bytes().unwrap();
    let signer = rustls::crypto::ring::default_provider()
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            key(7).serialize_der(),
        )))
        .unwrap()
        .choose_scheme(&[rustls::SignatureScheme::ED25519])
        .unwrap();
    serde_json::to_vec(&SignedManifest {
        manifest,
        signature: hex::encode(signer.sign(&message).unwrap()),
    })
    .unwrap()
}

fn admitted() -> Fleet {
    trust().verify(&signed(manifest()), 100, None).unwrap()
}

#[test]
fn transcript_has_a_fixed_domain_and_field_order() {
    let mut body = manifest();
    body.servers.truncate(1);
    let expected = format!(
        concat!(
            "AEGIS-OWN-FLEET-SERVERS-V1\0",
            "{{\"schema\":\"aegis_fleet_servers_v1\",\"fleet_id\":\"{}\",",
            "\"revision\":1,\"issued_at_unix_secs\":100,\"expires_at_unix_secs\":200,",
            "\"servers\":[{{\"id\":\"first\",\"relay\":\"192.0.2.1:443\",",
            "\"enrollment\":\"192.0.2.1:9445\",\"outer_server_name\":\"relay.example.invalid\",",
            "\"inner_server_name\":\"inner.example.invalid\",",
            "\"enrollment_server_name\":\"enroll.example.invalid\",",
            "\"outer_ca_sha256\":\"{}\",\"inner_ca_sha256\":\"{}\",",
            "\"device_ca_sha256\":\"{}\"}}]}}"
        ),
        "ab".repeat(32),
        "ef".repeat(32),
        "cd".repeat(32),
        "cd".repeat(32)
    );
    assert_eq!(body.signing_bytes().unwrap(), expected.as_bytes());
}

#[test]
fn valid_signature_and_both_lifetime_boundaries() {
    let bytes = signed(manifest());
    for now in [100, 150, 199] {
        let fleet = trust().verify(&bytes, now, None).unwrap();
        assert_eq!(fleet.servers(), manifest().servers);
        assert_eq!(fleet.checkpoint().unwrap().last_seen_unix_secs, now);
    }
    for now in [0, 99, 200, u64::MAX] {
        assert_eq!(trust().verify(&bytes, now, None).unwrap_err(), Error::Time);
    }
}

#[test]
fn changed_addresses_names_pins_order_or_revision_need_a_new_signature() {
    let original = signed(manifest());
    let edits: [fn(&mut Manifest); 6] = [
        |m| m.servers[0].relay = "192.0.2.99:8443".parse().unwrap(),
        |m| m.servers[0].enrollment = "192.0.2.99:9445".parse().unwrap(),
        |m| m.servers[0].outer_server_name = "other.example.invalid".into(),
        |m| m.servers[0].outer_ca_sha256 = "12".repeat(32),
        |m| m.servers.swap(0, 1),
        |m| m.revision += 1,
    ];
    for edit in edits {
        let mut envelope: SignedManifest = serde_json::from_slice(&original).unwrap();
        edit(&mut envelope.manifest);
        let bytes = serde_json::to_vec(&envelope).unwrap();
        assert_eq!(
            trust().verify(&bytes, 100, None).unwrap_err(),
            Error::Signature
        );
    }
    let mut other = trust();
    other.signing_key = key(8).public_key_raw().try_into().unwrap();
    assert_eq!(
        other.verify(&original, 100, None).unwrap_err(),
        Error::Signature
    );
}

#[test]
fn discovery_cannot_replace_the_fleet_or_device_ca() {
    let mut other = trust();
    other.fleet_id = "12".repeat(32);
    assert_eq!(
        other.verify(&signed(manifest()), 100, None).unwrap_err(),
        Error::Trust
    );
    let mut body = manifest();
    body.servers[1].device_ca_sha256 = "12".repeat(32);
    assert_eq!(
        trust().verify(&signed(body), 100, None).unwrap_err(),
        Error::Trust
    );
}

#[test]
fn address_rotation_keeps_device_trust_and_requires_an_increasing_revision() {
    let old = admitted();
    let checkpoint = old.checkpoint();
    let mut rotated = manifest();
    rotated.revision = 2;
    rotated.servers[0].relay = "192.0.2.99:8443".parse().unwrap();
    let updated = trust().verify(&signed(rotated), 110, checkpoint).unwrap();
    assert_eq!(
        updated.servers()[0].device_ca_sha256,
        old.servers()[0].device_ca_sha256
    );
    assert_eq!(updated.servers()[0].relay.port(), 8443);
    assert_eq!(
        trust()
            .verify(&signed(manifest()), 111, updated.checkpoint())
            .unwrap_err(),
        Error::Rollback
    );
    let same = trust()
        .verify(&signed(manifest()), 110, checkpoint)
        .unwrap();
    assert_eq!(same.checkpoint().unwrap().revision, 1);
    let mut equivocation = manifest();
    equivocation.servers.swap(0, 1);
    assert_eq!(
        trust()
            .verify(&signed(equivocation), 110, checkpoint)
            .unwrap_err(),
        Error::Rollback
    );
    assert_eq!(
        trust()
            .verify(&signed(manifest()), 109, same.checkpoint())
            .unwrap_err(),
        Error::Time
    );
    let mut foreign = checkpoint.unwrap().clone();
    foreign.fleet_id = "12".repeat(32);
    assert_eq!(
        trust()
            .verify(&signed(manifest()), 110, Some(&foreign))
            .unwrap_err(),
        Error::Rollback
    );
}

#[test]
fn canonical_wire_rejects_ambiguous_or_oversized_input() {
    let bytes = signed(manifest());
    let text = String::from_utf8(bytes.clone()).unwrap();
    let invalid = [
        format!("{text}\n"),
        format!(" {text}"),
        text.replacen("{", "{\"extra\":true,", 1),
        text.replacen("\"revision\":1", "\"revision\":1,\"revision\":1", 1),
        text.replacen("\"id\":\"first\"", "\"id\":\"first\",\"extra\":true", 1),
        text.replacen("aegis_fleet_servers_v1", "aegis_fleet_servers_v2", 1),
        text.replacen("192.0.2.1:443", "192.0.2.1:0", 1),
        " ".repeat(MAX_DOCUMENT_BYTES + 1),
    ];
    for invalid in invalid {
        assert_eq!(
            trust().verify(invalid.as_bytes(), 100, None).unwrap_err(),
            Error::Format
        );
    }
    let mut envelope: SignedManifest = serde_json::from_slice(&bytes).unwrap();
    for signature in [
        "ff".repeat(64),
        "F".repeat(128),
        "00".repeat(63),
        "zz".repeat(64),
    ] {
        envelope.signature = signature;
        assert_eq!(
            trust()
                .verify(&serde_json::to_vec(&envelope).unwrap(), 100, None)
                .unwrap_err(),
            Error::Signature
        );
    }
}

#[test]
fn malformed_inventory_and_unbounded_lifetime_cannot_be_signed() {
    let edits: [fn(&mut Manifest); 12] = [
        |m| m.servers.clear(),
        |m| m.servers = vec![m.servers[0].clone(); MAX_SERVERS + 1],
        |m| m.servers[1].id = m.servers[0].id.clone(),
        |m| m.servers[1].relay = m.servers[0].relay,
        |m| m.servers[0].outer_ca_sha256 = "00".repeat(32),
        |m| m.servers[0].inner_ca_sha256 = "AA".repeat(32),
        |m| m.servers[0].inner_server_name = "bad..invalid".into(),
        |m| m.revision = 0,
        |m| m.issued_at_unix_secs = 0,
        |m| m.expires_at_unix_secs = m.issued_at_unix_secs,
        |m| m.expires_at_unix_secs = m.issued_at_unix_secs + MAX_LIFETIME_SECS + 1,
        |m| m.expires_at_unix_secs = u64::MAX,
    ];
    for edit in edits {
        let mut body = manifest();
        edit(&mut body);
        assert_eq!(body.signing_bytes().unwrap_err(), Error::Format);
    }
}

#[test]
fn transport_failure_wraps_once_from_preferred_server_and_stops() {
    let fleet = admitted();
    let mut cycle = fleet.attempts(100, Some("second")).unwrap();
    assert_eq!(cycle.current(100).unwrap().unwrap().id, "second");
    assert_eq!(
        cycle
            .failed(Failure::TransportBeforeAuthentication, 101)
            .unwrap()
            .unwrap()
            .id,
        "third"
    );
    assert_eq!(
        cycle
            .failed(Failure::TransportBeforeAuthentication, 102)
            .unwrap()
            .unwrap()
            .id,
        "first"
    );
    assert!(cycle
        .failed(Failure::TransportBeforeAuthentication, 103)
        .unwrap()
        .is_none());
    assert!(cycle
        .failed(Failure::TransportBeforeAuthentication, 104)
        .unwrap()
        .is_none());
    let mut fresh = fleet.attempts(105, Some("removed-server")).unwrap();
    assert_eq!(fresh.current(105).unwrap().unwrap().id, "first");
}

#[test]
fn configuration_authorization_and_authenticated_session_failure_are_terminal() {
    let fleet = admitted();
    for failure in [
        Failure::Configuration,
        Failure::Authorization,
        Failure::AfterAuthentication,
    ] {
        let mut cycle = fleet.attempts(100, None).unwrap();
        assert!(cycle.failed(failure, 101).unwrap().is_none());
        assert!(cycle
            .failed(Failure::TransportBeforeAuthentication, 102)
            .unwrap()
            .is_none());
    }
}

#[test]
fn a_foreign_server_is_skipped_once_and_counted() {
    let fleet = admitted();
    let mut cycle = fleet.attempts(100, None).unwrap();
    let first = cycle.current(100).unwrap().unwrap().id.clone();
    let next = cycle
        .failed(Failure::Trust, 101)
        .unwrap()
        .unwrap()
        .id
        .clone();
    assert_ne!(first, next);
    assert_eq!(cycle.foreign(), [first]);
    assert!(!cycle.all_foreign());
}

#[test]
fn expiry_or_clock_rollback_during_failover_closes_the_cycle() {
    let fleet = admitted();
    assert!(matches!(fleet.attempts(200, None), Err(Error::Time)));
    assert!(matches!(fleet.attempts(99, None), Err(Error::Time)));
    for bad_time in [99, 200] {
        let mut cycle = fleet.attempts(100, None).unwrap();
        assert_eq!(
            cycle
                .failed(Failure::TransportBeforeAuthentication, bad_time)
                .unwrap_err(),
            Error::Time
        );
        assert!(cycle.current(100).unwrap().is_none());
    }
    let mut cycle = fleet.attempts(100, None).unwrap();
    assert!(cycle.current(150).unwrap().is_some());
    assert_eq!(cycle.current(149).unwrap_err(), Error::Time);
    assert!(cycle.current(151).unwrap().is_none());
}

#[test]
fn legacy_single_server_keeps_its_pins_and_has_no_unsigned_discovery() {
    // The existing v1 invite parser remains responsible for bundle admission.
    let original = server("legacy", "192.0.2.1");
    let fleet = Fleet::from_legacy(original.clone()).unwrap();
    assert_eq!(fleet.servers(), &[original]);
    assert!(fleet.checkpoint().is_none());
    // List TTL does not shorten or extend legacy certificate/policy lifetimes.
    let mut cycle = fleet.attempts(1_000_000, None).unwrap();
    assert_eq!(cycle.current(1_000_000).unwrap().unwrap().id, "legacy");
    assert!(cycle
        .failed(Failure::TransportBeforeAuthentication, 1_000_001)
        .unwrap()
        .is_none());
}

#[test]
fn maximum_inventory_and_lifetime_are_accepted() {
    let mut body = manifest();
    body.expires_at_unix_secs = body.issued_at_unix_secs + MAX_LIFETIME_SECS;
    body.servers = (1..=MAX_SERVERS)
        .map(|index| server(&format!("server-{index}"), &format!("192.0.2.{index}")))
        .collect();
    let fleet = trust().verify(&signed(body), 100, None).unwrap();
    assert_eq!(fleet.servers().len(), MAX_SERVERS);
}

#[test]
fn invalid_discovery_does_not_remove_the_current_unexpired_fleet() {
    let fleet = admitted();
    let mut broken = signed(manifest());
    broken[0] = b'[';
    assert_eq!(
        trust()
            .verify(&broken, 101, fleet.checkpoint())
            .unwrap_err(),
        Error::Format
    );
    let mut cycle = fleet.attempts(101, None).unwrap();
    assert_eq!(cycle.current(101).unwrap().unwrap().id, "first");
    assert_eq!(cycle.current(200).unwrap_err(), Error::Time);
}

#[test]
fn non_unicast_or_host_local_scope_addresses_are_not_discovery_targets() {
    for address in [
        "0.0.0.0:443",
        "224.0.0.1:443",
        "255.255.255.255:443",
        "[::]:443",
        "[ff02::1]:443",
        "[::ffff:0.0.0.0]:443",
        "[::ffff:224.0.0.1]:443",
        "[fe80::1%2]:443",
    ] {
        let mut body = manifest();
        body.servers[0].relay = address.parse().unwrap();
        assert_eq!(body.signing_bytes().unwrap_err(), Error::Format);
    }
}
