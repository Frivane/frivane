use super::*;

fn ca() -> Vec<u8> {
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let key = rcgen::KeyPair::generate().unwrap();
    params.self_signed(&key).unwrap().pem().into_bytes()
}

#[test]
fn projection_keeps_device_identity_and_all_carriers_on_the_selected_server() {
    let dir = tempfile::tempdir().unwrap();
    let pem = ca();
    let outer = dir.path().join("outer.pem");
    let inner = dir.path().join("inner.pem");
    std::fs::write(&outer, &pem).unwrap();
    std::fs::write(&inner, &pem).unwrap();
    let settings = RelaySettings {
        server: "192.0.2.1:443".into(),
        server_name: "old.example.invalid".into(),
        ca_cert: Some(outer),
        transport_priority: vec![aegis_core::TunnelTransportFamily::GrpcStream],
        udp_transport_priority: Some(Vec::new()),
        inner_tls: Some(aegis_core::secure_channel::ClientSettings {
            kx_floor: None,
            key: dir.path().join("device.key"),
            cert: dir.path().join("device.pem"),
            server_ca: inner,
            server_name: "inner.example.invalid".into(),
        }),
        ..Default::default()
    };
    let server = Server {
        id: "second".into(),
        relay: "192.0.2.2:443".parse().unwrap(),
        enrollment: "192.0.2.2:9445".parse().unwrap(),
        outer_server_name: "new.example.invalid".into(),
        inner_server_name: "inner.example.invalid".into(),
        enrollment_server_name: "enroll.example.invalid".into(),
        outer_ca_sha256: super::super::ca_digest(&pem).unwrap(),
        inner_ca_sha256: super::super::ca_digest(&pem).unwrap(),
        device_ca_sha256: "cd".repeat(32),
        role: Default::default(),
        exit_country: None,
    };
    let selected = project(&settings, &server).unwrap();
    assert_eq!(selected.server, server.relay.to_string());
    assert_eq!(selected.server_name, server.outer_server_name);
    assert_eq!(
        selected.inner_tls.as_ref().unwrap().key,
        settings.inner_tls.as_ref().unwrap().key
    );
    assert_eq!(settings.server, "192.0.2.1:443");
    let mut wrong = server.clone();
    wrong.outer_ca_sha256 = "ef".repeat(32);
    assert!(project(&settings, &wrong).is_err());
}

#[test]
fn projection_refuses_to_reuse_a_fronted_address_or_bridge_credential() {
    let settings = RelaySettings {
        https_bridge: Some(aegis_core::https_bridge::ClientSettings {
            authority: "bridge.example.invalid".into(),
            path: "/traffic".into(),
            enrollment_path: "/enroll".into(),
            credential_file: "/absent/credential".into(),
        }),
        ..Default::default()
    };
    // Admission must reject unsupported private carrier intent before key reads.
    assert!(validate_template(&settings).is_err());
}

#[test]
fn chain_projection_keeps_exit_pins_names_and_device_key_at_ingress_address() {
    use aegis_core::own_fleet::ServerRole;
    let dir = tempfile::tempdir().unwrap();
    let pem = ca();
    let pin = super::super::ca_digest(&pem).unwrap();
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, pem).unwrap();
    let settings = RelaySettings {
        server: "192.0.2.2:443".into(),
        server_name: "exit.example.invalid".into(),
        ca_cert: Some(ca_path.clone()),
        masque_server: Some("192.0.2.2:443".into()),
        masque_server_name: Some("exit.example.invalid".into()),
        masque_ca_cert: Some(ca_path.clone()),
        transport_priority: vec![aegis_core::TunnelTransportFamily::GrpcStream],
        udp_transport_priority: Some(Vec::new()),
        inner_tls: Some(aegis_core::secure_channel::ClientSettings {
            kx_floor: None,
            key: dir.path().join("device.key"),
            cert: dir.path().join("device.pem"),
            server_ca: ca_path.clone(),
            server_name: "inner.example.invalid".into(),
        }),
        ..Default::default()
    };
    let exit = Server {
        id: "exit".into(),
        relay: "192.0.2.2:443".parse().unwrap(),
        enrollment: "192.0.2.2:9445".parse().unwrap(),
        outer_server_name: settings.server_name.clone(),
        inner_server_name: "inner.example.invalid".into(),
        enrollment_server_name: "enroll.example.invalid".into(),
        outer_ca_sha256: pin.clone(),
        inner_ca_sha256: pin.clone(),
        device_ca_sha256: pin.clone(),
        role: ServerRole::Direct,
        exit_country: None,
    };
    let mut entry = exit.clone();
    entry.id = "entry".into();
    entry.relay = "192.0.2.1:443".parse().unwrap();
    entry.enrollment = "192.0.2.1:9445".parse().unwrap();
    entry.outer_ca_sha256 = "11".repeat(32);
    entry.inner_ca_sha256 = "22".repeat(32);
    entry.outer_server_name = "entry.example.invalid".into();
    entry.inner_server_name = "entry-inner.example.invalid".into();
    entry.role = ServerRole::FirstHop {
        next_server_id: "exit".into(),
    };
    // Raw first-hop fields must never be treated as TLS input.
    assert!(project(&settings, &entry).is_err());
    let fleet = signed_chain(entry, exit);
    let plan = fleet.connection_plan(101).unwrap();
    let selected = project(&settings, &plan[0]).unwrap();
    assert_eq!(selected.server, "192.0.2.1:443");
    assert_eq!(selected.server_name, "exit.example.invalid");
    assert_eq!(selected.ca_cert, Some(ca_path.clone()));
    assert_eq!(selected.masque_server.as_deref(), Some("192.0.2.1:443"));
    assert_eq!(
        selected.masque_server_name.as_deref(),
        Some("exit.example.invalid")
    );
    assert_eq!(selected.masque_ca_cert, Some(ca_path));
    let selected_inner = selected.inner_tls.unwrap();
    let original_inner = settings.inner_tls.as_ref().unwrap();
    assert_eq!(selected_inner.key, original_inner.key);
    assert_eq!(selected_inner.cert, original_inner.cert);
    assert_eq!(selected_inner.server_ca, original_inner.server_ca);
    assert_eq!(selected_inner.server_name, original_inner.server_name);
    let mut ech = settings.clone();
    ech.ech_config_list_base64 = Some("AA==".into());
    ech.server_name = "old.example.invalid".into();
    assert!(project(&ech, &plan[0]).is_err());
}

fn signed_chain(entry: Server, exit: Server) -> aegis_core::own_fleet::Fleet {
    use aegis_core::own_fleet::{Manifest, SignedManifest, Trust, SCHEMA};
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let trust = Trust {
        fleet_id: "ab".repeat(32),
        signing_key: key.public_key_raw().try_into().unwrap(),
        mldsa65_key: None,
        device_ca_sha256: exit.device_ca_sha256.clone(),
    };
    let manifest = Manifest {
        schema: SCHEMA.into(),
        fleet_id: trust.fleet_id.clone(),
        revision: 1,
        issued_at_unix_secs: 100,
        expires_at_unix_secs: 200,
        servers: vec![entry, exit],
        home_exits: vec![],
    };
    let signer = rustls::crypto::ring::default_provider()
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            key.serialize_der(),
        )))
        .unwrap()
        .choose_scheme(&[rustls::SignatureScheme::ED25519])
        .unwrap();
    let signature = hex::encode(signer.sign(&manifest.signing_bytes().unwrap()).unwrap());
    trust
        .verify(
            &serde_json::to_vec(&SignedManifest {
                manifest,
                signature,
            })
            .unwrap(),
            101,
            None,
        )
        .unwrap()
}
