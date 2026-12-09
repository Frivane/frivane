use super::*;
use aegis_core::{own_fleet::ServerRole, RelaySettings};
use std::net::SocketAddr;

fn mixed_document(fixture: &Fixture, now: u64) -> Vec<u8> {
    let mut signed: SignedManifest =
        serde_json::from_slice(&fixture.document(2, now, now + 60)).unwrap();
    let mut first = signed.manifest.servers[0].clone();
    first.id = "entry".into();
    first.relay = "192.0.2.1:443".parse().unwrap();
    first.role = ServerRole::FirstHop {
        next_server_id: signed.manifest.servers[0].id.clone(),
    };
    signed.manifest.servers.insert(0, first);
    let signer = rustls::crypto::ring::default_provider()
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            fixture.key.serialize_der(),
        )))
        .unwrap()
        .choose_scheme(&[rustls::SignatureScheme::ED25519])
        .unwrap();
    signed.signature = hex::encode(
        signer
            .sign(&signed.manifest.signing_bytes().unwrap())
            .unwrap(),
    );
    serde_json::to_vec(&signed).unwrap()
}

#[test]
fn signed_chain_updates_and_envelope_import_keep_ingress_selection() {
    let fixture = Fixture::new();
    let old = fixture.document(1, 100, 200);
    let mixed = mixed_document(&fixture, 100);
    let text = fixture.armor(&mixed, 101);
    let mut state = State::install(fixture.binding.clone(), &old, 100).unwrap();
    state.succeeded("generation-1", 100).unwrap();
    state.update(&mixed, 101).unwrap();
    let selected = state.verify(101).unwrap().connection_plan(101).unwrap();
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].id, "entry");
    assert_eq!(
        selected[0].relay,
        "192.0.2.1:443".parse::<SocketAddr>().unwrap()
    );
    let imported = state.import_envelope(text.as_bytes(), 101).unwrap();
    assert_eq!(imported, selected[0]);
    assert!(State::install(fixture.binding.clone(), &mixed, 101).is_ok());
    let previous = serde_json::to_vec(&state).unwrap();
    let mut tampered: SignedManifest = serde_json::from_slice(&mixed).unwrap();
    tampered.manifest.servers[0].relay = "192.0.2.9:443".parse().unwrap();
    assert!(state
        .update(&serde_json::to_vec(&tampered).unwrap(), 101)
        .is_err());
    assert_eq!(serde_json::to_vec(&state).unwrap(), previous);
}

#[test]
fn runtime_and_cli_publish_a_verified_chain_generation() {
    #[derive(clap::Parser)]
    struct Cli {
        #[command(flatten)]
        fleet: crate::own_fleet::cli::FleetArgs,
    }
    use clap::Parser;
    let fixture = Fixture::new();
    let dir = fixture.directory.path();
    let now = aegis_core::secure_channel::registry::unix_now().unwrap();
    install(
        dir,
        fixture.binding.clone(),
        &fixture.document(1, now, now + 60),
        now,
    )
    .unwrap();
    let mixed = mixed_document(&fixture, now);
    let path = dir.join("received.json");
    fs::write(&path, &mixed).unwrap();
    let settings = RelaySettings {
        inner_tls: Some(aegis_core::secure_channel::ClientSettings {
            kx_floor: None,
            server_name: "inner.example.invalid".into(),
            server_ca: dir.join("device-ca.pem"),
            cert: dir.join("device.pem"),
            key: dir.join("device.key"),
        }),
        ..Default::default()
    };
    update(&settings, &mixed, now).unwrap();
    let args = Cli::try_parse_from([
        "client",
        "--identity-dir",
        dir.to_str().unwrap(),
        "update",
        "--manifest",
        path.to_str().unwrap(),
    ])
    .unwrap();
    crate::own_fleet::cli::run(args.fleet).unwrap();
    let restored = read(dir).unwrap().unwrap();
    assert_eq!(restored.checkpoint.revision, 2);
    let after_cli = aegis_core::secure_channel::registry::unix_now().unwrap();
    let plan = restored
        .verify(after_cli)
        .unwrap()
        .connection_plan(after_cli)
        .unwrap();
    assert_eq!(plan.len(), 1);
    assert_eq!(plan[0].id, "entry");
}

#[tokio::test]
async fn held_chain_prepares_only_ingress_and_keeps_exit_identity() {
    use super::held::{HeldFleet, HeldTransport};
    use aegis_core::own_fleet::{
        opener::{AttemptEvidence, AttemptFailure},
        Server,
    };
    struct Transport;
    impl HeldTransport<Server> for Transport {
        type Output = Server;
        type Error = ();
        async fn open(
            &mut self,
            server: &Server,
            held: &Server,
            evidence: &AttemptEvidence,
        ) -> Result<Server, AttemptFailure<()>> {
            assert_eq!(server, held);
            evidence.mark_authenticated();
            Ok(server.clone())
        }
    }
    let fixture = Fixture::new();
    let mixed = mixed_document(&fixture, 100);
    let state = State::install(fixture.binding.clone(), &mixed, 101).unwrap();
    let held = HeldFleet::admit(&fixture.binding, state, 101).unwrap();
    let mut prepared_ids = vec![];
    let prepared = held
        .prepare(101, |server| {
            prepared_ids.push(server.id.clone());
            Ok(server.clone())
        })
        .unwrap();
    assert_eq!(prepared_ids, ["entry"]);
    let opened = prepared.open(&mut Transport, || 101).await.unwrap();
    assert_eq!(opened.server_id, "entry");
    assert_eq!(
        opened.value.relay,
        "192.0.2.1:443".parse::<SocketAddr>().unwrap()
    );
    let original: SignedManifest = serde_json::from_slice(&mixed).unwrap();
    assert_eq!(
        opened.value.outer_server_name,
        original.manifest.servers[1].outer_server_name
    );
    let inventory = prepared
        .inventory(101, &[aegis_core::own_fleet::network::Protocol::Tcp])
        .unwrap();
    assert_eq!(inventory.relay(), [opened.value.relay]);
}
