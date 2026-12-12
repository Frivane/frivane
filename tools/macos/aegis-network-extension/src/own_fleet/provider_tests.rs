//! Synthetic signed fleets and real loopback TLS/PolicyAck. No OS signing or
//! native configuration is bypassed by production code; only fixture custody
//! and its existing loopback interface are used here.
use super::{provider::ProviderFleet, store::Store};
use crate::{app_group::CapturedAppGroupInputs, test_fixture::ReadyTree};
use aegis_client::own_fleet::Binding;
use aegis_core::own_fleet::{Manifest, Server, SignedManifest, SCHEMA};
use std::{net::SocketAddr, sync::mpsc, time::Duration};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// One owner's key and the identity its lists are bound to.
pub(super) struct Owner {
    key: rcgen::KeyPair,
    pub(super) binding: Binding,
    names: [String; 2],
    roots: [String; 2],
}

impl Owner {
    pub(super) fn of(tree: &ReadyTree) -> Self {
        let mut inputs = CapturedAppGroupInputs::capture_test_root(tree.root()).unwrap();
        let public = inputs.captured_public_payload().unwrap();
        let profile: serde_json::Value = serde_json::from_slice(&public[0]).unwrap();
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let ca =
            |index: usize| aegis_client::own_fleet::ca_digest(public[index].as_slice()).unwrap();
        Self {
            binding: Binding {
                version: 1,
                profile_sha256: tree.profile_sha256().into(),
                fleet_id: "cd".repeat(32),
                signing_key: hex(key.public_key_raw()),
                mldsa65_key: None,
                device_ca_sha256: ca(3),
            },
            names: ["outer_server_name", "inner_server_name"]
                .map(|name| profile[name].as_str().unwrap().into()),
            roots: [ca(1), ca(2)],
            key,
        }
    }

    /// The same owner's key, for the identity of `tree`.
    pub(super) fn rebind(&mut self, tree: &ReadyTree) {
        let other = Self::of(tree);
        self.binding.profile_sha256 = other.binding.profile_sha256;
        self.binding.device_ca_sha256 = other.binding.device_ca_sha256;
        (self.names, self.roots) = (other.names, other.roots);
    }

    /// The signed list `revision`, valid in the given window.
    pub(super) fn list(
        &self,
        revision: u64,
        addresses: &[SocketAddr],
        window: std::ops::Range<u64>,
    ) -> Vec<u8> {
        let servers = addresses
            .iter()
            .enumerate()
            .map(|(index, relay)| Server {
                id: format!("node-{index}"),
                relay: *relay,
                enrollment: "192.0.2.1:9445".parse().unwrap(),
                outer_server_name: self.names[0].clone(),
                inner_server_name: self.names[1].clone(),
                enrollment_server_name: "issuer.test".into(),
                outer_ca_sha256: self.roots[0].clone(),
                inner_ca_sha256: self.roots[1].clone(),
                device_ca_sha256: self.binding.device_ca_sha256.clone(),
                role: Default::default(),
                exit_country: None,
            })
            .collect();
        let manifest = Manifest {
            schema: SCHEMA.into(),
            fleet_id: self.binding.fleet_id.clone(),
            revision,
            issued_at_unix_secs: window.start,
            expires_at_unix_secs: window.end,
            servers,
            home_exits: vec![],
        };
        let signature = aegis_core::secure_channel::enrollment::protocol::sign_message(
            self.key.serialize_pem().as_bytes(),
            &manifest.signing_bytes().unwrap(),
        )
        .unwrap();
        serde_json::to_vec(&SignedManifest {
            manifest,
            signature: hex(&signature),
        })
        .unwrap()
    }
}

fn signed(tree: &ReadyTree, addresses: &[SocketAddr], bad_root: bool) -> (Binding, Vec<u8>, u64) {
    let mut owner = Owner::of(tree);
    if bad_root {
        owner.roots[1] = "11".repeat(32);
    }
    let now = aegis_core::secure_channel::registry::unix_now().unwrap();
    let document = owner.list(1, addresses, now - 1..now + 3600);
    (owner.binding, document, now)
}

pub(super) fn install(tree: &ReadyTree, addresses: &[SocketAddr], bad_root: bool) {
    let (binding, document, now) = signed(tree, addresses, bad_root);
    // SAFETY: geteuid has no preconditions.
    let store = Store::open(tree.root(), unsafe { libc::geteuid() }, true)
        .unwrap()
        .unwrap();
    store.install(binding, &document, now).unwrap();
}

#[test]
fn every_server_is_prepared_from_held_roots_and_unavailable_roots_refuse_the_whole_fleet() {
    let addresses: Vec<SocketAddr> = vec![
        "192.0.2.1:443".parse().unwrap(),
        "192.0.2.2:443".parse().unwrap(),
    ];
    let tree = ReadyTree::for_fleet("192.0.2.99:443".parse().unwrap());
    install(&tree, &addresses, false);
    let mut inputs = CapturedAppGroupInputs::capture_test_root(tree.root()).unwrap();
    let (fleet, first) = ProviderFleet::prepare(&mut inputs).unwrap().unwrap();
    assert_eq!(fleet.pins, addresses);
    assert_eq!(first.template_peer(), tree.relay());
    assert_eq!(
        fleet.candidates[1].as_ref().unwrap().pinned_peer().unwrap(),
        addresses[1]
    );
    // A real open fleet generation blocks a mutation even outside the tree gate.
    assert!(Store::open(tree.root(), unsafe { libc::geteuid() }, true).is_err());
    drop((fleet, first, inputs));
    let bad = ReadyTree::for_fleet(addresses[0]);
    install(&bad, &addresses, true);
    let mut inputs = CapturedAppGroupInputs::capture_test_root(bad.root()).unwrap();
    assert!(ProviderFleet::prepare(&mut inputs).is_err());
}

/// The saved VPN profile names the identity's own relay. Installing a signed
/// server list does not change it, so switching inside the fleet never needs
/// a profile rewrite.
#[test]
fn a_server_list_leaves_the_saved_profiles_terms_alone() {
    let tree = ReadyTree::for_fleet("192.0.2.99:443".parse().unwrap());
    let terms = || {
        crate::profile_terms::provider_terms(|| {
            CapturedAppGroupInputs::capture_test_root(tree.root())
        })
        .unwrap()
    };
    let before = terms();
    assert_eq!(before.relay, tree.relay());
    let servers: [SocketAddr; 2] = [
        "192.0.2.1:443".parse().unwrap(),
        "192.0.2.2:443".parse().unwrap(),
    ];
    install(&tree, &servers, false);
    assert_eq!(terms(), before);
}

#[test]
fn a_refused_first_address_rotates_through_the_shared_opener_and_remembers_inner_authentication() {
    use crate::{
        bridge::{LeasedPacketBridge, PacketBridge},
        provider_session::SessionPhase,
        provider_session_body::{spawn_on_bridge, tests::saved},
        test_relay::{AckReply, Behavior, RelayIdentity, TestRelay},
    };
    let closed = TestRelay::bind();
    let first = closed.local_addr().unwrap();
    let listener = TestRelay::bind();
    let second = listener.local_addr().unwrap();
    drop(closed);
    let tree = ReadyTree::for_fleet(first);
    install(&tree, &[first, second], false);
    let relay = TestRelay::spawn(
        listener,
        RelayIdentity::for_tree(&tree),
        Behavior::AckThenClose {
            reply: AckReply::for_tree(&tree),
            idle: Duration::from_secs(2),
        },
    );
    let claim = CapturedAppGroupInputs::capture_test_root(tree.root()).unwrap();
    let bridge = LeasedPacketBridge::new(PacketBridge::default(), Default::default());
    let (sender, receiver) = mpsc::channel();
    let mut session = spawn_on_bridge(
        saved(&tree),
        claim,
        move |phase| {
            let _ = sender.send(phase);
        },
        None,
        bridge,
    )
    .unwrap();
    assert_eq!(
        receiver.recv_timeout(Duration::from_secs(5)).ok(),
        Some(SessionPhase::Ready),
        "{:?}",
        session.refusal()
    );
    assert!(relay.accepts() >= 1);
    assert!(session.try_join(Duration::from_secs(2)));
    // A new process's capture uses the remembered server, not the failed one.
    let store = Store::open(tree.root(), unsafe { libc::geteuid() }, false)
        .unwrap()
        .unwrap();
    assert_eq!(
        store.read().unwrap().unwrap().preferred.as_deref(),
        Some("node-1")
    );
}

#[test]
fn an_error_after_inner_authentication_never_opens_the_second_server() {
    use crate::{
        bridge::{LeasedPacketBridge, PacketBridge},
        provider_session::SessionPhase,
        provider_session_body::{spawn_on_bridge, tests::saved},
        test_relay::{Behavior, RelayIdentity, TestRelay},
    };
    let listener = TestRelay::bind();
    let first = listener.local_addr().unwrap();
    let listener2 = TestRelay::bind();
    let second = listener2.local_addr().unwrap();
    let tree = ReadyTree::for_fleet(first);
    install(&tree, &[first, second], false);
    let _first = TestRelay::spawn(
        listener,
        RelayIdentity::for_tree(&tree),
        Behavior::DropAfterRequest,
    );
    let second = TestRelay::spawn(
        listener2,
        RelayIdentity::for_tree(&tree),
        Behavior::HoldRequest,
    );
    let claim = CapturedAppGroupInputs::capture_test_root(tree.root()).unwrap();
    let bridge = LeasedPacketBridge::new(PacketBridge::default(), Default::default());
    let (sender, receiver) = mpsc::channel();
    let mut session = spawn_on_bridge(
        saved(&tree),
        claim,
        move |phase| {
            let _ = sender.send(phase);
        },
        None,
        bridge,
    )
    .unwrap();
    assert_eq!(
        receiver.recv_timeout(Duration::from_secs(5)).ok(),
        Some(SessionPhase::Sealed)
    );
    assert_eq!(second.accepts(), 0);
    assert!(session.try_join(Duration::from_secs(2)));
}

#[test]
fn a_removed_bundle_address_is_never_used_for_the_new_servers_route() {
    use crate::{
        bridge::{LeasedPacketBridge, PacketBridge},
        provider_session::SessionPhase,
        provider_session_body::{spawn_on_route, tests::saved},
        relay_socket::RelayInterface,
        test_relay::{AckReply, Behavior, RelayIdentity, TestRelay},
    };
    use std::sync::{Arc, Mutex};
    let original = TestRelay::bind();
    let listener = TestRelay::bind();
    let selected = listener.local_addr().unwrap();
    let tree = ReadyTree::for_fleet(original.local_addr().unwrap());
    install(&tree, &[selected], false);
    let relay = TestRelay::spawn(
        listener,
        RelayIdentity::for_tree(&tree),
        Behavior::AckThenClose {
            reply: AckReply::for_tree(&tree),
            idle: Duration::from_secs(2),
        },
    );
    let queries = Arc::new(Mutex::new(Vec::new()));
    let observed = queries.clone();
    let route = Arc::new(move |peer| {
        observed.lock().unwrap().push(peer);
        if peer == selected {
            Ok(RelayInterface::loopback_for_test())
        } else {
            Err(crate::relay_socket::UNRESOLVED)
        }
    });
    let claim = CapturedAppGroupInputs::capture_test_root(tree.root()).unwrap();
    let bridge = LeasedPacketBridge::new(PacketBridge::default(), Default::default());
    let (sender, receiver) = mpsc::channel();
    let mut session = spawn_on_route(
        saved(&tree),
        claim,
        move |phase| {
            let _ = sender.send(phase);
        },
        bridge,
        route,
    )
    .unwrap();
    let phase = receiver.recv_timeout(Duration::from_secs(5)).ok();
    let joined = session.try_join(Duration::from_secs(2));
    assert_eq!(phase, Some(SessionPhase::Ready), "{:?}", session.refusal());
    assert!(joined);
    assert_eq!(*queries.lock().unwrap(), vec![selected]);
    assert!(relay.accepts() >= 1);
}
