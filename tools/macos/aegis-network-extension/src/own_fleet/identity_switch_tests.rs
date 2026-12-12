//! A server list is bound to one identity. After an invitation of another
//! server the previous identity's list must not stop the new one, and nothing
//! else about a list may become easier to accept.
use super::{
    exchange,
    provider::ProviderFleet,
    provider_tests::{install, Owner},
};
use crate::{
    app_group::CapturedAppGroupInputs,
    identity_import::{
        import_tree,
        tests::{gate, payload_of, snapshot, uid, TempContainer},
    },
    test_fixture::ReadyTree,
};
use serde_json::Value;
use std::{fs, net::SocketAddr, path::Path, time::Duration};

const FLEET: &str = "own-fleet";

fn address(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

fn now() -> u64 {
    aegis_core::secure_channel::registry::unix_now().unwrap()
}

/// Put the list of `from` beside the identity in `to`, as an identity change
/// that did not remove it leaves it.
fn leave_list(from: &ReadyTree, to: &Path) {
    let _ = fs::remove_dir_all(to.join(FLEET));
    fs::rename(from.root().join(FLEET), to.join(FLEET)).unwrap();
}

fn capture(root: &Path) -> std::io::Result<CapturedAppGroupInputs> {
    CapturedAppGroupInputs::capture_test_root(root)
}

/// The identity whose list `root`'s provider would use.
fn bound_to(root: &Path) -> Option<String> {
    capture(root)
        .unwrap()
        .fleet_state()
        .map(|state| state.binding.profile_sha256.clone())
}

fn request(operation: &str, owner: &Owner, document: &[u8]) -> (Vec<u8>, Value) {
    let binding = (operation == "install").then(|| owner.binding.clone());
    let bytes = exchange::request(operation, binding, document).unwrap();
    let value = exchange::decode(&bytes).unwrap();
    (bytes, value)
}

/// What the provider holds of one identity when it decides about a list.
struct Held {
    public: [Vec<u8>; 4],
    profile: String,
    ca: String,
}

impl Held {
    fn of(tree: &ReadyTree) -> Self {
        let public = capture(tree.root())
            .unwrap()
            .captured_public_payload()
            .unwrap();
        Self {
            ca: aegis_client::own_fleet::ca_digest(&public[3]).unwrap(),
            profile: tree.profile_sha256().into(),
            public,
        }
    }

    /// The provider's own decision, published in `root`.
    fn accept(&self, root: &Path, request: &Value, now: u64) -> Result<Value, &'static str> {
        let identity = (self.profile.as_str(), self.ca.as_str());
        exchange::accept(root, uid(), request, &self.public, identity, now)
    }
}

#[test]
fn the_previous_identitys_list_does_not_stop_the_new_server() {
    use crate::{
        bridge::{LeasedPacketBridge, PacketBridge},
        provider_session::SessionPhase,
        provider_session_body::{spawn_on_route, tests::saved},
        relay_socket::RelayInterface,
        test_relay::{AckReply, Behavior, RelayIdentity, TestRelay},
    };
    use std::sync::{mpsc, Arc, Mutex};
    let elsewhere = TestRelay::bind().local_addr().unwrap();
    let old = ReadyTree::for_fleet(elsewhere);
    install(&old, &[elsewhere], false);
    let listener = TestRelay::bind();
    let new = ReadyTree::for_fleet(listener.local_addr().unwrap());
    leave_list(&old, new.root());

    let mut claim = capture(new.root()).unwrap();
    assert!(claim.fleet_state().is_none());
    assert!(ProviderFleet::prepare(&mut claim).unwrap().is_none());
    let relay = TestRelay::spawn(
        listener,
        RelayIdentity::for_tree(&new),
        Behavior::AckThenClose {
            reply: AckReply::for_tree(&new),
            idle: Duration::from_secs(2),
        },
    );
    let asked = Arc::new(Mutex::new(Vec::new()));
    let seen = asked.clone();
    let route = Arc::new(move |peer| {
        seen.lock().unwrap().push(peer);
        Ok(RelayInterface::loopback_for_test())
    });
    let bridge = LeasedPacketBridge::new(PacketBridge::default(), Default::default());
    let (sender, receiver) = mpsc::channel();
    let mut session = spawn_on_route(
        saved(&new),
        claim,
        move |phase| {
            let _ = sender.send(phase);
        },
        bridge,
        route,
    )
    .unwrap();
    let phase = receiver.recv_timeout(Duration::from_secs(5)).ok();
    let joined = session.try_join(Duration::from_secs(4));
    assert_eq!(phase, Some(SessionPhase::Ready), "{:?}", session.refusal());
    assert!(joined);
    assert!(relay.accepts() >= 1);
    assert!(!asked.lock().unwrap().contains(&elsewhere));
}

#[test]
fn a_new_list_replaces_the_previous_identitys_list_on_both_sides() {
    let old = ReadyTree::for_fleet(address("192.0.2.99:443"));
    let new = ReadyTree::for_fleet(address("198.51.100.20:443"));
    let held = Held::of(&new);
    let host = TempContainer::new();
    let at = now();
    // The previous list is also expired: its window must not matter.
    let past = Owner::of(&old);
    let (_, expired) = request(
        "install",
        &past,
        &past.list(9, &[address("192.0.2.1:443")], at - 1000..at - 500),
    );
    let before = Held::of(&old);
    for root in [new.root(), host.path()] {
        before.accept(old.root(), &expired, at - 900).unwrap();
        leave_list(&old, root);
    }
    let mut inputs = capture(new.root()).unwrap();
    assert!(ProviderFleet::prepare(&mut inputs).unwrap().is_none());
    inputs.check_fleet_time(at).unwrap();
    assert!(inputs.remember_fleet("node-0", at).is_err());
    drop(inputs);
    // An update needs the identity's own list to follow.
    let owner = Owner::of(&new);
    let untouched = snapshot(new.root());
    let (_, update) = request(
        "update",
        &past,
        &past.list(10, &[address("192.0.2.1:443")], at - 1..at + 3600),
    );
    assert!(held.accept(new.root(), &update, at).is_err());
    assert_eq!(snapshot(new.root()), untouched);

    let servers = [address("198.51.100.21:443")];
    let (bytes, value) = request(
        "install",
        &owner,
        &owner.list(1, &servers, at - 1..at + 3600),
    );
    exchange::host_in(host.path(), uid(), &bytes, &value, |_| {
        held.accept(new.root(), &value, at)
    })
    .unwrap();
    assert_eq!(bound_to(new.root()).as_deref(), Some(new.profile_sha256()));
    let mut inputs = capture(new.root()).unwrap();
    let (fleet, _) = ProviderFleet::prepare(&mut inputs).unwrap().unwrap();
    assert_eq!(fleet.pins, servers);
    drop((fleet, inputs));
    for root in [new.root(), host.path()] {
        let files: Vec<_> = ["trust.json", "state.json"]
            .iter()
            .map(|name| fs::read_to_string(root.join(FLEET).join(name)).unwrap())
            .collect();
        assert!(files.iter().all(|text| text.contains(new.profile_sha256())));
        assert!(!files.iter().any(|text| text.contains(old.profile_sha256())));
        // Nothing of the replaced list stays under another name.
        assert!(!snapshot(root)
            .keys()
            .any(|path| path.to_string_lossy().contains("retired")));
    }

    // The new identity's list is now its own: no second first installation.
    let before = snapshot(new.root());
    let (_, again) = request(
        "install",
        &owner,
        &owner.list(2, &servers, at - 1..at + 3600),
    );
    assert_eq!(
        held.accept(new.root(), &again, at),
        Err("fleet_document_refused")
    );
    assert_eq!(snapshot(new.root()), before);
}

#[test]
fn one_owners_older_list_never_replaces_a_newer_one() {
    let old = ReadyTree::for_fleet(address("192.0.2.99:443"));
    let new = ReadyTree::for_fleet(address("198.51.100.20:443"));
    let servers = [address("192.0.2.1:443")];
    let at = now();
    let window = at - 1..at + 3600;
    let mut owner = Owner::of(&old);
    let (_, first) = request("install", &owner, &owner.list(5, &servers, window.clone()));
    Held::of(&old).accept(old.root(), &first, at).unwrap();
    let held = Held::of(&new);
    leave_list(&old, new.root());
    let before = snapshot(new.root());
    // The same owner's key and list, now for the new identity.
    owner.rebind(&new);
    let (_, older) = request("install", &owner, &owner.list(4, &servers, window.clone()));
    assert_eq!(
        held.accept(new.root(), &older, at),
        Err("fleet_document_refused")
    );
    assert_eq!(snapshot(new.root()), before);
    let (_, newer) = request("install", &owner, &owner.list(6, &servers, window));
    held.accept(new.root(), &newer, at).unwrap();
    assert_eq!(bound_to(new.root()).as_deref(), Some(new.profile_sha256()));
}

#[test]
fn the_current_identitys_list_keeps_every_refusal() {
    let tree = ReadyTree::for_fleet(address("192.0.2.99:443"));
    let (owner, other) = (Owner::of(&tree), Owner::of(&tree));
    let servers = [address("192.0.2.1:443")];
    let at = now() - 1000;
    let window = at - 1..at + 500;
    let held = Held::of(&tree);
    let list = |owner: &Owner, revision| owner.list(revision, &servers, window.clone());
    let (_, first) = request("install", &owner, &list(&owner, 5));
    held.accept(tree.root(), &first, at).unwrap();
    let before = snapshot(tree.root());
    for (name, operation, document) in [
        ("lower revision", "update", list(&owner, 4)),
        ("same revision, other list", "update", {
            owner.list(5, &[address("192.0.2.7:443")], window.clone())
        }),
        ("another key", "update", list(&other, 6)),
        ("rollback by installing again", "install", list(&owner, 4)),
    ] {
        let (_, value) = request(operation, &owner, &document);
        assert_eq!(
            held.accept(tree.root(), &value, at + 1),
            Err("fleet_document_refused"),
            "{name}"
        );
        assert_eq!(snapshot(tree.root()), before, "{name}");
    }
    // Same identity, another owner key: still not a list of somebody else.
    let (_, value) = request("install", &other, &list(&other, 1));
    assert!(held.accept(tree.root(), &value, at + 1).is_err());
    assert_eq!(snapshot(tree.root()), before);
    // The window ended 500 seconds ago: present, and refused.
    let mut inputs = capture(tree.root()).unwrap();
    assert!(inputs.fleet_state().is_some());
    assert!(ProviderFleet::prepare(&mut inputs).is_err());
}

#[test]
fn a_damaged_record_is_never_taken_for_another_identitys_list() {
    type Damage = fn(&Path);
    fn edit(path: &Path, change: impl FnOnce(String) -> String) {
        let text = fs::read_to_string(path).unwrap();
        let changed = change(text.clone());
        assert_ne!(text, changed);
        fs::write(path, changed).unwrap();
    }
    let damages: [(&str, Damage); 5] = [
        ("cut state", |dir| {
            edit(&dir.join("state.json"), |text| {
                text[..text.len() / 2].into()
            })
        }),
        ("no state", |dir| {
            fs::remove_file(dir.join("state.json")).unwrap()
        }),
        ("no trust", |dir| {
            fs::remove_file(dir.join("trust.json")).unwrap()
        }),
        ("trust names another bundle than the state", |dir| {
            edit(&dir.join("trust.json"), |text| {
                let mut value: Value = serde_json::from_str(&text).unwrap();
                value["profile_sha256"] = "ab".repeat(32).into();
                let binding: aegis_client::own_fleet::Binding =
                    serde_json::from_value(value).unwrap();
                serde_json::to_string(&binding).unwrap()
            })
        }),
        ("changed server in the signed list", |dir| {
            edit(&dir.join("state.json"), |text| {
                text.replace("192.0.2.1:443", "192.0.2.8:443")
            })
        }),
    ];
    let new = ReadyTree::for_fleet(address("198.51.100.20:443"));
    let (held, owner, at) = (Held::of(&new), Owner::of(&new), now());
    let window = at - 1..at + 3600;
    let document = owner.list(1, &[address("198.51.100.21:443")], window);
    let (_, value) = request("install", &owner, &document);
    let old = ReadyTree::for_fleet(address("192.0.2.99:443"));
    // The same damage to the new identity's own list and to a left one.
    for source in [&new, &old] {
        for (name, damage) in &damages {
            install(source, &[address("192.0.2.1:443")], false);
            if !std::ptr::eq(source, &new) {
                leave_list(source, new.root());
            }
            damage(&new.root().join(FLEET));
            let before = snapshot(new.root());
            assert!(capture(new.root()).is_err(), "{name}");
            assert!(held.accept(new.root(), &value, at).is_err(), "{name}");
            assert_eq!(snapshot(new.root()), before, "{name}");
            fs::remove_dir_all(new.root().join(FLEET)).unwrap();
        }
    }
}

#[test]
fn a_finished_identity_change_removes_the_list_and_an_unfinished_one_keeps_it() {
    let target = TempContainer::new();
    let gate = gate();
    let old = ReadyTree::for_fleet(address("192.0.2.99:443"));
    let new = ReadyTree::for_fleet(address("198.51.100.20:443"));
    import_tree(target.path(), uid(), gate, &payload_of(&old), |_| {}).unwrap();
    install(&old, &[address("192.0.2.1:443")], false);
    leave_list(&old, target.path());
    let before = snapshot(target.path());

    // Refused just before the commit: identity and list are untouched.
    let refused = import_tree(target.path(), uid(), gate, &payload_of(&new), |staging| {
        fs::remove_file(staging.join("identity/device.pem")).unwrap();
    });
    assert_eq!(refused.err(), Some("import_staging_tampered"));
    assert_eq!(snapshot(target.path()), before);
    assert_eq!(
        bound_to(target.path()).as_deref(),
        Some(old.profile_sha256())
    );

    // The same bundle again: its list and revision floor stay.
    import_tree(target.path(), uid(), gate, &payload_of(&old), |_| {}).unwrap();
    assert_eq!(
        bound_to(target.path()).as_deref(),
        Some(old.profile_sha256())
    );

    import_tree(target.path(), uid(), gate, &payload_of(&new), |_| {}).unwrap();
    assert_eq!(bound_to(target.path()), None);
    let left = snapshot(target.path());
    for name in ["trust.json", "state.json"] {
        assert!(!left.contains_key(&Path::new(FLEET).join(name)), "{name}");
    }
    assert!(!left
        .keys()
        .any(|path| path.to_string_lossy().contains("retired")));
}
