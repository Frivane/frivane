use super::*;
use aegis_core::own_fleet::{Manifest, Server, ServerRole, SignedManifest, SCHEMA};

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn server(id: &str, relay: &str, enrollment: &str, role: ServerRole) -> Server {
    Server {
        id: id.into(),
        relay: relay.parse().unwrap(),
        enrollment: enrollment.parse().unwrap(),
        outer_server_name: "exit.example.invalid".into(),
        inner_server_name: "inner.example.invalid".into(),
        enrollment_server_name: "enroll.example.invalid".into(),
        outer_ca_sha256: "ef".repeat(32),
        inner_ca_sha256: "ef".repeat(32),
        device_ca_sha256: "cd".repeat(32),
        role,
        exit_country: None,
    }
}

/// An exit and a first hop whose relay and enrollment inputs differ.
/// The signature is not checked by the reader, so it is a placeholder.
fn list(first_hop: &str) -> Vec<u8> {
    let hop = ServerRole::FirstHop {
        next_server_id: "exit".into(),
    };
    serde_json::to_vec(&SignedManifest {
        manifest: Manifest {
            schema: SCHEMA.into(),
            fleet_id: "ab".repeat(32),
            revision: 1,
            issued_at_unix_secs: 1,
            expires_at_unix_secs: 2,
            servers: vec![
                server(
                    "entry",
                    &format!("{first_hop}:443"),
                    "198.51.100.8:8443",
                    hop,
                ),
                server(
                    "exit",
                    "203.0.113.1:443",
                    "203.0.113.1:8443",
                    ServerRole::Direct,
                ),
            ],
            home_exits: vec![],
        },
        signature: "00".repeat(64),
    })
    .unwrap()
}

fn write(path: &Path, bytes: &[u8]) {
    let _ = std::fs::remove_file(path);
    aegis_core::secret_file::write_private_new(path, bytes).unwrap();
}

#[test]
fn configured_addresses_match_exactly_and_in_mapped_form() {
    let peers = FirstHopPeers::load(&[ip("198.51.100.7"), ip("2001:db8::7")], None).unwrap();
    for same in ["198.51.100.7", "::ffff:198.51.100.7", "2001:db8::7"] {
        assert!(peers.contains(ip(same)), "{same}");
    }
    // The neighbour in the same /64 is an ordinary client.
    for other in ["198.51.100.8", "2001:db8::8"] {
        assert!(!peers.contains(ip(other)), "{other}");
        assert_eq!(peers.source_of(ip(other)), Source::of(ip(other)));
    }
    assert_eq!(
        peers.source_of(ip("::ffff:198.51.100.7")),
        Source::FirstHop(ip("198.51.100.7"))
    );
    assert!(!FirstHopPeers::default().contains(ip("198.51.100.7")));
}

#[test]
fn configuration_rejects_addresses_that_name_no_host() {
    for bad in [
        "0.0.0.0",
        "::",
        "::ffff:0.0.0.0",
        "224.0.0.1",
        "ff02::1",
        "255.255.255.255",
    ] {
        assert!(validate(&[ip(bad)]).is_err(), "{bad}");
    }
    let many: Vec<IpAddr> = (0..33).map(|last| [198, 51, 100, last].into()).collect();
    assert!(validate(&many).is_err());
    assert!(validate(&many[..32]).is_ok());
}

#[test]
fn published_list_names_only_first_hops_and_follows_its_updates() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(LIST);
    let peers = FirstHopPeers::load(&[], Some(&dir.path().join("device-ca.pem"))).unwrap();
    assert!(!peers.contains(ip("198.51.100.7")), "no list, no first hop");

    write(&path, &list("198.51.100.7"));
    peers.refresh();
    assert!(peers.contains(ip("198.51.100.7")));
    assert!(peers.contains(ip("198.51.100.8")), "enrollment input");
    assert!(!peers.contains(ip("203.0.113.1")), "the exit is no hop");

    // Clones share one view, as the listeners of one relay do.
    let clone = peers.clone();
    write(&path, &list("198.51.100.9"));
    peers.refresh();
    assert!(clone.contains(ip("198.51.100.9")));
    assert!(!clone.contains(ip("198.51.100.7")));

    // Damage keeps the last good addresses; removal withdraws them.
    write(&path, b"not a fleet list");
    peers.refresh();
    assert!(peers.contains(ip("198.51.100.9")));
    std::fs::remove_file(&path).unwrap();
    peers.refresh();
    assert!(!peers.contains(ip("198.51.100.9")));
}

#[cfg(unix)]
#[test]
fn a_list_that_others_may_write_is_not_used() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(LIST);
    write(&path, &list("198.51.100.7"));
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
    let peers = FirstHopPeers::load(&[], Some(&dir.path().join("device-ca.pem"))).unwrap();
    assert!(!peers.contains(ip("198.51.100.7")));
}
