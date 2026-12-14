use super::test_support::owner;
use super::*;
use crate::own_fleet::{Manifest, Server, ServerRole, SCHEMA_V2};
use crate::owner_center::OwnerCenter;
use sha2::{Digest, Sha256};

const NOW: u64 = 1_800_000_000;

struct Ca {
    pem: String,
    pin: String,
}

fn ca(name: &str) -> Ca {
    let cert = rcgen::generate_simple_self_signed(vec![name.to_owned()]).unwrap();
    Ca {
        pem: cert.cert.pem(),
        pin: hex::encode(Sha256::digest(cert.cert.der().as_ref())),
    }
}

fn manifest(center: &OwnerCenter, revision: u64, ids: &[(&str, &Ca)]) -> Manifest {
    Manifest {
        schema: SCHEMA_V2.into(),
        fleet_id: center.group_id().as_str().into(),
        revision,
        issued_at_unix_secs: NOW - 60,
        expires_at_unix_secs: NOW + 3_600,
        home_exits: Vec::new(),
        servers: ids
            .iter()
            .enumerate()
            .map(|(n, (id, ca))| Server {
                id: (*id).into(),
                relay: format!("192.0.2.{}:443", n + 1).parse().unwrap(),
                enrollment: format!("192.0.2.{}:443", n + 1).parse().unwrap(),
                outer_server_name: format!("{id}.outer.test"),
                inner_server_name: format!("{id}.test"),
                enrollment_server_name: "enroll.test".into(),
                outer_ca_sha256: ca.pin.clone(),
                inner_ca_sha256: ca.pin.clone(),
                device_ca_sha256: "11".repeat(32),
                role: ServerRole::Direct,
                exit_country: None,
            })
            .collect(),
    }
}

fn setup() -> (OwnerCenter, tempfile::TempDir, Ca, Ca) {
    let center = owner();
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("ca")).unwrap();
    let (a, b) = (ca("a.test"), ca("b.test"));
    for ca in [&a, &b] {
        std::fs::write(
            dir.path()
                .join("ca")
                .join(format!("fleet-ca-{}.pem", ca.pin)),
            &ca.pem,
        )
        .unwrap();
    }
    (center, dir, a, b)
}

fn list(center: &OwnerCenter, dir: &tempfile::TempDir) -> ServerList {
    let (group, public, _) = center.record().unwrap().public().unwrap();
    ServerList::load(
        group,
        public,
        "a".into(),
        dir.path().join("ca"),
        dir.path().to_path_buf(),
        NOW,
    )
}

#[test]
fn neighbors_come_from_the_owner_signed_list_without_this_server() {
    let (center, dir, a, b) = setup();
    let servers = list(&center, &dir);
    assert!(servers.neighbors().is_empty());
    let bytes = sign_server_list(&center, manifest(&center, 1, &[("a", &a), ("b", &b)])).unwrap();
    assert_eq!(servers.accept(&bytes, NOW), Ok(true));
    assert_eq!(servers.accept(&bytes, NOW), Ok(false));
    let neighbors = servers.neighbors();
    assert_eq!(neighbors.len(), 1);
    assert_eq!(neighbors[0].id, "b");
    assert_eq!(neighbors[0].address, "192.0.2.2:443");
    // A restart keeps the accepted list.
    assert_eq!(list(&center, &dir).neighbors().len(), 1);
    assert_eq!(list(&center, &dir).revision(), Some(1));
}

#[test]
fn another_owner_a_lower_revision_and_a_wrong_ca_file_are_refused() {
    let (center, dir, a, b) = setup();
    let servers = list(&center, &dir);
    let first = sign_server_list(&center, manifest(&center, 2, &[("a", &a), ("b", &b)])).unwrap();
    servers.accept(&first, NOW).unwrap();
    // Another owner cannot sign for this group, and its own group is not ours.
    let other = owner();
    let mut foreign = manifest(&center, 3, &[("a", &a), ("b", &b)]);
    assert_eq!(sign_server_list(&other, foreign.clone()), Err(Error::Group));
    foreign.fleet_id = other.group_id().as_str().into();
    let foreign = sign_server_list(&other, foreign).unwrap();
    assert_eq!(servers.accept(&foreign, NOW), Err(Error::Signature));
    // No rollback.
    let older = sign_server_list(&center, manifest(&center, 1, &[("a", &a), ("b", &b)])).unwrap();
    assert!(servers.accept(&older, NOW).is_err());
    // A pin without its CA file: refused, the accepted list stays.
    let c = ca("c.test");
    let unknown = sign_server_list(&center, manifest(&center, 4, &[("a", &a), ("c", &c)])).unwrap();
    assert_eq!(servers.accept(&unknown, NOW), Err(Error::NeighborCa));
    assert_eq!(servers.revision(), Some(2));
    assert_eq!(servers.neighbors()[0].id, "b");
    // A file under the right name with another certificate is refused too.
    std::fs::write(
        dir.path()
            .join("ca")
            .join(format!("fleet-ca-{}.pem", c.pin)),
        &b.pem,
    )
    .unwrap();
    assert_eq!(servers.accept(&unknown, NOW), Err(Error::NeighborCa));
}

#[test]
fn an_expired_stored_list_gives_no_neighbors() {
    let (center, dir, a, b) = setup();
    let bytes = sign_server_list(&center, manifest(&center, 1, &[("a", &a), ("b", &b)])).unwrap();
    list(&center, &dir).accept(&bytes, NOW).unwrap();
    let (group, public, _) = center.record().unwrap().public().unwrap();
    let later = ServerList::load(
        group,
        public,
        "a".into(),
        dir.path().join("ca"),
        dir.path().to_path_buf(),
        NOW + 7_200,
    );
    assert!(later.neighbors().is_empty());
}

/// Review r2 SC-4: a list that cannot be saved is a store error (the runtime
/// keeps the incoming file for the next try) and is not adopted in memory.
#[test]
fn a_server_list_that_cannot_be_saved_is_a_store_error_and_not_adopted() {
    let (center, dir, a, b) = setup();
    let servers = list(&center, &dir);
    let taken = dir.path().join("server-list.checkpoint.json");
    std::fs::create_dir(&taken).unwrap();
    std::fs::write(taken.join("keep"), b"x").unwrap();
    let bytes = sign_server_list(&center, manifest(&center, 1, &[("a", &a), ("b", &b)])).unwrap();
    assert!(matches!(
        servers.accept(&bytes, NOW),
        Err(crate::group_devices::Error::Store(_))
    ));
    assert_eq!(servers.revision(), None);
    assert!(servers.neighbors().is_empty());
    std::fs::remove_dir_all(&taken).unwrap();
    assert_eq!(servers.accept(&bytes, NOW), Ok(true));
    assert_eq!(list(&center, &dir).revision(), Some(1));
}
