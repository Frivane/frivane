//! Review SC-4: removed hosts are wiped only after every remaining host took
//! the new lists.
use super::*;
use crate::group_install::{Expect, ListFiles};

fn host(id: &str) -> HostSpec {
    serde_json::from_value(serde_json::json!({
        "server_id": id, "host": "127.0.0.1", "port": 1, "user": "root",
        "identity_file": "/nonexistent/key", "fingerprint": "SHA256:abc",
        "listen": "127.0.0.1:24434", "outer_name": "a.example", "inner_name": "a.group"
    }))
    .unwrap()
}

#[tokio::test]
async fn group_removed_hosts_stay_until_every_remaining_host_took_the_lists() {
    let hosts = vec![host("a"), host("b")];
    let files = ListFiles {
        server_list: b"{}".to_vec(),
        device_list: b"{}".to_vec(),
        ca_files: Vec::new(),
    };
    let expect = Expect {
        server_list: 2,
        device_list: 2,
    };
    let changes = deliver_removal(
        &hosts,
        &files,
        expect,
        &["b".to_owned()],
        "group-1",
        Lang::En,
    )
    .await;
    assert_eq!(changes.len(), 2);
    assert_eq!(changes[0].server_id, "a");
    assert_eq!(changes[0].state, "failed");
    // `b` is not touched: no wipe was attempted.
    assert_eq!(changes[1].server_id, "b");
    assert_eq!(changes[1].state, "kept", "{:?}", changes[1].detail);
}

#[test]
fn group_listed_ids_reads_the_manifest() {
    let list = br#"{"manifest": {"servers": [{"id": "a"}, {"id": "b"}]}}"#;
    assert_eq!(listed_ids(list).unwrap(), vec!["a", "b"]);
    assert!(listed_ids(b"{}").is_err());
}

/// Review r2 SC-4: the remaining member `a` is not in the hosts file; nothing
/// proves it took the lists, so `b` is not wiped.
#[tokio::test]
async fn group_removal_needs_every_remaining_member_in_the_hosts_file() {
    let files = ListFiles {
        server_list: br#"{"manifest":{"servers":[{"id":"a"}]}}"#.to_vec(),
        device_list: b"{}".to_vec(),
        ca_files: Vec::new(),
    };
    let expect = Expect {
        server_list: 2,
        device_list: 2,
    };
    let changes = deliver_removal(
        &[host("b")],
        &files,
        expect,
        &["b".to_owned()],
        "group-1",
        Lang::En,
    )
    .await;
    let state = |id: &str| changes.iter().find(|c| c.server_id == id).map(|c| c.state);
    assert_eq!(state("a"), Some("missing"), "{changes:?}");
    assert_eq!(state("b"), Some("kept"), "{changes:?}");
}

#[test]
fn group_missing_members_names_servers_left_out_of_the_hosts_file() {
    let list = br#"{"manifest": {"servers": [{"id": "a"}, {"id": "b"}, {"id": "c"}]}}"#;
    assert_eq!(missing_members(list, &[host("b")]).unwrap(), vec!["a", "c"]);
    assert!(missing_members(list, &[host("a"), host("b"), host("c")])
        .unwrap()
        .is_empty());
}
