//! The client must outlast every bounded step it started on the server.

use super::*;

fn tuple_len(name: &str) -> u64 {
    let start = INSTALLER_SOURCE
        .find(&format!("\n{name} = ("))
        .unwrap_or_else(|| panic!("{name} is gone"));
    let body = &INSTALLER_SOURCE[start..];
    let body = &body[..body.find("\n)").unwrap()];
    body.matches("\n    \"").count() as u64
}

#[test]
fn the_removal_limit_covers_every_bounded_installer_step() {
    let units = tuple_len("UNIT_NAMES") + tuple_len("RUST_LIFECYCLE_UNITS");
    assert_eq!(units, 6);
    // `systemctl disable --now` of each unit, reload, reset-failed, boot file.
    let stop = units * 30 + 3 * 20;
    // Each backend undo: the filter unit and its reload, two nft tables, four
    // calls for each of iptables and ip6tables. The first may reload UFW.
    let undo = 2 * 30 + 2 * 20 + 2 * 4 * 20;
    let accounts = 2 * 20 + 20 + 10;
    let reload: u64 = INSTALLER_SOURCE
        .split("\nUFW_RELOAD_TIMEOUT = ")
        .nth(1)
        .and_then(|rest| rest.lines().next())
        .unwrap()
        .parse()
        .unwrap();
    assert!(reload >= 60);
    assert!(OWN_SERVER_REMOVE_SECONDS >= stop + 2 * undo + reload + accounts);
}

#[test]
fn the_facts_limit_covers_every_bounded_probe() {
    let preflight = &INSTALLER_SOURCE[INSTALLER_SOURCE.find("\ndef preflight(").unwrap()..];
    let preflight = &preflight[..preflight.find("\ndef profile_digest").unwrap()];
    for probe in ["ufw_status()", "existing_record()", "sudo_mode("] {
        assert!(preflight.contains(probe), "{probe}");
    }
    const { assert!(OWN_SERVER_FACTS_SECONDS >= 20 + 20 + 15 + 30) };
}

#[test]
fn every_rollback_gets_the_whole_rollback_budget() {
    let source = include_str!("install.rs");
    let calls: Vec<&str> = source.split("&[\"rollback\".into()]").skip(1).collect();
    assert_eq!(calls.len(), 2);
    for call in calls {
        let limit = &call[..call.find(".await").unwrap()];
        assert!(limit.contains("OWN_SERVER_COMMIT_SECONDS"), "{limit}");
    }
}
