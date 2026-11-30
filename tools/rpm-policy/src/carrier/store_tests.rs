use super::{Halt, Ledger};
use crate::carrier::machine::{transition, Outcome, PackageId, Request, Step};
use std::fs;

const SHA: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

#[test]
fn commit_is_durable_and_exclusive() {
    let tmp = tempfile::tempdir().unwrap();
    let store = tmp.path().join("alma-carrier");
    let (uid, gid) = ids();
    let mut ledger = Ledger::open(&store, uid, gid, false).unwrap();
    let record = sample();
    ledger.commit(&record, &mut Halt::new(None)).unwrap();
    drop(ledger);
    let again = Ledger::open(&store, uid, gid, false).unwrap();
    assert_eq!(again.record().unwrap(), &record);
    assert!(Ledger::open(&store, uid, gid, false).is_err());
}

#[test]
fn a_halt_does_not_publish_and_a_foreign_name_is_kept() {
    let tmp = tempfile::tempdir().unwrap();
    let store = tmp.path().join("alma-carrier");
    let (uid, gid) = ids();
    let mut ledger = Ledger::open(&store, uid, gid, false).unwrap();
    let record = sample();
    assert!(ledger.commit(&record, &mut Halt::new(Some(1))).is_err());
    assert!(!store.join("manifest.json").exists());
    assert!(ledger.commit(&record, &mut Halt::new(Some(2))).is_err());
    assert!(!store.join("manifest.json").exists());
    assert!(store.join(".next").is_file());
    ledger.commit(&record, &mut Halt::new(None)).unwrap();
    assert!(!store.join(".next").exists());
    assert!(!fs::read(store.join("manifest.json")).unwrap().is_empty());
    drop(ledger);

    fs::write(store.join("notes"), b"kept").unwrap();
    assert!(Ledger::open(&store, uid, gid, false).is_err());
    assert_eq!(fs::read(store.join("notes")).unwrap(), b"kept");
}

#[test]
fn a_bad_manifest_is_kept() {
    let tmp = tempfile::tempdir().unwrap();
    let store = tmp.path().join("alma-carrier");
    let (uid, gid) = ids();
    let mut ledger = Ledger::open(&store, uid, gid, false).unwrap();
    ledger.commit(&sample(), &mut Halt::new(None)).unwrap();
    drop(ledger);
    let path = store.join("manifest.json");
    let text = String::from_utf8(fs::read(&path).unwrap()).unwrap();
    let enabled = text.replace("\"services_enabled\":false", "\"services_enabled\":true");
    assert_ne!(enabled, text);
    fs::write(&path, &enabled).unwrap();
    assert!(Ledger::open(&store, uid, gid, false).is_err());
    assert_eq!(fs::read(&path).unwrap(), enabled.as_bytes());
    fs::write(&path, b"{").unwrap();
    assert!(Ledger::open(&store, uid, gid, false).is_err());
    assert_eq!(fs::read(&path).unwrap(), b"{");
}

#[test]
fn a_directory_named_next_is_not_removed() {
    let tmp = tempfile::tempdir().unwrap();
    let store = tmp.path().join("alma-carrier");
    let (uid, gid) = ids();
    let mut ledger = Ledger::open(&store, uid, gid, false).unwrap();
    fs::create_dir(store.join(".next")).unwrap();
    assert!(ledger.commit(&sample(), &mut Halt::new(None)).is_err());
    assert!(store.join(".next").is_dir());
    assert!(!store.join("manifest.json").exists());
}

fn sample() -> crate::carrier::machine::Record {
    let package = PackageId::new("aegis-client", 0, "0.3.50", "1.el9", "x86_64").unwrap();
    let request = Request {
        step: Step::Post,
        count: 1,
        package: &package,
        prior_deny: None,
        helper_sha256: SHA,
        lock_held: true,
    };
    match transition(None, &request).unwrap() {
        Outcome::Store(record) => record,
        Outcome::Keep(_) => panic!("first install must be stored"),
    }
}

fn ids() -> (u32, u32) {
    (unsafe { libc::geteuid() }, unsafe { libc::getegid() })
}
