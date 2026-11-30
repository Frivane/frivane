use super::super::fsops::Dir;
use super::super::journal::STORE;
use super::{adopt_controller, sha256, Fault, Journal, Phase};

const BOOT: &str = "11111111-2222-3333-4444-555555555555";

#[test]
fn same_controller_does_not_rewrite_the_ledger() {
    let t = tempfile::tempdir().unwrap();
    let p = Dir::fixture(t.path()).unwrap();
    let mut j = Journal::create(&p, BOOT, b"old-controller", &mut Fault::default()).unwrap();
    let generation = j.record.generation;
    let stamp = j.record.helper.clone();
    adopt_controller(&mut j, b"old-controller", &mut Fault::default()).unwrap();
    assert_eq!(j.record.generation, generation);
    assert_eq!(j.record.helper, stamp);
    assert_eq!(j.dir.read("controller", 64).unwrap().0, b"old-controller");
}

#[test]
fn host_observed_controller_rotates_only_its_recorded_inode() {
    let t = tempfile::tempdir().unwrap();
    let p = Dir::fixture(t.path()).unwrap();
    let mut j = Journal::create(&p, BOOT, b"old-controller", &mut Fault::default()).unwrap();
    adopt_controller(&mut j, b"new-controller", &mut Fault::default()).unwrap();
    assert_eq!(j.record.phase, Phase::HostObserved);
    assert!(j.record.nonce.is_none());
    assert_eq!(j.record.helper.sha256, sha256(b"new-controller"));
    drop(j);
    let j = Journal::load(&p).unwrap();
    assert_eq!(j.dir.read("controller", 64).unwrap().0, b"new-controller");
    assert!(t.path().join(STORE).join("controller").is_file());
}

#[test]
fn rotation_stops_before_a_published_phase_or_empty_helper() {
    let t = tempfile::tempdir().unwrap();
    let p = Dir::fixture(t.path()).unwrap();
    let mut j = Journal::create(&p, BOOT, b"old-controller", &mut Fault::default()).unwrap();
    assert!(adopt_controller(&mut j, b"", &mut Fault::default()).is_err());
    j.record.phase = Phase::Building;
    assert!(adopt_controller(&mut j, b"new-controller", &mut Fault::default()).is_err());
    assert_eq!(j.dir.read("controller", 64).unwrap().0, b"old-controller");
}
