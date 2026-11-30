use super::*;
use std::os::unix::fs::symlink;

#[test]
fn exact_inode_and_digest_are_required_for_removal() {
    let t = tempfile::tempdir().unwrap();
    let d = Dir::fixture(t.path()).unwrap();
    let mut f = Fault::default();
    let id = d.create("owned", b"same", 0o600, &mut f).unwrap();
    fs::rename(t.path().join("owned"), t.path().join("kept")).unwrap();
    fs::write(t.path().join("owned"), b"same").unwrap();
    assert!(d.remove("owned", &id, &mut f).is_err());
    assert!(t.path().join("owned").is_file());
}

#[test]
fn publish_never_overwrites_a_foreign_collision() {
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    let a = Dir::fixture(a.path()).unwrap();
    let b = Dir::fixture(b.path()).unwrap();
    let mut f = Fault::default();
    let id = a.create("new", b"candidate", 0o600, &mut f).unwrap();
    b.create("entry", b"foreign", 0o600, &mut f).unwrap();
    assert!(a.rename_to("new", &b, "entry", &id, &mut f).is_err());
    assert_eq!(b.read("entry", 30).unwrap().0, b"foreign");
    assert_eq!(a.read("new", 30).unwrap().0, b"candidate");
}

#[test]
fn symlink_names_and_renamed_directory_are_refused() {
    let t = tempfile::tempdir().unwrap();
    let p = t.path().join("private");
    fs::create_dir(&p).unwrap();
    let d = Dir::fixture(&p).unwrap();
    symlink("/etc/passwd", p.join("foreign")).unwrap();
    assert!(d.read("foreign", 4096).is_err());
    fs::rename(&p, t.path().join("moved")).unwrap();
    fs::create_dir(&p).unwrap();
    assert!(d.create("new", b"x", 0o600, &mut Fault::default()).is_err());
    assert!(!p.join("new").exists());
}
