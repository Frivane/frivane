//! Review SC-3: a signed revision is reserved before it leaves the owner's
//! machine, and is never signed a second time.
use super::*;
use std::os::unix::fs::PermissionsExt;

fn directory() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

#[test]
fn group_issued_refuses_a_revision_signed_before() {
    let dir = directory();
    let mut issued = Issued::lock(dir.path(), "g1").unwrap();
    assert_eq!(issued.latest(), (0, 0));
    issued.reserve(1, 1, &[]).unwrap();
    issued.saved().unwrap();
    issued.reserve(2, 2, &[]).unwrap();
    issued.saved().unwrap();
    // A rerun from the revision-1 lists would sign 2 again.
    let error = issued.reserve(2, 2, &[]).unwrap_err().to_string();
    assert!(error.contains("already signed"), "{error}");
    assert!(issued.reserve(3, 2, &[]).is_err(), "each list must move up");
    drop(issued);
    // The reservation is on disk: a later command sees it.
    let mut again = Issued::lock(dir.path(), "g1").unwrap();
    assert_eq!(again.latest(), (2, 2));
    assert!(again.reserve(2, 2, &[]).is_err());
    again.reserve(3, 3, &[]).unwrap();
}

#[test]
fn group_issued_lets_one_command_run_per_group() {
    let dir = directory();
    let first = Issued::lock(dir.path(), "g1").unwrap();
    let error = Issued::lock(dir.path(), "g1").err().unwrap().to_string();
    assert!(error.contains("another group command"), "{error}");
    // Another group is independent.
    let _other = Issued::lock(dir.path(), "g2").unwrap();
    drop(first);
    Issued::lock(dir.path(), "g1").unwrap();
}

#[test]
fn group_issued_refuses_a_strange_group_id() {
    let dir = directory();
    assert!(Issued::lock(dir.path(), "../x").is_err());
    assert!(Issued::lock(dir.path(), "").is_err());
}

fn plan(tag: &str) -> crate::group_install::ListFiles {
    crate::group_install::ListFiles {
        server_list: format!("server list {tag}").into_bytes(),
        device_list: format!("device list {tag}").into_bytes(),
        ca_files: vec![(format!("fleet-ca-{}.pem", "a".repeat(64)), "pem".into())],
    }
}

/// Review r2 N-2: a revision reserved but never saved to `--out` keeps its
/// signed bytes; `recover` writes them out and the group goes on from there,
/// while the revision is still never signed a second time.
#[test]
fn group_issued_keeps_the_plan_when_saving_out_fails() {
    let dir = directory();
    let out = dir.path().join("out");
    std::fs::create_dir(&out).unwrap();
    // `ca` is taken by a file: saving the lists fails half way.
    std::fs::write(out.join("ca"), b"taken").unwrap();
    let files = plan("1");
    let mut issued = Issued::lock(dir.path(), "g1").unwrap();
    issued.reserve(1, 1, &files.out_files()).unwrap();
    assert!(files.save(&out).is_err());
    drop(issued);

    let mut again = Issued::lock(dir.path(), "g1").unwrap();
    let error = again.check_saved("g1").unwrap_err().to_string();
    assert!(error.contains("group recover --group g1"), "{error}");
    assert!(
        again.reserve(2, 2, &[]).is_err(),
        "no new signing before recover"
    );
    let recovered = dir.path().join("recovered");
    let names = again.recover(&recovered).unwrap();
    assert!(names.contains(&"server-list.json".to_string()), "{names:?}");
    let back = crate::group_install::ListFiles::load(&recovered).unwrap();
    assert_eq!(back.server_list, files.server_list);
    assert_eq!(back.device_list, files.device_list);
    assert_eq!(back.ca_files, files.ca_files);
    again.check_saved("g1").unwrap();
    assert!(again.recover(&dir.path().join("twice")).is_err());
    assert!(
        again.reserve(1, 1, &[]).is_err(),
        "revision 1 stays signed once"
    );
    drop(again);
    let mut later = Issued::lock(dir.path(), "g1").unwrap();
    later.check_saved("g1").unwrap();
    later.reserve(2, 2, &plan("2").out_files()).unwrap();
    later.saved().unwrap();
    later.check_saved("g1").unwrap();
}

#[test]
fn group_issued_refuses_plan_names_outside_out() {
    let dir = directory();
    let mut issued = Issued::lock(dir.path(), "g1").unwrap();
    for name in ["../x", "ca/../../x", ".hidden", "a/b/c", ""] {
        assert!(
            issued
                .reserve(1, 1, &[(name.into(), b"x".to_vec())])
                .is_err(),
            "{name}"
        );
    }
    assert_eq!(issued.latest(), (0, 0));
}

/// Review r3 R3-1: r2 removed `b`, r3 added `c`. A resumed removal from the
/// r2 `--out` would get its lists confirmed by `a` (it holds r3) and wipe `c`,
/// a member of r3. Only the latest signed revision can be resumed.
#[test]
fn group_resume_refuses_lists_older_than_the_latest_signed() {
    let dir = directory();
    let mut issued = Issued::lock(dir.path(), "g1").unwrap();
    for n in 1..=3 {
        issued.reserve(n, n, &[]).unwrap();
        issued.saved().unwrap();
    }
    let error = issued.check_resume("g1", (2, 2)).unwrap_err().to_string();
    assert!(error.contains("latest signed lists (3/3)"), "{error}");
    assert!(error.contains("--from holds 2/2"), "{error}");
    assert!(issued.check_resume("g1", (3, 2)).is_err());
    issued.check_resume("g1", (3, 3)).unwrap();
    // A plan waiting for `group recover` is finished from there first.
    issued.reserve(4, 4, &plan("r4").out_files()).unwrap();
    assert!(issued.pending());
    let error = issued.check_resume("g1", (4, 4)).unwrap_err().to_string();
    assert!(error.contains("group recover"), "{error}");
}

/// Review r3 R3-4: while the plan waits, the retry goes through `recover`.
#[test]
fn group_retry_hint_goes_through_recover_while_the_plan_waits() {
    let (d, h, o) = (Path::new("/k"), Path::new("/h.json"), Path::new("/out1"));
    let plain = retry_distribute_hint(d, "g1", h, o, &["s2"], false);
    assert!(
        plain.ends_with("distribute --group g1 --hosts /h.json --from /out1 --only s2"),
        "{plain}"
    );
    let waits = retry_distribute_hint(d, "g1", h, o, &["s2"], true);
    assert!(
        waits.contains("recover --group g1 --out <new dir>"),
        "{waits}"
    );
    assert!(waits.contains("--from <new dir> --only s2"), "{waits}");
    assert!(!waits.contains("/out1"), "{waits}");
}
