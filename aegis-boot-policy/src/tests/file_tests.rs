use super::*;
use std::fs;
use std::os::unix::fs::symlink;
use std::os::unix::fs::PermissionsExt;

std::thread_local! {
    static AFTER_READ: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = std::cell::RefCell::new(None);
}

pub(super) fn after_read() {
    AFTER_READ.with(|slot| {
        if let Some(action) = slot.borrow_mut().take() {
            action();
        }
    });
}

#[test]
fn file_and_directory_owner_and_group_must_match_independently() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("record");
    fs::write(&path, b"record").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let meta = fs::metadata(&path).unwrap();
    let parent = fs::metadata(directory.path()).unwrap();
    for (uid, gid) in [(meta.uid() + 1, meta.gid()), (meta.uid(), meta.gid() + 1)] {
        let root = Root {
            root: File::open(directory.path()).unwrap(),
            uid,
            gid,
        };
        assert!(root.trusted(&meta, false).is_err());
        assert!(root.trusted(&parent, true).is_err());
    }
}

#[test]
fn only_a_regular_file_with_the_exact_mode_is_trusted() {
    use std::os::unix::ffi::OsStrExt;
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("pipe");
    let name = CString::new(path.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o755)).unwrap();
    let root = Root::fixture(directory.path());
    assert!(root.trusted(&fs::metadata(&path).unwrap(), false).is_err());
    assert!(root.open("/pipe").is_err());
}

#[test]
fn named_read_is_bounded_and_path_cannot_escape_the_root() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("record");
    fs::write(&path, b"record").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let root = Root::fixture(directory.path());
    assert_eq!(root.read("/record", 6).unwrap(), b"record");
    assert!(root.read("/record", 5).is_err());
    for path in ["/../record", "/./record", "//record", "record", "/record/"] {
        assert!(root.open(path).is_err(), "{path}");
    }
}

#[test]
fn replacing_a_parent_during_a_read_cannot_rebind_the_result() {
    let directory = tempfile::tempdir().unwrap();
    let parent = directory.path().join("sub");
    fs::create_dir(&parent).unwrap();
    let record = parent.join("record");
    fs::write(&record, b"original").unwrap();
    fs::set_permissions(&record, fs::Permissions::from_mode(0o600)).unwrap();
    let root = Root::fixture(directory.path());
    let moved = directory.path().join("sub-old");
    AFTER_READ.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(move || {
            fs::rename(&parent, &moved).unwrap();
            symlink("sub-old", parent).unwrap();
        }));
    });
    assert!(root.read("/sub/record", 64).is_err());
}

#[test]
fn directory_names_omit_dot_entries_and_stay_ordered() {
    let directory = tempfile::tempdir().unwrap();
    let boot = directory.path().join("boot");
    fs::create_dir(&boot).unwrap();
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&boot, fs::Permissions::from_mode(0o755)).unwrap();
    for name in ["zeta", "alpha"] {
        let path = boot.join(name);
        fs::write(&path, b"x").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    }
    let root = Root::fixture(directory.path());
    assert_eq!(root.names("/boot").unwrap(), ["alpha", "zeta"]);
}
