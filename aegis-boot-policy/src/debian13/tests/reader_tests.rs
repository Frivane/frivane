use super::*;
use std::cell::RefCell;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};

thread_local! { static HOOK: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) }; }
pub(super) fn after_read() {
    if let Some(hook) = HOOK.with(|cell| cell.borrow_mut().take()) {
        hook();
    }
}

fn fixture() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join("a")).unwrap();
    fs::write(root.path().join("a/file"), b"source").unwrap();
    fs::set_permissions(
        root.path().join("a/file"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    root
}

#[test]
fn trusted_file_and_complete_absence_stay_bound() {
    let root = fixture();
    let mut reader = Reader::fixture(root.path());
    assert_eq!(reader.read("/a/file", 6, 0o644).unwrap(), b"source");
    assert!(reader.absent("/a/missing/child").unwrap());
    assert!(!reader.absent("/a/file").unwrap());
    assert_eq!(reader.names("/a").unwrap().unwrap(), ["file"]);
    reader.revalidate().unwrap();
}

#[test]
fn leaf_and_ancestor_aliases_including_dangling_are_rejected() {
    for path in ["a/file", "a"] {
        let root = fixture();
        let target = root.path().join(path);
        if path == "a" {
            fs::rename(&target, root.path().join("saved")).unwrap();
        } else {
            fs::remove_file(&target).unwrap();
        }
        symlink("missing", &target).unwrap();
        assert!(Reader::fixture(root.path())
            .read("/a/file", 64, 0o644)
            .is_err());
    }
    let root = fixture();
    symlink("missing", root.path().join("dangling")).unwrap();
    assert!(!Reader::fixture(root.path()).absent("/dangling").unwrap());
}

#[test]
fn modes_hardlinks_bounds_and_special_files_are_rejected() {
    let root = fixture();
    for mode in [0o600, 0o664, 0o6755] {
        fs::set_permissions(root.path().join("a/file"), fs::Permissions::from_mode(mode)).unwrap();
        assert!(Reader::fixture(root.path())
            .read("/a/file", 64, 0o644)
            .is_err());
    }
    fs::set_permissions(
        root.path().join("a/file"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    assert!(Reader::fixture(root.path())
        .read("/a/file", 5, 0o644)
        .is_err());
    fs::hard_link(root.path().join("a/file"), root.path().join("a/other")).unwrap();
    assert!(Reader::fixture(root.path())
        .read("/a/file", 64, 0o644)
        .is_err());
    let fifo =
        std::ffi::CString::new(root.path().join("fifo").as_os_str().as_encoded_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    assert!(Reader::fixture(root.path())
        .read("/fifo", 64, 0o600)
        .is_err());
}

#[test]
fn publisher_hardlinks_require_the_complete_exact_group() {
    let root = fixture();
    fs::hard_link(root.path().join("a/file"), root.path().join("a/other")).unwrap();
    let group = vec!["/a/file".into(), "/a/other".into()];
    assert_eq!(
        Reader::fixture(root.path())
            .read_group(&group, "/a/file", 6, 0o644)
            .unwrap(),
        b"source"
    );
    assert!(Reader::fixture(root.path())
        .read_group(&group[..1], "/a/file", 6, 0o644)
        .is_err());
    fs::hard_link(root.path().join("a/file"), root.path().join("external")).unwrap();
    assert!(Reader::fixture(root.path())
        .read_group(&group, "/a/file", 6, 0o644)
        .is_err());
}

#[test]
fn paths_and_writable_parents_have_no_fallback() {
    let root = fixture();
    for path in [
        "a/file",
        "/a/../a/file",
        "/a//file",
        "/a/./file",
        "/a/file/",
        "/a/fi\0le",
    ] {
        assert!(Reader::fixture(root.path()).read(path, 64, 0o644).is_err());
    }
    fs::set_permissions(root.path().join("a"), fs::Permissions::from_mode(0o777)).unwrap();
    assert!(Reader::fixture(root.path())
        .read("/a/file", 64, 0o644)
        .is_err());
}

#[test]
fn mutation_between_read_and_rebind_is_refused() {
    for replacement in [false, true] {
        let root = fixture();
        let path = root.path().join("a/file");
        HOOK.with(|cell| {
            *cell.borrow_mut() = Some(Box::new(move || {
                if replacement {
                    fs::remove_file(&path).unwrap();
                }
                fs::write(path, b"forged").unwrap();
            }))
        });
        assert!(Reader::fixture(root.path())
            .read("/a/file", 6, 0o644)
            .is_err());
    }
}

#[test]
fn saved_ancestor_leaf_alias_and_absence_are_revalidated() {
    for change in 0..4 {
        let root = fixture();
        symlink("file", root.path().join("a/alias")).unwrap();
        let mut reader = Reader::fixture(root.path());
        reader.read("/a/file", 6, 0o644).unwrap();
        reader.link("/a/alias", b"file").unwrap();
        assert!(reader.absent("/a/missing").unwrap());
        match change {
            0 => {
                fs::rename(root.path().join("a"), root.path().join("saved")).unwrap();
                fs::create_dir(root.path().join("a")).unwrap();
            }
            1 => fs::write(root.path().join("a/file"), b"forged").unwrap(),
            2 => {
                fs::remove_file(root.path().join("a/alias")).unwrap();
                symlink("missing", root.path().join("a/alias")).unwrap();
            }
            _ => fs::write(root.path().join("a/missing"), b"new").unwrap(),
        }
        assert!(reader.revalidate().is_err());
    }
}

thread_local! { static DIGESTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }
pub(super) fn count_digest() {
    DIGESTS.with(|count| count.set(count.get() + 1));
}

#[test]
fn batch_reads_hash_linearly_and_final_boundary_rehashes_every_leaf() {
    let root = fixture();
    for index in 0..32 {
        fs::write(root.path().join(format!("a/file{index}")), b"source").unwrap();
    }
    let mut reader = Reader::fixture(root.path());
    DIGESTS.with(|count| count.set(0));
    for index in 0..32 {
        reader.read(&format!("/a/file{index}"), 6, 0o644).unwrap();
    }
    assert_eq!(DIGESTS.with(|count| count.get()), 32);
    reader.revalidate().unwrap();
    assert_eq!(DIGESTS.with(|count| count.get()), 64);
    fs::write(root.path().join("a/file0"), b"forged").unwrap();
    assert!(reader.revalidate().is_err());
}

#[test]
fn complete_listing_changes_are_still_refused_at_boundary() {
    let root = fixture();
    let mut reader = Reader::fixture(root.path());
    reader.names("/a").unwrap();
    fs::write(root.path().join("a/extra"), b"extra").unwrap();
    assert!(reader.revalidate().is_err());
}

#[test]
fn system_descriptor_budget_covers_the_full_retained_set_and_temporaries() {
    let expected = (DESCRIPTORS + 128) as libc::rlim_t;
    assert_eq!(required_limit(1024, 65536, DESCRIPTORS).unwrap(), expected);
    assert_eq!(required_limit(65536, 65536, DESCRIPTORS).unwrap(), 65536);
    assert_eq!(
        required_limit(1024, 1024, DESCRIPTORS).unwrap_err().code,
        "reader_descriptor_limit"
    );
}

#[test]
fn late_gate_budget_fits_initramfs_without_raising_its_hard_limit() {
    assert_eq!(required_limit(1024, 4096, 2048).unwrap(), 2176);
    assert_eq!(
        required_limit(1024, 2048, 2048).unwrap_err().code,
        "reader_descriptor_limit"
    );
    let root = fixture();
    let mut reader = Reader::fixture(root.path());
    reader.descriptors = 3;
    reader.read("/a/file", 6, 0o644).unwrap();
    assert_eq!(
        reader.read("/a/file", 6, 0o644).unwrap_err().code,
        "reader_descriptor_bound"
    );
    fs::write(root.path().join("a/file"), b"forged").unwrap();
    assert!(reader.revalidate().is_err());
}

#[test]
fn ancestor_proofs_cannot_overrun_a_small_boot_budget() {
    let root = fixture();
    let mut reader = Reader::fixture(root.path());
    reader.descriptors = 2;
    assert_eq!(
        reader.read("/a/file", 6, 0o644).unwrap_err().code,
        "reader_descriptor_bound"
    );
    assert_eq!(reader.retained(), 2);
}

#[test]
fn only_the_volatile_ancestor_may_get_other_entries() {
    let root = fixture();
    let at = |path: &str| root.path().join(path);
    let reader = || {
        for directory in ["run/own", "etc/own"] {
            fs::create_dir_all(at(directory)).unwrap();
            fs::write(at(directory).join("leaf"), b"bound").unwrap();
            fs::set_permissions(
                at(directory).join("leaf"),
                fs::Permissions::from_mode(0o644),
            )
            .unwrap();
        }
        let mut reader = Reader::fixture(root.path());
        for path in ["/run/own/leaf", "/etc/own/leaf"] {
            reader.read(path, 64, 0o644).unwrap();
        }
        assert!(reader.absent("/run/missing").unwrap());
        reader
    };
    // A service of this boot writes and removes its own state.
    let mut volatile = reader();
    fs::write(at("run/qga.state"), b"1").unwrap();
    fs::create_dir(at("run/session")).unwrap();
    volatile.revalidate().unwrap();
    volatile.read("/run/own/leaf", 64, 0o644).unwrap();
    fs::remove_file(at("run/qga.state")).unwrap();
    volatile.revalidate().unwrap();
    // What was read or found absent below it stays bound.
    fs::write(at("run/missing"), b"").unwrap();
    assert_eq!(
        volatile.revalidate().unwrap_err().code,
        "reader_absence_changed"
    );
    fs::remove_file(at("run/missing")).unwrap();
    for change in ["run/own/new", "etc/new", "etc/own/new", "new"] {
        let strict = reader();
        // A directory time has the granularity of a kernel tick.
        std::thread::sleep(std::time::Duration::from_millis(30));
        fs::write(at(change), b"").unwrap();
        assert_eq!(
            strict.revalidate().unwrap_err().code,
            "reader_ancestry_changed",
            "{change}"
        );
        fs::remove_file(at(change)).unwrap();
    }
    let mut listed = reader();
    listed.names("/run").unwrap();
    fs::write(at("run/new"), b"").unwrap();
    assert_eq!(
        listed.revalidate().unwrap_err().code,
        "reader_directory_changed"
    );
    // Its identity and mode are still the same ancestor.
    let changed = reader();
    fs::set_permissions(at("run"), fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        changed.revalidate().unwrap_err().code,
        "reader_ancestry_changed"
    );
    fs::set_permissions(at("run"), fs::Permissions::from_mode(0o755)).unwrap();
    let mut replaced = reader();
    fs::rename(at("run"), at("old")).unwrap();
    fs::create_dir_all(at("run/own")).unwrap();
    assert!(replaced.revalidate().is_err());
    assert!(replaced.read("/run/own/leaf", 64, 0o644).is_err());
}
