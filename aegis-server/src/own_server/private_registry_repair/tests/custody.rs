//! Root custody, portable name refusal and mid-batch I/O fault (review r3: 10, 11, 13).
use super::*;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;

const NAMES: [&str; 3] = [
    "registry.json.issuance.pending",
    "registry.json.owner-history.json",
    "registry.json.pending",
];

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().mode() & 0o7777
}

/// Refusal with the expected custody marker; the real state stays byte- and metadata-identical.
fn refuses_root(f: &Fixture, root: &Path, marker: &str, owner: impl Fn(&Path, &Metadata) -> u32) {
    let before = f.snapshot();
    let error = format!("{:#}", repair(root, true, f.uid, owner).unwrap_err());
    assert!(error.contains(marker), "{error}");
    assert!(error.contains("forward-only"), "{error}");
    assert_eq!(f.snapshot(), before);
    assert_eq!(mode(&f.root.join("registry.json.pending")), 0o640);
}

#[test]
fn symlinked_ancestor_and_aliased_root_refuse_before_any_chmod() {
    let f = Fixture::new();
    f.seed("registry.json.pending", 0o640);
    let base = f.root.parent().unwrap().to_owned();
    let ancestor = base.join("ancestor-alias");
    symlink(&base, &ancestor).unwrap();
    let root_link = base.join("state-alias");
    symlink(&f.root, &root_link).unwrap();
    let aliases = [
        ancestor.join("state"),
        root_link,
        f.root.join("..").join("state"),
        PathBuf::from("state"),
    ];
    for root in aliases {
        refuses_root(&f, &root, "<state-directory>", |_, m| m.uid());
    }
    // Control: the canonical spelling of the same directory is accepted.
    assert_eq!(
        f.run(false).unwrap()["would_change"],
        json!(["registry.json.pending"])
    );
}

#[test]
fn writable_or_foreign_ancestor_refuses_and_only_root_owned_sticky_is_trusted() {
    for (ancestor_mode, foreign) in [
        (0o777, false),
        (0o775, false),
        (0o770, false),
        (0o1777, false),
        (0o700, true),
    ] {
        // A caller-owned sticky ancestor is trusted only when the caller is root.
        if ancestor_mode == 0o1777 && unsafe { libc::geteuid() } == 0 {
            continue;
        }
        let f = Fixture::new();
        f.seed("registry.json.pending", 0o640);
        let base = f.root.parent().unwrap().to_owned();
        fs::set_permissions(&base, Permissions::from_mode(ancestor_mode)).unwrap();
        let foreign_uid = f.uid.wrapping_add(1);
        refuses_root(&f, &f.root, "<ancestor>", |path, m| {
            if foreign && path == base {
                foreign_uid
            } else {
                m.uid()
            }
        });
    }
    let f = Fixture::new();
    f.seed("registry.json.pending", 0o640);
    let base = f.root.parent().unwrap().to_owned();
    fs::set_permissions(&base, Permissions::from_mode(0o1777)).unwrap();
    let report = repair(
        &f.root,
        true,
        f.uid,
        |path, m| {
            if path == base {
                0
            } else {
                m.uid()
            }
        },
    )
    .unwrap();
    assert_eq!(report["changed"], json!(["registry.json.pending"]));
    assert_eq!(mode(&f.root.join("registry.json.pending")), 0o600);
}

#[test]
fn non_utf8_name_is_refused_by_the_portable_inventory_name_check() {
    let f = Fixture::new();
    let owner = |_: &Path, m: &Metadata| m.uid();
    let c = Custody {
        root: &f.root,
        uid: f.uid,
        owner: &owner,
    };
    let bad = f.root.join(OsStr::from_bytes(b"registry.json.\xff"));
    let error = c.name(&bad).unwrap_err().to_string();
    assert!(error.contains("registry.json."), "{error}");
    assert!(error.contains("forward-only"), "{error}");
    let good = f.root.join("registry.json.pending");
    assert_eq!(c.name(&good).unwrap(), "registry.json.pending");
}

#[test]
fn io_fault_between_fchmods_never_widens_and_an_explicit_retry_converges() {
    for after_chmod in [false, true] {
        let f = Fixture::new();
        for name in NAMES {
            f.seed(name, 0o640);
        }
        let before = f.snapshot();
        CHMOD_FAULT.set(Some((1, after_chmod)));
        let result = f.run(true);
        let unfired = CHMOD_FAULT.take();
        assert_eq!(unfired, None, "fault must fire inside the batch");
        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains(NAMES[1]), "{error}");
        assert!(
            error.contains("permissions may already be narrowed; retry"),
            "{error}"
        );
        assert!(error.contains("forward-only"), "{error}");
        let narrowed = if after_chmod { 2 } else { 1 };
        let after = f.snapshot();
        assert_eq!(
            after.keys().collect::<Vec<_>>(),
            before.keys().collect::<Vec<_>>()
        );
        for (path, (old, bytes)) in &before {
            let (new, current) = &after[path];
            assert_eq!(current, bytes, "{path:?}");
            if NAMES.iter().any(|name| path == Path::new(name)) {
                // Only mode and ctime may move: same inode, owner, group, size and mtime.
                assert_eq!(
                    (new.0, new.1, new.2, new.3, new.4, new.5, new.7, new.8),
                    (old.0, old.1, old.2, old.3, old.4, old.5, old.7, old.8),
                    "{path:?}"
                );
            } else {
                assert_eq!(new, old, "{path:?}");
            }
        }
        for (index, name) in NAMES.iter().enumerate() {
            let expected = if index < narrowed { 0o600 } else { 0o640 };
            assert_eq!(mode(&f.root.join(name)), expected, "{name}");
        }
        let retry = f.run(true).unwrap();
        assert_eq!(retry["changed"], json!(NAMES[narrowed..].to_vec()));
        for name in NAMES {
            assert_eq!(mode(&f.root.join(name)), 0o600, "{name}");
        }
        assert_eq!(mode(&f.root.join("registry.json.lock")), 0o600);
        assert_eq!(f.run(true).unwrap()["changed"], json!([]));
    }
}
