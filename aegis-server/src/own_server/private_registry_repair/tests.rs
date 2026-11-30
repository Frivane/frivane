use super::*;
use clap::Parser;
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
#[cfg(target_os = "linux")]
use std::ffi::OsString;
#[cfg(target_os = "linux")]
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::symlink;
use std::rc::Rc;

thread_local! {
    static BEFORE_RECHECK: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
    static DESCRIPTOR_LIMIT: RefCell<Option<(u128, usize)>> = const { RefCell::new(None) };
    /// (narrowing steps to let through, fail after the fchmod instead of before it)
    static CHMOD_FAULT: Cell<Option<(usize, bool)>> = const { Cell::new(None) };
}
pub(super) fn before_recheck() {
    if let Some(callback) = BEFORE_RECHECK.with(|slot| slot.borrow_mut().take()) {
        callback();
    }
}
pub(super) fn descriptor_limit() -> Option<(u128, usize)> {
    DESCRIPTOR_LIMIT.with(|slot| *slot.borrow())
}
pub(super) fn chmod_fault(after_chmod: bool) -> std::io::Result<()> {
    CHMOD_FAULT.with(|slot| match slot.get() {
        Some((0, after)) if after == after_chmod => {
            slot.set(None);
            Err(std::io::Error::other("injected fchmod/fsync fault"))
        }
        Some((left, after)) if after_chmod && left > 0 => {
            slot.set(Some((left - 1, after)));
            Ok(())
        }
        _ => Ok(()),
    })
}

type Snapshot = BTreeMap<PathBuf, (Stamp, Option<Vec<u8>>)>;
struct Fixture {
    _temp: tempfile::TempDir,
    root: PathBuf,
    uid: u32,
}
impl Fixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(temp.path()).unwrap().join("state");
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, Permissions::from_mode(0o700)).unwrap();
        let f = Self {
            _temp: temp,
            root,
            uid: unsafe { libc::geteuid() },
        };
        f.seed("registry.json.lock", 0o600);
        fs::write(f.root.join("registry.json.lock"), b"").unwrap();
        f
    }
    fn seed(&self, name: &str, mode: u32) -> PathBuf {
        let path = self.root.join(name);
        fs::write(&path, b"synthetic repair fixture").unwrap();
        fs::set_permissions(&path, Permissions::from_mode(mode)).unwrap();
        path
    }
    fn receipts(&self, suffix: &str) -> String {
        let name = format!("registry.json.issuance-receipts{suffix}");
        fs::create_dir(self.root.join(&name)).unwrap();
        fs::set_permissions(self.root.join(&name), Permissions::from_mode(0o700)).unwrap();
        name
    }
    fn run(&self, apply: bool) -> Result<Value> {
        repair(&self.root, apply, self.uid, |_, m| m.uid())
    }
    fn snapshot(&self) -> Snapshot {
        Self::snapshot_at(&self.root)
    }
    fn snapshot_at(root: &Path) -> Snapshot {
        fn visit(root: &Path, path: &Path, result: &mut Snapshot) {
            let m = fs::symlink_metadata(path).unwrap();
            let bytes = m.is_file().then(|| fs::read(path).unwrap());
            result.insert(
                path.strip_prefix(root).unwrap().to_owned(),
                (stamp(&m), bytes),
            );
            if m.is_dir() {
                for row in fs::read_dir(path).unwrap() {
                    visit(root, &row.unwrap().path(), result);
                }
            }
        }
        let mut result = BTreeMap::new();
        visit(root, root, &mut result);
        result
    }
    fn refuses_unchanged(&self, name: &str) {
        let before = self.snapshot();
        let error = self.run(true).unwrap_err().to_string();
        assert!(error.contains(name), "{error}");
        assert!(error.contains("forward-only"), "{error}");
        assert_eq!(self.snapshot(), before);
    }
}

#[test]
fn exact_inventory_narrows_only_known_files_preserving_bytes_owner_and_public_modes() {
    let f = Fixture::new();
    let mut paths = Vec::new();
    for name in [
        "registry.json.pending",
        "registry.json.issuance.pending",
        "registry.json.owner-history.json",
        "registry.json.enrollment-cancel-device_1.json",
    ] {
        paths.push(f.seed(name, 0o640));
    }
    for suffix in [String::new(), format!("-{}", "a".repeat(64))] {
        let dir = f.receipts(&suffix);
        paths.push(f.seed(&format!("{dir}/{}.json", "b".repeat(64)), 0o640));
    }
    let public =
        ["registry.json", "registry.json.floor", "unrelated"].map(|name| f.seed(name, 0o640));
    let before = f.snapshot();
    let report = f.run(true).unwrap();
    let mut expected: Vec<_> = paths
        .iter()
        .map(|p| {
            p.strip_prefix(&f.root)
                .unwrap()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    expected.sort();
    let mut changed: Vec<String> = serde_json::from_value(report["changed"].clone()).unwrap();
    changed.sort();
    assert_eq!(changed, expected);
    assert_eq!(report["would_change"], report["changed"]);
    for path in paths {
        let m = fs::metadata(&path).unwrap();
        let (old, bytes) = &before[path.strip_prefix(&f.root).unwrap()];
        assert_eq!((m.uid(), m.gid(), m.mode() & 0o7777), (old.4, old.5, 0o600));
        assert_eq!(fs::read(path).unwrap(), *bytes.as_ref().unwrap());
    }
    for path in public {
        assert_eq!(fs::metadata(path).unwrap().mode() & 0o7777, 0o640);
    }
    assert_eq!(
        fs::metadata(f.root.join("registry.json.lock"))
            .unwrap()
            .mode()
            & 0o7777,
        0o600
    );
}

#[test]
fn dry_run_reports_exact_plan_without_metadata_or_content_changes() {
    let f = Fixture::new();
    f.seed("registry.json.pending", 0o640);
    f.seed("registry.json.issuance.pending", 0o600);
    let before = f.snapshot();
    let report = f.run(false).unwrap();
    assert_eq!(report["would_change"], json!(["registry.json.pending"]));
    assert_eq!(report["changed"], json!([]));
    assert_eq!(f.snapshot(), before);
}

#[test]
fn healthy_and_repeated_apply_make_no_metadata_changes() {
    let f = Fixture::new();
    f.seed("registry.json.pending", 0o600);
    let before = f.snapshot();
    assert_eq!(f.run(true).unwrap()["changed"], json!([]));
    assert_eq!(f.snapshot(), before);
    f.seed("registry.json.issuance.pending", 0o640);
    f.run(true).unwrap();
    let after = f.snapshot();
    assert_eq!(f.run(true).unwrap()["changed"], json!([]));
    assert_eq!(f.snapshot(), after);
}

#[test]
fn symlink_refuses_whole_batch_without_following_target() {
    let f = Fixture::new();
    f.seed("registry.json.issuance.pending", 0o640);
    let target = f._temp.path().join("outside");
    fs::write(&target, b"outside fixture").unwrap();
    fs::set_permissions(&target, Permissions::from_mode(0o640)).unwrap();
    let before = stamp(&fs::metadata(&target).unwrap());
    symlink(&target, f.root.join("registry.json.pending")).unwrap();
    f.refuses_unchanged("registry.json.pending");
    assert_eq!(stamp(&fs::metadata(target).unwrap()), before);
}

#[test]
fn hardlink_refuses_whole_batch() {
    let f = Fixture::new();
    let path = f.seed("registry.json.pending", 0o640);
    fs::hard_link(path, f.root.join("unrelated-alias")).unwrap();
    f.refuses_unchanged("registry.json.pending");
}

#[test]
fn unexpected_names_and_extra_registry_prefix_refuse_mixed_batch() {
    for name in [
        "registry.json.operator-note",
        "registry.json.pending.backup",
        "registry.json.enrollment-cancel-invalid!.json",
        "registry.json.issuance-receipts-not-a-digest",
    ] {
        let f = Fixture::new();
        f.seed("registry.json.issuance.pending", 0o640);
        f.seed("registry.json.owner-history.json", 0o600);
        f.seed(name, 0o640);
        f.refuses_unchanged(name);
    }
}

#[test]
fn receipt_names_directories_and_links_are_validated_before_any_chmod() {
    for bad in ["unexpected.json", "directory", "symlink", "hardlink"] {
        let f = Fixture::new();
        f.seed("registry.json.issuance.pending", 0o640);
        let dir = f.receipts("");
        let name = format!("{dir}/{}.json", "a".repeat(64));
        let path = f.root.join(&name);
        match bad {
            "unexpected.json" => {
                f.seed(&format!("{dir}/{bad}"), 0o640);
            }
            "directory" => fs::create_dir(&path).unwrap(),
            "symlink" => symlink(f.root.join("registry.json.issuance.pending"), &path).unwrap(),
            _ => fs::hard_link(f.root.join("registry.json.issuance.pending"), &path).unwrap(),
        }
        // Hardlink may be detected at the earlier top-level known file.
        let before = f.snapshot();
        assert!(f.run(true).is_err());
        assert_eq!(f.snapshot(), before);
    }
}

#[test]
fn receipt_directory_must_already_be_0700_and_not_a_symlink() {
    for mode in [0o750, 0o770] {
        let f = Fixture::new();
        f.seed("registry.json.pending", 0o640);
        let dir = f.receipts("");
        fs::set_permissions(f.root.join(&dir), Permissions::from_mode(mode)).unwrap();
        f.refuses_unchanged(&dir);
    }
    let f = Fixture::new();
    f.seed("registry.json.pending", 0o640);
    symlink(&f.root, f.root.join("registry.json.issuance-receipts")).unwrap();
    f.refuses_unchanged("registry.json.issuance-receipts");
}

#[test]
fn injected_foreign_owner_refuses_entire_batch_without_chown() {
    let f = Fixture::new();
    f.seed("registry.json.issuance.pending", 0o640);
    let foreign = f.seed("registry.json.pending", 0o640);
    let before = f.snapshot();
    let error = repair(&f.root, true, f.uid, |path, m| {
        if path == foreign {
            f.uid.wrapping_add(1)
        } else {
            m.uid()
        }
    })
    .unwrap_err()
    .to_string();
    assert!(error.contains("registry.json.pending"));
    assert_eq!(f.snapshot(), before);
}

#[test]
fn other_modes_and_writable_state_directory_refuse_without_narrowing() {
    for mode in [0o400, 0o644, 0o660, 0o4600] {
        let f = Fixture::new();
        f.seed("registry.json.issuance.pending", 0o640);
        f.seed("registry.json.pending", mode);
        f.refuses_unchanged("registry.json.pending");
    }
    let f = Fixture::new();
    f.seed("registry.json.pending", 0o640);
    fs::set_permissions(&f.root, Permissions::from_mode(0o770)).unwrap();
    let before = f.snapshot();
    assert!(f.run(true).is_err());
    assert_eq!(f.snapshot(), before);
}

#[test]
fn busy_missing_and_substituted_writer_lock_refuse_without_changes() {
    let f = Fixture::new();
    f.seed("registry.json.pending", 0o640);
    let path = f.root.join("registry.json.lock");
    let held = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    held.try_lock().unwrap();
    f.refuses_unchanged("registry.json.lock");
    drop(held);
    fs::remove_file(&path).unwrap();
    f.refuses_unchanged("registry.json.lock");
    symlink(f.root.join("registry.json.pending"), &path).unwrap();
    f.refuses_unchanged("registry.json.lock");
}

#[test]
fn cli_requires_one_explicit_mode_and_exposes_no_path_or_network_argument() {
    #[derive(Parser)]
    struct Cli {
        #[command(flatten)]
        own: crate::own_server::OwnServerArgs,
    }
    for mode in ["--dry-run", "--apply"] {
        assert!(
            Cli::try_parse_from(["fixture", "repair-registry-private", mode])
                .map(|cli| cli.own)
                .is_ok()
        );
    }
    assert!(Cli::try_parse_from(["fixture", "repair-registry-private"]).is_err());
    assert!(
        Cli::try_parse_from(["fixture", "repair-registry-private", "--dry-run", "--apply"])
            .is_err()
    );
    assert!(Cli::try_parse_from([
        "fixture",
        "repair-registry-private",
        "--apply",
        "--root",
        "/fixture"
    ])
    .is_err());
}

#[test]
fn non_root_authorization_refuses_for_the_owner_reason() {
    let error = preflight::authorize(true, false, 1001)
        .unwrap_err()
        .to_string();
    assert_eq!(error, "private registry maintenance requires owner/root");
}

#[test]
fn root_without_an_explicit_mode_refuses_for_the_mode_reason() {
    let error = preflight::authorize(false, false, 0)
        .unwrap_err()
        .to_string();
    assert_eq!(error, "choose exactly one of --dry-run or --apply");
}

#[test]
fn writer_lock_0640_is_accepted_but_never_chmodded() {
    let f = Fixture::new();
    let lock = f.root.join("registry.json.lock");
    fs::set_permissions(&lock, Permissions::from_mode(0o640)).unwrap();
    f.seed("registry.json.pending", 0o640);
    assert_eq!(
        f.run(true).unwrap()["changed"],
        json!(["registry.json.pending"])
    );
    assert_eq!(fs::metadata(lock).unwrap().mode() & 0o7777, 0o640);
}

#[test]
fn foreign_directory_and_lock_owner_refuse_via_the_same_owner_lookup() {
    for directory in [false, true] {
        let f = Fixture::new();
        f.seed("registry.json.pending", 0o640);
        let name = if directory {
            f.receipts("")
        } else {
            "registry.json.lock".into()
        };
        let target = f.root.join(&name);
        let before = f.snapshot();
        let error = repair(&f.root, true, f.uid, |path, m| {
            if path == target {
                f.uid.wrapping_add(1)
            } else {
                m.uid()
            }
        })
        .unwrap_err()
        .to_string();
        assert!(error.contains(&name));
        assert_eq!(f.snapshot(), before);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn non_utf8_name_refuses_the_entire_batch() {
    let f = Fixture::new();
    f.seed("registry.json.pending", 0o640);
    let name = OsString::from_vec(b"registry.json.\xff".to_vec());
    fs::write(f.root.join(name), b"fixture").unwrap();
    f.refuses_unchanged("registry.json.");
}

#[test]
fn crashed_receipt_temp_refuses_the_entire_batch() {
    let f = Fixture::new();
    f.seed("registry.json.pending", 0o640);
    let dir = f.receipts("");
    f.seed(&format!("{dir}/.tmp-crash"), 0o600);
    f.refuses_unchanged(".tmp-crash");
}

#[test]
fn uppercase_receipt_and_namespace_hex_names_are_not_repair_targets() {
    for namespace in [false, true] {
        let f = Fixture::new();
        f.seed("registry.json.pending", 0o640);
        if namespace {
            f.receipts(&format!("-{}", "A".repeat(64)));
        } else {
            let dir = f.receipts("");
            f.seed(&format!("{dir}/{}.json", "A".repeat(64)), 0o640);
        }
        f.refuses_unchanged("AAAA");
    }
}

#[test]
fn replacement_and_same_inode_change_after_open_refuse_before_any_chmod() {
    for replace in [false, true] {
        let f = Fixture::new();
        f.seed("registry.json.issuance.pending", 0o640);
        let target = f.seed("registry.json.pending", 0o640);
        let captured = Rc::new(RefCell::new(None));
        let observed = captured.clone();
        let root = f.root.clone();
        BEFORE_RECHECK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                if replace {
                    fs::rename(&target, root.join("unrelated-old-generation")).unwrap();
                    fs::write(&target, b"replacement fixture").unwrap();
                    fs::set_permissions(&target, Permissions::from_mode(0o640)).unwrap();
                } else {
                    fs::set_permissions(&target, Permissions::from_mode(0o600)).unwrap();
                }
                *observed.borrow_mut() = Some(Fixture::snapshot_at(&root));
            }))
        });
        let result = f.run(true);
        drop(BEFORE_RECHECK.with(|slot| slot.borrow_mut().take()));
        assert!(result.is_err());
        assert_eq!(Some(f.snapshot()), *captured.borrow());
    }
}

#[test]
fn descriptor_budget_refuses_before_opening_or_changing_the_batch() {
    assert!(preflight::budget(1000, 1024, 16).is_ok());
    assert!(preflight::budget(1001, 1024, 16)
        .unwrap_err()
        .to_string()
        .contains("raise the soft limit"));
    let f = Fixture::new();
    f.seed("registry.json.pending", 0o640);
    let before = f.snapshot();
    DESCRIPTOR_LIMIT.with(|slot| *slot.borrow_mut() = Some((8, 4)));
    let result = f.run(true);
    DESCRIPTOR_LIMIT.with(|slot| *slot.borrow_mut() = None);
    assert!(result.unwrap_err().to_string().contains("descriptor limit"));
    assert_eq!(f.snapshot(), before);
}

#[test]
fn total_file_limit_refuses_before_descriptor_acquisition_or_chmod() {
    let f = Fixture::new();
    let dirs = [f.receipts(""), f.receipts(&format!("-{}", "a".repeat(64)))];
    for dir in dirs {
        for index in 0..=preflight::MAX_FILES / 2 {
            f.seed(&format!("{dir}/{index:064x}.json"), 0o640);
        }
    }
    let before = f.snapshot();
    let error = f.run(true).unwrap_err().to_string();
    assert!(error.contains("inventory exceeds"));
    assert_eq!(f.snapshot(), before);
}

mod custody;
