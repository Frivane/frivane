use super::*;
use std::cell::RefCell;
use std::path::PathBuf;

/// Synthetic custody inputs a non-root test cannot create (writer UID, reader GID,
/// writer caller). Defaults pass; a test overrides one to prove that check is live.
#[derive(Clone)]
struct Scene {
    root: PathBuf,
    file_uid: u32,
    file_gid: u32,
    caller: u32,
}

thread_local! {
    static OUTPUT_SCENE: RefCell<Option<Scene>> = const { RefCell::new(None) };
}

// Only the cfg(test) provider calls this. The real kind(), facts() mask and write
// predicates still run; only the protected namespace/pin/caller/UID/GID are synthetic.
pub(super) fn fixture_output_context(
    path: &Path,
    file: &File,
) -> io::Result<Option<OutputContext>> {
    let scene = OUTPUT_SCENE.with(|scene| {
        scene
            .borrow()
            .clone()
            .filter(|scene| path.parent() == Some(scene.root.as_path()))
    });
    let Some(scene) = scene else {
        return Ok(None);
    };
    let mut observed = super::facts(&file.metadata()?);
    observed.uid = scene.file_uid;
    observed.gid = scene.file_gid;
    Ok(Some(OutputContext {
        binding: binding(),
        role: kind(path)?,
        file: observed,
        caller: scene.caller,
    }))
}

struct OutputScope;
impl OutputScope {
    fn enter(root: &Path) -> Self {
        let b = binding();
        Self::with(Scene {
            root: root.to_owned(),
            file_uid: b.writer_uid,
            file_gid: b.reader_gid,
            caller: b.writer_uid,
        })
    }
    fn with(scene: Scene) -> Self {
        OUTPUT_SCENE.with(|slot| *slot.borrow_mut() = Some(scene));
        OutputScope
    }
}
impl Drop for OutputScope {
    fn drop(&mut self) {
        OUTPUT_SCENE.with(|scene| *scene.borrow_mut() = None);
    }
}

fn binding() -> Binding {
    Binding {
        schema: "aegis.own-server.registry-publication.v1".into(),
        registry: REGISTRY.into(),
        writer_uid: 1001,
        reader_gid: 2001,
    }
}

fn facts(mode: u32) -> Facts {
    Facts {
        uid: 1001,
        gid: 2001,
        mode,
        nlink: 1,
        regular: true,
    }
}

#[test]
fn ownserver_os07_publication_allows_only_pinned_writer_reader_and_root_operator_read() {
    let b = binding();
    assert!(b.valid());
    for (uid, gid) in [(1001, 2001), (1002, 2001), (0, 0)] {
        assert!(b.allows(&facts(0o640), RoleFile::Delivered, uid, gid));
    }
    assert!(!b.allows(&facts(0o640), RoleFile::Delivered, 1002, 2002));
    assert!(!b.allows(&facts(0o640), RoleFile::Delivered, 3000, 3000));
    // Being in the reader group never permits authority-private intent reads.
    assert!(!b.allows(&facts(0o600), RoleFile::Private, 1002, 2001));
    assert!(b.allows(&facts(0o600), RoleFile::Private, 1001, 2001));
    assert!(b.allows(&facts(0o600), RoleFile::Private, 0, 0));
}

#[test]
fn ownserver_os07_publication_refuses_wrong_writer_links_writes_and_private_leaks() {
    let b = binding();
    let mut foreign = facts(0o640);
    foreign.uid = 1003;
    assert!(!b.allows(&foreign, RoleFile::Delivered, 1002, 2001));
    let mut alias = facts(0o640);
    alias.nlink = 2;
    assert!(!b.allows(&alias, RoleFile::Delivered, 1002, 2001));
    let mut special = facts(0o640);
    special.regular = false;
    assert!(!b.allows(&special, RoleFile::Delivered, 1002, 2001));
    for mode in [0o644, 0o660, 0o666, 0o600, 0o4640] {
        assert!(!b.allows(&facts(mode), RoleFile::Delivered, 1002, 2001));
    }
    assert!(!b.allows(&facts(0o640), RoleFile::Private, 1001, 2001));
    let mut root_writer = binding();
    root_writer.writer_uid = 0;
    assert!(!root_writer.valid());
    let mut root_group = binding();
    root_group.reader_gid = 0;
    assert!(!root_group.valid());
}

#[test]
fn ownserver_os07_publication_root_read_and_reader_group_do_not_grant_writer_access() {
    let b = binding();
    assert!(b.writer(1001));
    assert!(!b.writer(0));
    assert!(!b.writer(1002));
    assert!(!b.writer(3000));
    let mut unpinned = binding();
    unpinned.registry = "/neighbor/registry.json".into();
    assert!(!unpinned.valid());
    assert!(!unpinned.writer(1001));
}

#[test]
fn ownserver_os07_publication_descriptor_cannot_be_self_authorized_by_writer() {
    let foreign = facts(0o644);
    assert!(!root_descriptor_file(&foreign));
    let mut root = facts(0o644);
    root.uid = 0;
    assert!(root_descriptor_file(&root));
    for mode in [0o664, 0o666, 0o4644] {
        root.mode = mode;
        assert!(!root_descriptor_file(&root));
    }
    root.mode = 0o644;
    root.nlink = 2;
    assert!(!root_descriptor_file(&root));
}

#[test]
fn ownserver_os07_publication_namespace_and_sidecar_roles_are_exact() {
    assert!(!scoped(Path::new("/var/lib/aegis-own/registry.json")));
    assert!(!scoped(Path::new("/other/registry.json")));
    for name in [
        REGISTRY.to_owned(),
        format!("{REGISTRY}.floor"),
        format!("{REGISTRY}.lock"),
    ] {
        assert!(matches!(
            kind(Path::new(&name)).unwrap(),
            RoleFile::Delivered
        ));
    }
    for suffix in [".pending", ".enrollment-cancel-device_1.json"] {
        assert!(matches!(
            kind(Path::new(&format!("{REGISTRY}{suffix}"))).unwrap(),
            RoleFile::Private
        ));
    }
    assert!(kind(Path::new(&format!(
        "{REGISTRY}.enrollment-cancel-invalid!.json"
    )))
    .is_err());
    assert!(kind(Path::new(&format!("{REGISTRY}.unknown"))).is_err());
}

#[test]
fn ownserver_os07_publication_parent_is_single_writer_setgid_not_group_writable() {
    let b = binding();
    assert!(b.parent(1001, 2001, 0o2750, true));
    for mode in [0o750, 0o2770, 0o2775, 0o777, 0o2755] {
        assert!(!b.parent(1001, 2001, mode, true));
    }
    assert!(!b.parent(0, 2001, 0o2750, true));
    assert!(!b.parent(1001, 2002, 0o2750, true));
    assert!(!b.parent(1001, 2001, 0o2750, false));
}

#[test]
fn ownserver_os07_publication_output_modes_are_role_exact_on_real_files() {
    let temp = tempfile::tempdir().unwrap();
    let _scope = OutputScope::enter(temp.path());
    for (name, initial, expected) in [
        ("registry.json", 0o600, 0o640),
        ("registry.json.floor", 0o600, 0o640),
        ("registry.json.lock", 0o600, 0o640),
        ("registry.json.pending", 0o640, 0o600),
        (
            "registry.json.enrollment-cancel-device_1.json",
            0o640,
            0o600,
        ),
    ] {
        let destination = temp.path().join(name);
        let staging = tempfile::NamedTempFile::new_in(temp.path()).unwrap();
        staging
            .as_file()
            .set_permissions(fs::Permissions::from_mode(initial))
            .unwrap();
        let before = staging.as_file().metadata().unwrap();
        prepare_output(&destination, staging.as_file()).unwrap();
        staging.as_file().sync_all().unwrap();
        let published = staging.persist(&destination).unwrap();
        let after = fs::symlink_metadata(&destination).unwrap();
        assert_eq!(
            after.mode() & 0o7777,
            expected,
            "published role mode: {name}"
        );
        assert_eq!(published.metadata().unwrap().mode() & 0o7777, expected);
        assert_eq!((after.uid(), after.gid()), (before.uid(), before.gid()));
        assert!(after.is_file());
        assert_eq!(after.nlink(), 1);
    }
}

#[test]
fn ownserver_os07_publication_test_context_keeps_real_link_and_mode_checks() {
    let temp = tempfile::tempdir().unwrap();
    let _scope = OutputScope::enter(temp.path());
    for linked in [false, true] {
        let staging = tempfile::NamedTempFile::new_in(temp.path()).unwrap();
        let mode = if linked { 0o640 } else { 0o644 };
        staging
            .as_file()
            .set_permissions(fs::Permissions::from_mode(mode))
            .unwrap();
        if linked {
            fs::hard_link(staging.path(), temp.path().join("alias")).unwrap();
        }
        assert!(prepare_output(
            &temp.path().join("registry.json.pending"),
            staging.as_file()
        )
        .is_err());
        assert_eq!(staging.as_file().metadata().unwrap().mode() & 0o7777, mode);
    }
}

#[path = "registry_publication_native_tests.rs"]
mod native;
