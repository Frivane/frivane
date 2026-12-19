//! Synthetic byte/descriptor admission controls; never executable identity proof.
use super::*;
use crate::research_operator_bundle_contract_tests::{fixture, SOURCE};
use std::os::unix::fs::PermissionsExt;

fn research_fixture() -> tempfile::TempDir {
    let root = fixture();
    for name in ["Cargo.lock", "bin/aegis-server", "bin/aegis-client"] {
        fs::remove_file(root.path().join(name)).unwrap();
    }
    root
}
fn inputs(root: &Path) -> Inputs<'_> {
    // Digest of the unchanged synthetic fixture's exact b"fixture-lock" bytes.
    Inputs {
        directory: root,
        version: "0.3.50",
        source: SOURCE,
        lock: "2661ec3f429d3d0a8df5e7e701325043dc1c161aa5cd32f420e51ff05ece3874",
        arch: "x86_64",
        target: "x86_64-unknown-linux-gnu",
    }
}
#[test]
fn exact_required_tree_builds_and_verifies_without_overwriting() {
    let root = research_fixture();
    let input = inputs(root.path());
    build(&input).unwrap();
    let first = read(&root.path().join(MANIFEST), 65536, false).unwrap();
    assert_eq!(verify(&input).unwrap(), hash(&first));
    assert!(build(&input).is_err());
    assert_eq!(
        read(&root.path().join(MANIFEST), 65536, false).unwrap(),
        first
    );
}
#[test]
fn extra_admin_and_helper_leaves_refuse_before_output() {
    for name in ["bin/aegis-measure-full", "helper.sh"] {
        let root = research_fixture();
        fs::write(root.path().join(name), b"inert administrative leaf").unwrap();
        assert!(build(&inputs(root.path())).is_err());
        assert!(!root.path().join(MANIFEST).exists());
        assert!(!root.path().join(SUMS).exists());
    }
}
#[test]
fn missing_pair_and_linked_research_member_refuse() {
    let root = research_fixture();
    fs::remove_file(root.path().join("bin/aegis-transport-lab")).unwrap();
    assert!(build(&inputs(root.path())).is_err());
    let root = research_fixture();
    let path = root.path().join("research/README.md");
    fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink("private-operator-delivery.md", path).unwrap();
    assert!(build(&inputs(root.path())).is_err());
}
#[test]
fn windows_pair_uses_exact_pe_names_without_relaxing_legacy_linux_admission() {
    let root = research_fixture();
    for name in ["aegis-measure", "aegis-transport-lab"] {
        let mut pe = vec![0u8; 70];
        pe[..2].copy_from_slice(b"MZ");
        pe[60..64].copy_from_slice(&64u32.to_le_bytes());
        pe[64..70].copy_from_slice(b"PE\0\0\x64\x86");
        fs::remove_file(root.path().join(format!("bin/{name}"))).unwrap();
        let binary = root.path().join(format!("bin/{name}.exe"));
        fs::write(&binary, &pe).unwrap();
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o700)).unwrap();
        let capture = root.path().join(format!("research/{name}.build-info.json"));
        let mut value: Value = serde_json::from_slice(&fs::read(&capture).unwrap()).unwrap();
        value["target_triple"] = json!("x86_64-pc-windows-msvc");
        value["binary_sha256"] = json!(hash(&pe));
        fs::write(capture, serde_json::to_vec(&value).unwrap()).unwrap();
    }
    let mut input = inputs(root.path());
    input.target = "x86_64-pc-windows-msvc";
    build(&input).unwrap();
    verify(&input).unwrap();
    assert!(research_operator_delivery::admit(
        root.path(),
        SOURCE,
        input.lock,
        input.arch,
        input.target
    )
    .is_err());
}
#[test]
fn administrative_hash_is_required_and_research_material_is_forbidden() {
    let root = fixture();
    let binary = root.path().join("bin/aegis-measure");
    let expected = hash(&fs::read(&binary).unwrap());
    assert!(
        admit_administrative(root.path(), "x86_64", "x86_64-unknown-linux-gnu", &expected).is_err()
    );
    fs::remove_dir_all(root.path().join("research")).unwrap();
    fs::remove_file(root.path().join("bin/aegis-transport-lab")).unwrap();
    assert_eq!(
        admit_administrative(root.path(), "x86_64", "x86_64-unknown-linux-gnu", &expected).unwrap(),
        expected
    );
    assert!(admit_administrative(
        root.path(),
        "x86_64",
        "x86_64-unknown-linux-gnu",
        &"0".repeat(64)
    )
    .is_err());
}
#[test]
fn parent_linkage_rejects_extra_archive_member_even_when_tree_is_exact() {
    use flate2::{write::GzEncoder, Compression};
    let root = research_fixture();
    let input = inputs(root.path());
    build(&input).unwrap();
    let manifest: Manifest =
        serde_json::from_slice(&fs::read(root.path().join(MANIFEST)).unwrap()).unwrap();
    let mut files = manifest.files;
    files.insert(
        MANIFEST.into(),
        hash(&fs::read(root.path().join(MANIFEST)).unwrap()),
    );
    files.insert(
        SUMS.into(),
        hash(&fs::read(root.path().join(SUMS)).unwrap()),
    );
    let archive_owner = tempfile::tempdir().unwrap();
    let archive = archive_owner
        .path()
        .canonicalize()
        .unwrap()
        .join("private-research.tar.gz");
    for extra in [false, true] {
        let output = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&archive)
            .unwrap();
        let mut builder = tar::Builder::new(GzEncoder::new(output, Compression::fast()));
        builder
            .append_dir_all("research-root", root.path())
            .unwrap();
        if extra {
            let bytes = b"inert full administrative payload";
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, "research-root/bin/administrative", &bytes[..])
                .unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap();
        assert_eq!(
            archive_hash(&archive, "research-root", &files).is_ok(),
            !extra
        );
        fs::remove_file(&archive).unwrap();
    }
}

fn pack(tree: &Path, archive: &Path, name: &str, extra: bool) {
    use flate2::{write::GzEncoder, Compression};
    use std::os::unix::fs::OpenOptionsExt;
    let output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(archive)
        .unwrap();
    let mut builder = tar::Builder::new(GzEncoder::new(output, Compression::fast()));
    builder.append_dir_all(name, tree).unwrap();
    if extra {
        let bytes = b"inert extra research member";
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, format!("{name}/research/extra.md"), &bytes[..])
            .unwrap();
    }
    builder.into_inner().unwrap().finish().unwrap();
}

fn publish_archive(tree: &Path, output: &Path, name: &str, extra: bool) {
    let archive = output.join(format!("{name}.tar.gz"));
    pack(tree, &archive, name, extra);
    let digest = hash(&fs::read(&archive).unwrap());
    let filename = archive.file_name().unwrap().to_str().unwrap();
    fs::write(
        output.join(format!("{filename}.sha256")),
        format!("{digest}  {filename}\n"),
    )
    .unwrap();
}

#[test]
fn release_entry_admits_the_archive_without_leaving_the_tree() {
    let built = research_fixture();
    let input = inputs(built.path());
    build(&input).unwrap();
    let name = "frivane-research-0.3.50-linux-x86_64";
    let output = tempfile::tempdir().unwrap();
    publish_archive(built.path(), output.path(), name, false);
    let entry = linux_release_entry(
        output.path(),
        input.version,
        input.source,
        input.lock,
        input.arch,
        input.target,
    )
    .unwrap();
    assert!(!output.path().join(name).exists());
    assert_eq!(entry["distribution"], "private_research_only");
    assert_eq!(entry["directory"], name);
    assert_eq!(entry["archive"]["path"], format!("{name}.tar.gz"));
    assert_eq!(entry["automatic_service_activation"], false);
    let present = output.path().join(name);
    // The builder still has the tree beside the archive. Refresh must keep it.
    fs::rename(built.path(), &present).unwrap();
    linux_release_entry(
        output.path(),
        input.version,
        input.source,
        input.lock,
        input.arch,
        input.target,
    )
    .unwrap();
    assert!(present.is_dir());
}

#[test]
fn release_entry_refuses_a_mutated_or_missing_research_archive() {
    let built = research_fixture();
    let input = inputs(built.path());
    build(&input).unwrap();
    let name = "frivane-research-0.3.50-linux-x86_64";
    let output = tempfile::tempdir().unwrap();
    let admit = |dir: &Path| {
        linux_release_entry(
            dir,
            input.version,
            input.source,
            input.lock,
            input.arch,
            input.target,
        )
    };
    assert!(admit(output.path()).is_err());
    publish_archive(built.path(), output.path(), name, true);
    assert!(admit(output.path()).is_err());
    assert!(!output.path().join(name).exists());
    let clean = tempfile::tempdir().unwrap();
    publish_archive(built.path(), clean.path(), name, false);
    let archive = clean.path().join(format!("{name}.tar.gz"));
    let mut bytes = fs::read(&archive).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    fs::write(&archive, bytes).unwrap();
    fs::set_permissions(&archive, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(admit(clean.path()).is_err());
    let linked = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(built.path(), linked.path().join(name)).unwrap();
    publish_archive(built.path(), linked.path(), name, false);
    assert!(admit(linked.path()).is_err());
}
