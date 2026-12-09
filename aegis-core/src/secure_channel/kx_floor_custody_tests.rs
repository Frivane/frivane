//! File custody must be enforced before a signed document is admitted.
use super::{store, KxFloor};
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};

const NOW: u64 = 1_800_000_000;

fn signed() -> (String, Vec<u8>) {
    let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca = params.self_signed(&key).unwrap().pem();
    let floor = KxFloor::sign(
        ca.as_bytes(),
        key.serialize_pem().as_bytes(),
        1,
        0,
        NOW,
        NOW + 100,
        NOW,
    )
    .unwrap();
    (ca, serde_json::to_vec(&floor).unwrap())
}

#[cfg(unix)]
#[test]
fn floor_custody_rejects_symlinked_document_parent() {
    let dir = tempfile::tempdir().unwrap();
    let (ca, bytes) = signed();
    let real = dir.path().join("real");
    std::fs::create_dir(&real).unwrap();
    std::fs::write(real.join("floor.json"), bytes).unwrap();
    std::os::unix::fs::symlink(&real, dir.path().join("alias")).unwrap();
    assert!(store::minimum(&dir.path().join("alias/floor.json"), ca.as_bytes(), NOW).is_err());
}

#[cfg(unix)]
#[test]
fn floor_custody_rejects_hardlinked_document() {
    let dir = tempfile::tempdir().unwrap();
    let (ca, bytes) = signed();
    let path = dir.path().join("floor.json");
    std::fs::write(&path, bytes).unwrap();
    std::fs::hard_link(&path, dir.path().join("alias.json")).unwrap();
    assert!(store::minimum(&path, ca.as_bytes(), NOW).is_err());
}

#[test]
fn floor_custody_uses_explicit_durable_path() {
    use super::super::kx_floor_paths::FloorPaths;
    let dir = tempfile::tempdir().unwrap();
    let (ca, bytes) = signed();
    let paths = FloorPaths {
        document: dir.path().join("floor.json"),
        state: dir.path().join("durable.json"),
    };
    std::fs::write(&paths.document, &bytes).unwrap();
    assert_eq!(store::minimum_at(&paths, ca.as_bytes(), NOW).unwrap(), 0);
    assert!(paths.state.is_file());
    assert!(!store::state_path(&paths.document).exists());
    std::fs::write(&paths.document, b"{}").unwrap();
    assert!(store::minimum_at(&paths, ca.as_bytes(), NOW).is_err());
    std::fs::write(&paths.document, bytes).unwrap();
    assert_eq!(store::minimum_at(&paths, ca.as_bytes(), NOW).unwrap(), 0);
}

#[cfg(unix)]
#[test]
fn floor_custody_enforces_exact_document_and_state_modes() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let dir = tempfile::tempdir().unwrap();
    let (ca, bytes) = signed();
    let path = dir.path().join("floor.json");
    std::fs::write(&path, bytes).unwrap();
    for mode in [0o600, 0o644] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(store::minimum(&path, ca.as_bytes(), NOW).unwrap(), 0);
    }
    let state = store::state_path(&path);
    assert_eq!(std::fs::metadata(&state).unwrap().mode() & 0o7777, 0o600);
    for mode in [0o400, 0o640, 0o660, 0o755, 0o666, 0o1600] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        assert!(
            store::minimum(&path, ca.as_bytes(), NOW).is_err(),
            "{mode:o}"
        );
    }
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(store::minimum(&path, ca.as_bytes(), NOW).is_err());
}

#[test]
fn floor_custody_settings_require_both_paths_and_preserve_unset() {
    use super::super::{kx_floor_gate::Gate, ClientSettings};
    let legacy = r#"server_name = "inner.test"
server_ca = "ca.pem"
cert = "device.pem"
key = "device.key"
"#;
    let unset: ClientSettings = toml::from_str(legacy).unwrap();
    assert!(unset.kx_floor.is_none());
    for suffix in [
        "[kx_floor]\ndocument = 'floor.json'",
        "[kx_floor]\nstate = 'mark.json'",
    ] {
        assert!(toml::from_str::<ClientSettings>(&format!("{legacy}{suffix}")).is_err());
    }
    let mut configured: ClientSettings = toml::from_str(&format!(
        "{legacy}[kx_floor]\ndocument = 'floor.json'\nstate = 'mark.json'\n"
    ))
    .unwrap();
    configured.resolve_paths(std::path::Path::new("/custody"));
    let paths = configured.kx_floor.unwrap();
    assert_eq!(paths.document, std::path::Path::new("/custody/floor.json"));
    assert_eq!(paths.state, std::path::Path::new("/custody/mark.json"));
    let gate = Gate::configured(b"", Some(&paths)).unwrap();
    let pending = rustls::ClientConnection::new(
        std::sync::Arc::new(
            rustls::ClientConfig::builder_with_provider(super::super::provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth(),
        ),
        rustls::pki_types::ServerName::try_from("inner.test").unwrap(),
    )
    .unwrap();
    assert!(gate.check(&pending).is_err());
}

#[cfg(unix)]
#[test]
fn floor_custody_rejects_state_and_lock_symlinks() {
    let (ca, bytes) = signed();
    for suffix in [".state", ".state.lock"] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("floor.json");
        let other = dir.path().join("other");
        std::fs::write(&path, &bytes).unwrap();
        std::fs::write(&other, b"untouched").unwrap();
        std::os::unix::fs::symlink(&other, dir.path().join(format!("floor.json{suffix}"))).unwrap();
        assert!(store::minimum(&path, ca.as_bytes(), NOW).is_err());
        assert_eq!(std::fs::read(other).unwrap(), b"untouched");
    }
}

#[test]
fn floor_custody_missing_document_directory_still_records_restrictive_activation() {
    use super::super::kx_floor_paths::FloorPaths;
    let dir = tempfile::tempdir().unwrap();
    let documents = dir.path().join("documents");
    std::fs::create_dir(&documents).unwrap();
    let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca = params.self_signed(&key).unwrap().pem();
    let paths = FloorPaths {
        document: documents.join("floor.json"),
        state: dir.path().join("mark.json"),
    };
    let signed = |revision, minimum, before| {
        serde_json::to_vec(
            &KxFloor::sign(
                ca.as_bytes(),
                key.serialize_pem().as_bytes(),
                revision,
                minimum,
                before,
                NOW + 100,
                before,
            )
            .unwrap(),
        )
        .unwrap()
    };
    std::fs::write(&paths.document, signed(1, 0, NOW)).unwrap();
    assert_eq!(store::minimum_at(&paths, ca.as_bytes(), NOW).unwrap(), 0);
    std::fs::write(&paths.document, signed(2, 1, NOW + 10)).unwrap();
    assert_eq!(
        store::minimum_at(&paths, ca.as_bytes(), NOW + 1).unwrap(),
        0
    );
    let retained = dir.path().join("retained");
    std::fs::rename(&documents, &retained).unwrap();
    assert!(store::minimum_at(&paths, ca.as_bytes(), NOW + 10).is_err());
    std::fs::rename(retained, documents).unwrap();
    assert_eq!(
        store::minimum_at(&paths, ca.as_bytes(), NOW + 1).unwrap(),
        1
    );
}
