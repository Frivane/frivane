use super::*;

#[test]
fn exact_artifacts_for_both_architectures_do_not_admit_a_foreign_profile() {
    let legacy: Vec<_> = editions()
        .iter()
        .filter(|edition| edition.version == "2.41-12+deb13u5")
        .collect();
    assert_eq!(legacy.len(), 2);
    for edition in legacy {
        let original = PackagePin {
            name: "libc6".into(),
            version: "2.41-12+deb13u4".into(),
            architecture: edition.architecture.clone(),
            sha256: "a".repeat(64),
        };
        let actual = PackagePin {
            name: edition.name.clone(),
            version: edition.version.clone(),
            architecture: edition.architecture.clone(),
            sha256: edition.sha256.clone(),
        };
        assert!(package_allowed(&original, &actual));
        for field in 0..4 {
            let mut changed = actual.clone();
            match field {
                0 => changed.name.push('x'),
                1 => changed.version.push('x'),
                2 => changed.architecture.push('x'),
                _ => changed.sha256 = "0".repeat(64),
            }
            assert!(!package_allowed(&original, &changed));
        }
        assert_eq!(edition.files.len(), 286);
        assert!(super::super::select("debian", "13", "arm64").is_err());
    }
}

#[test]
fn package_set_stays_exact_and_keeps_old_editions() {
    let original = super::super::sources::catalog().packages;
    assert!(super::super::sources::verify_packages(&original).is_ok());
    let mut selected = original.clone();
    let libc = selected.iter_mut().find(|pin| pin.name == "libc6").unwrap();
    let edition = editions()
        .iter()
        .find(|edition| edition.name == "libc6" && edition.architecture == "amd64")
        .unwrap();
    libc.version = edition.version.clone();
    libc.sha256 = edition.sha256.clone();
    assert!(super::super::sources::verify_packages(&selected).is_ok());
    selected.push(selected[0].clone());
    assert!(super::super::sources::verify_packages(&selected).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn installed_version_selects_one_complete_file_edition() {
    let catalog = super::super::publisher::catalog();
    assert!(validate(&catalog.files));
    for original in catalog.files.values().filter(|pin| pin.package == "libc6") {
        let old = file(original, "2.41-12+deb13u4", "amd64").unwrap();
        assert_eq!(old.sha256, original.sha256);
        let new = file(original, "2.41-12+deb13u5", "amd64").unwrap();
        assert_eq!(new.path, original.path);
        assert_eq!(new.mode, original.mode);
        assert_eq!(new.target, original.target);
        assert!(file(original, "2.41-12+deb13u99", "amd64").is_err());
        assert!(file(original, "2.41-12+deb13u5", "arm64").is_err());
    }
    let libc = &catalog.files["/usr/lib/x86_64-linux-gnu/libc.so.6"];
    assert_ne!(
        file(libc, "2.41-12+deb13u4", "amd64").unwrap().sha256,
        file(libc, "2.41-12+deb13u5", "amd64").unwrap().sha256
    );
}

#[test]
fn a_revision_never_admits_another_package_name() {
    for edition in editions() {
        let actual = PackagePin {
            name: edition.name.clone(),
            version: edition.version.clone(),
            architecture: edition.architecture.clone(),
            sha256: edition.sha256.clone(),
        };
        let other = PackagePin {
            name: format!("{}-other", edition.name),
            ..actual.clone()
        };
        assert!(!package_allowed(&other, &actual));
    }
}
