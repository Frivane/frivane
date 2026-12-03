use super::*;
const KERNEL: &str = "6.12.107+deb13-cloud-amd64";

#[test]
fn all_network_families_are_excluded_and_unknown_paths_refuse() {
    for family in REMOTE {
        assert!(!local(&format!("kernel/{family}example.ko.xz")), "{family}");
    }
    for name in REMOTE_LEAVES {
        assert!(
            !local(&format!("kernel/drivers/scsi/{name}.ko.xz")),
            "{name}"
        );
    }
    assert!(local("kernel/drivers/block/virtio_blk.ko.xz"));
    assert!(!local("kernel/fs/unreviewed/module.ko.xz"));
    assert!(prefix("../escape").is_err());
    assert!(prefix("6.12-unknown").is_err());
    assert!(selected(
        KERNEL,
        ["usr/lib/modules/6.12.107+deb13-cloud-amd64/kernel/unknown.ko"].into_iter()
    )
    .is_err());
}

#[test]
fn published_module_dependencies_and_vermagic_are_closed() {
    let catalog = publisher::catalog();
    let module = catalog
        .modules
        .values()
        .find(|module| {
            module.path.contains(KERNEL)
                && local(&module.path)
                && module.depends.is_empty()
                && module.softdeps.is_empty()
        })
        .unwrap();
    let name = module.path.trim_start_matches('/');
    let selected = selected(KERNEL, [name].into_iter()).unwrap();
    let indices = indices(KERNEL, &selected).unwrap();
    assert!(indices.contains_key("modules.dep.bin"));
    let mut changed = module.clone();
    changed.depends.push("unreviewed_dependency".into());
    assert!(indices_for(&changed).is_err());
    changed.depends = vec![changed.name.clone()];
    assert!(indices_for(&changed).is_err());
    changed.depends.clear();
    changed.softdeps.push("pre: unreviewed_dependency".into());
    assert!(indices_for(&changed).is_err());
}
fn indices_for(module: &Module) -> Result<BTreeMap<String, Vec<u8>>> {
    indices(KERNEL, &BTreeMap::from([(module.name.clone(), module)]))
}

#[test]
fn binary_index_exact_format_and_bounds() {
    let values = BTreeMap::from([(
        "virtio_blk".into(),
        vec![(0, "kernel/drivers/block/virtio_blk.ko:".into())],
    )]);
    let bytes = index::encode(&values).unwrap();
    assert_eq!(&bytes[..8], &[0xb0, 7, 0xf4, 0x57, 0, 2, 0, 1]);
    let root = u32::from_be_bytes(bytes[8..12].try_into().unwrap());
    assert_eq!(root, 12 | 0xc0000000);
    assert!(bytes[12..].starts_with(b"virtio_blk\0\0\0\0\x01\0\0\0\0kernel/"));
    assert!(index::encode(&BTreeMap::from([(
        "bad\0key".into(),
        vec![(0, "value".into())]
    )]))
    .is_err());
}

#[test]
fn regenerated_binary_indices_are_read_by_real_kmod_without_loading_modules() {
    let path = format!("/usr/lib/modules/{KERNEL}/kernel/fs/efivarfs/efivarfs.ko.xz");
    let selected = selected(KERNEL, [path.trim_start_matches('/')].into_iter()).unwrap();
    let rows = indices(KERNEL, &selected).unwrap();
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join(format!("lib/modules/{KERNEL}"));
    std::fs::create_dir_all(directory.join("kernel/fs/efivarfs")).unwrap();
    for (name, bytes) in &rows {
        std::fs::write(directory.join(name), bytes).unwrap();
    }
    // --show-depends consumes only the generated index, never loads this unit marker.
    std::fs::write(
        directory.join("kernel/fs/efivarfs/efivarfs.ko.xz"),
        b"synthetic module",
    )
    .unwrap();
    let output = std::process::Command::new("/usr/sbin/modprobe")
        .args(["--show-depends", "--dirname"])
        .arg(root.path())
        .args(["--set-version", KERNEL, "efivarfs"])
        .env_clear()
        .env("LC_ALL", "C")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "kmod отказал: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8(output.stdout)
        .unwrap()
        .contains("kernel/fs/efivarfs/efivarfs.ko.xz"));
    let output = std::process::Command::new("/usr/sbin/modprobe")
        .args(["--show-depends", "--dirname"])
        .arg(root.path())
        .args(["--set-version", KERNEL, "unreviewed"])
        .env_clear()
        .env("LC_ALL", "C")
        .output()
        .unwrap();
    assert!(!output.status.success());
}

#[test]
fn security_kernel_117_has_a_closed_signed_module_catalog() {
    let kernel = "6.12.117+deb13-cloud-amd64";
    let prefix = super::prefix(kernel).unwrap();
    let catalog = publisher::catalog();
    assert!(catalog
        .packages
        .contains_key(&format!("linux-image-{kernel}")));
    assert!(catalog
        .builtins
        .contains_key(&format!("{prefix}modules.builtin")));
    assert!(catalog.modules.keys().any(|path| path.starts_with(&prefix)));
    assert_eq!(catalog.security_release_sha256.len(), 64);
    assert!(super::prefix("6.12.118+unreviewed").is_err());
}

#[test]
fn signed_local_dependencies_close_hyphen_names_and_exact_soft_aliases() {
    let kernel = "6.12.117+deb13-cloud-amd64";
    let prefix = prefix(kernel).unwrap();
    let modules: BTreeMap<_, _> = publisher::catalog()
        .modules
        .values()
        .filter(|m| m.path.starts_with(&prefix))
        .map(|m| (m.name.clone(), m))
        .collect();
    let chosen = BTreeMap::from([
        ("btrfs".into(), modules["btrfs"]),
        ("hid_microsoft".into(), modules["hid_microsoft"]),
    ]);
    assert!(indices(kernel, &chosen).is_err());
    let complete = closure(kernel, chosen).unwrap();
    assert!(complete.contains_key("xxhash_generic"));
    assert!(complete.contains_key("sha256_ssse3"));
    indices(kernel, &complete).unwrap();
    assert!(complete.values().all(|m| local(&m.path)));
}

#[test]
fn fc_dependent_hyperv_storage_is_not_a_local_role() {
    assert!(!local("kernel/drivers/scsi/hv_storvsc.ko.xz"));
}

#[test]
fn hyperv_published_storage_cannot_silently_acquire_fc_in_local_closure() {
    let catalog = publisher::catalog();
    for kernel in [
        "6.12.94+deb13-cloud-amd64",
        "6.12.107+deb13-cloud-amd64",
        "6.12.117+deb13-cloud-amd64",
    ] {
        let prefix = prefix(kernel).unwrap();
        let storage = catalog
            .modules
            .values()
            .find(|module| module.path.starts_with(&prefix) && module.name == "hv_storvsc")
            .unwrap();
        assert!(storage
            .depends
            .iter()
            .any(|name| name == "scsi_transport_fc"));
        // The published driver also binds the virtual Fibre Channel GUID.
        assert!(storage
            .aliases
            .iter()
            .any(|alias| { alias == "vmbus:d96361baa104294db60572e2ffb1dc7f" }));
        assert!(!local(&storage.path));
        assert!(selected(kernel, [storage.path.trim_start_matches('/')].into_iter()).is_err());
        assert!(closure(kernel, BTreeMap::from([(storage.name.clone(), storage)])).is_err());
    }
}
