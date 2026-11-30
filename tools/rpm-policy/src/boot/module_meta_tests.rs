use super::*;

#[test]
fn dependency_escape_missing_modules_and_cycles_refuse() {
    let modules = BTreeMap::from([
        ("kernel/a.ko".into(), "a".into()),
        ("kernel/b.ko".into(), "b".into()),
    ]);
    assert!(dependencies("kernel/a.ko: kernel/b.ko\nkernel/b.ko:\n", &modules).is_ok());
    for bad in [
        "kernel/a.ko: ../../foreign.ko\nkernel/b.ko:\n",
        "kernel/a.ko: kernel/b.ko\nkernel/b.ko: kernel/a.ko\n",
        "kernel/a.ko:\n",
    ] {
        assert!(dependencies(bad, &modules).is_err());
    }
}

#[test]
fn aliases_only_name_archive_modules_or_signed_kernel_builtins() {
    let names = BTreeSet::from(["virtio_blk".into()]);
    assert!(aliases("alias pci:v00001* virtio_blk\n", &names).is_ok());
    assert!(aliases("alias pci:* virtio_net\n", &names).is_err());
    assert!(aliases("install virtio_blk /foreign\n", &names).is_err());
}

#[test]
fn filesystem_alias_and_character_ranges_follow_kmod_normalization() {
    assert_eq!(normalize_alias("fs-xfs").unwrap(), "fs_xfs");
    assert_eq!(normalize_alias("x-[0-9]-*").unwrap(), "x_[0-9]_*");
    assert!(normalize_alias("bad[").is_err());
    assert!(normalize_alias("bad]").is_err());
}
