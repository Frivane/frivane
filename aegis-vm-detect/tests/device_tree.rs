use aegis_vm_detect::{assess, collect};
use std::fs;

#[test]
fn arm_generic_virt_is_not_falsely_named_qemu_without_fw_cfg() {
    let root = tempfile::tempdir().unwrap();
    let tree = root.path().join("sys/firmware/devicetree/base");
    fs::create_dir_all(&tree).unwrap();
    fs::write(tree.join("compatible"), b"linux,dummy-virt\0").unwrap();
    let generic = assess(collect(root.path(), None, &[]));
    assert_eq!(
        generic.hypervisor.as_deref(),
        Some("Virtual machine (unknown hypervisor)")
    );
    assert!(generic.prefer_tcp);
    fs::create_dir(tree.join("fw-cfg@9020000")).unwrap();
    fs::write(
        tree.join("fw-cfg@9020000/compatible"),
        b"qemu,fw-cfg-mmio\0",
    )
    .unwrap();
    assert_eq!(
        assess(collect(root.path(), None, &[]))
            .hypervisor
            .as_deref(),
        Some("QEMU/KVM")
    );
}
