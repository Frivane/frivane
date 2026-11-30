use super::*;

#[test]
fn complete_unit_inventory_accepts_only_without_cloud_names() {
    manager_inventory(b"systemd-journald.service enabled enabled\nssh.service static -\n").unwrap();
    for name in [
        "cloud-init.service",
        "cloudinit.service",
        "cloud-config.target",
        "cloud-final.service",
        "ds-identify.service",
        "hook-hotplug.service",
    ] {
        assert_eq!(
            manager_inventory(format!("{name} disabled enabled\n").as_bytes())
                .unwrap_err()
                .code,
            "cloud_init_present"
        );
    }
}

#[test]
fn empty_or_malformed_manager_output_cannot_prove_absence() {
    for raw in [
        b"".as_slice(),
        b" \n",
        b"error\n",
        b"/foreign.service enabled\n",
        &[255],
    ] {
        assert_eq!(manager_inventory(raw).unwrap_err().code, "pid1_unproved");
    }
}
