use super::*;

#[test]
fn f32_writer_admits_live_and_closed_owner_but_no_transition_or_old_boot() {
    let mut state = json!({"status":"active", "owner_boot_id":"this-boot",
        "ip_families":["ipv4"],"lan":[{"interface":"eth1","cidr":"192.0.2.0/24"}],"listen_port":15080});
    let expected = scope(&state, "this-boot").unwrap();
    state["status"] = json!("closed");
    assert_eq!(scope(&state, "this-boot").unwrap(), expected);
    assert!(scope(&state, "other-boot").is_err());
    for phase in [
        "preparing_active",
        "preparing_closed",
        "closing_units",
        "foreign",
    ] {
        state["status"] = json!(phase);
        assert!(scope(&state, "this-boot").is_err());
    }
    state["status"] = json!("active");
    state["listen_port"] = json!(15081);
    assert_ne!(scope(&state, "this-boot").unwrap(), expected);
}

#[test]
fn f32_write_path_is_narrow_and_identical_to_existing_controller_quoting() {
    assert_eq!(
        dropin(Path::new("/var/lib/device identities/50%")).unwrap(),
        "[Service]\nReadWritePaths=\"/var/lib/device identities/50%%\"\n"
    );
    for path in [
        "/",
        "/tmp/identity",
        "/var/lib/aegis/identity",
        "/var/lib/aegis-install/identity",
        "/var/lib/../etc",
        "/var/lib/device//identity",
        "/var/lib/device/",
        "/var/lib/device\n",
    ] {
        assert!(identity_path(Path::new(path)).is_err(), "{path}");
    }
}
