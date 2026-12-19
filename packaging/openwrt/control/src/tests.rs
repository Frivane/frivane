use crate::manager::{self, Description, Manager};
use crate::{invitation, package};

#[test]
fn egress_has_only_explicit_endpoints_and_no_invented_udp() {
    let value: toml::Value = toml::from_str(
        "[relay]\nserver='192.0.2.1:443'\n[[relay.endpoints]]\nserver='192.0.2.2:8443'\n",
    )
    .unwrap();
    let pins = crate::egress::pins(&value).unwrap();
    assert_eq!(pins.as_array().unwrap().len(), 2);
    assert!(pins
        .as_array()
        .unwrap()
        .iter()
        .all(|p| p["protocol"] == "tcp"));
    for endpoint in [
        "relay.example.invalid:443",
        "127.0.0.1:443",
        "0.0.0.0:443",
        "192.0.2.1:53",
    ] {
        let value: toml::Value =
            toml::from_str(&format!("[relay]\nserver='{endpoint}'\n")).unwrap();
        assert!(crate::egress::pins(&value).is_err());
    }
}

#[test]
fn router_config_preserves_relay_and_disables_direct_fallback() {
    let mut value: toml::Value = toml::from_str(
        "mode='direct'\n[relay]\nserver='192.0.2.1:443'\n[ingress]\nallow_fallback=true\n[ingress.wide]\nipv6_tun_carried=true\n"
    ).unwrap();
    crate::config::router(&mut value).unwrap();
    assert_eq!(value["mode"].as_str(), Some("relay"));
    assert_eq!(value["relay"]["server"].as_str(), Some("192.0.2.1:443"));
    assert_eq!(value["ingress"]["allow_fallback"].as_bool(), Some(false));
    assert_eq!(
        value["ingress"]["wide"]["ipv6_tun_carried"].as_bool(),
        Some(false)
    );
    assert_eq!(
        value["ingress"]["wide"]["platform_backend"].as_str(),
        Some("linux_tproxy")
    );
}

#[test]
fn runtime_relocates_local_paths_only() {
    let mut value: toml::Value = toml::from_str(
        "key='/etc/aegis/identity/device.key'\nserver='192.0.2.1:443'\nother='/etc/aegis-other/file'\n"
    ).unwrap();
    crate::runtime::relocate(&mut value);
    assert_eq!(
        value["key"].as_str(),
        Some("/var/run/aegis/client/identity/device.key")
    );
    assert_eq!(value["server"].as_str(), Some("192.0.2.1:443"));
    assert_eq!(value["other"].as_str(), Some("/etc/aegis-other/file"));
}

#[test]
fn deletion_requires_explicit_disabled_and_observed_open() {
    assert!(package::is_open(b"0\n", br#"{"status":"open"}"#));
    for state in ["closed", "protected", "error", "", "Open"] {
        let value = serde_json::json!({"status": state}).to_string();
        assert!(!package::is_open(b"0\n", value.as_bytes()));
    }
    for enabled in [b"1\n".as_slice(), b"", b"0", b"false\n"] {
        assert!(!package::is_open(enabled, br#"{"status":"open"}"#));
    }
    for malformed in [b"{}".as_slice(), b"null", b"open", b"{", b"[]"] {
        assert!(!package::is_open(b"0\n", malformed));
    }
}

#[test]
fn update_exception_accepts_only_the_wrapper_upgrade_shape() {
    assert!(package::upgrade_argv(b"control\0upgrade\0/tmp/aegis.apk\0"));
    assert!(package::upgrade_argv(
        b"control\0upgrade\0--allow-untrusted\0/tmp/aegis.apk\0"
    ));
    assert!(!package::upgrade_argv(
        b"control\0upgrade\0--purge\0/tmp/aegis.apk\0"
    ));
    for argv in [
        b"control\0remove\0/tmp/aegis.apk\0".as_slice(),
        b"control\0upgrade\0relative.apk\0",
        b"control\0upgrade\0/tmp/a.apk\0extra\0",
        b"control\0upgrade\0/tmp/a.apk",
        b"control\0apk-guard\0pre-commit\0",
    ] {
        assert!(!package::upgrade_argv(argv));
    }
}

#[test]
fn invitation_errors_do_not_echo_secret_input() {
    let marker = "PRIVATE-TEST-MARKER";
    for bytes in [
        marker.as_bytes().to_vec(),
        format!("{{\"invitation\":\"{marker}\"}}").into_bytes(),
        vec![b'x'; invitation::MAX_BYTES + 1],
    ] {
        let error = invitation::parse(&bytes).err().unwrap().to_string();
        assert!(!error.contains(marker));
    }
}

#[test]
fn linux_parser_is_reused_and_accepts_only_canonical_v1_envelope() {
    let value = serde_json::json!({
        "bundle": {"bundle.json": "{\"product_mode\":\"full-wide-tun\"}",
            "device-ca.pem": "test-public", "inner-ca.pem": "test-public", "outer-ca.pem": "test-public"},
        "device_id": "router-test", "invitation": "a".repeat(64), "schema": "aegis_device_invite_v1"
    });
    let raw = serde_json::to_vec(&value).unwrap();
    let parsed = invitation::parse(&raw).unwrap();
    assert_eq!(parsed.device_id, "router-test");
    assert_eq!(parsed.members.len(), 4);
    let pretty = serde_json::to_vec_pretty(&value).unwrap();
    assert!(invitation::parse(&pretty).is_err());
    let mut invalid = value;
    invalid["device_id"] = "../other".into();
    assert!(invitation::parse(&serde_json::to_vec(&invalid).unwrap()).is_err());
}

#[test]
fn upgrade_space_is_counted_on_the_writable_partition() {
    let ext4 = "/dev/root / ext4 rw,noatime 0 0\ntmpfs /tmp tmpfs rw 0 0\n";
    let squash = concat!(
        "/dev/root /rom squashfs ro 0 0\n/dev/ubi0_1 /overlay ubifs rw 0 0\n",
        "overlayfs:/overlay / overlay rw 0 0\n"
    );
    let found = |mounts| package::writable(mounts).unwrap();
    assert_eq!(found(ext4), ("/".into(), "ext4".into()));
    assert_eq!(found(squash), ("/overlay".into(), "ubifs".into()));
    assert!(package::writable("").is_none());
    // Несжимающий раздел вмещает распакованную версию, сжимающий — хотя бы APK.
    let apk = |kind, installed| package::needed(Manager::Apk, kind, installed, 16);
    assert_eq!(apk("ext4", Some(40)), Some(40));
    assert_eq!(apk("f2fs", Some(40)), Some(40));
    assert_eq!(apk("ubifs", Some(40)), Some(16));
    assert_eq!(apk("ext4", None), None);
    assert_eq!(apk("ext4", Some(0)), None);
    // opkg сверяет полный размер сам и на сжимающем разделе тоже.
    for kind in ["ext4", "ubifs", "jffs2"] {
        let opkg = |installed| package::needed(Manager::Opkg, kind, installed, 16);
        assert_eq!(opkg(Some(40)), Some(40));
        assert_eq!(opkg(None), None);
    }
}

#[test]
fn package_manager_must_be_unambiguous() {
    assert_eq!(Manager::choose(true, false).unwrap(), Manager::Apk);
    assert_eq!(Manager::choose(false, true).unwrap(), Manager::Opkg);
    assert!(Manager::choose(true, true).is_err());
    assert!(Manager::choose(false, false).is_err());
    // Между apk и его hook нет оболочки; у opkg их две: sh -c и сам prerm.
    assert_eq!(Manager::Apk.shells(), 0);
    assert_eq!(Manager::Opkg.shells(), 2);
    assert!(Manager::Apk.verifies_files());
    assert!(!Manager::Opkg.verifies_files());
}

#[test]
fn package_description_is_read_from_both_formats() {
    let expected = Description {
        name: "aegis".into(),
        installed: Some(44_012_690),
    };
    let dump = r#"{"info":{"name":"aegis","installed-size":44012690}}"#;
    assert_eq!(manager::from_dump(dump).unwrap(), expected);
    let control = "Package: aegis\nVersion: 0.3.51-r1\nInstalled-Size: 44012690\nDescription: Frivane\n Package: other\n";
    assert_eq!(manager::from_control(control).unwrap(), expected);
    for ambiguous in ["", "Version: 1\n", "Package: aegis\nPackage: other\n"] {
        assert!(manager::from_control(ambiguous).is_err());
    }
    let unsized_package = manager::from_control("Package: aegis\nInstalled-Size: x\n").unwrap();
    assert_eq!(unsized_package.installed, None);
    assert!(manager::from_dump("{").is_err());
}

#[test]
fn install_command_keeps_the_signature_choice_explicit() {
    let arguments = |manager: Manager, untrusted, luci| {
        let command = manager.install("/tmp/aegis.pkg".as_ref(), untrusted, luci);
        let words: Vec<_> = command
            .get_args()
            .map(|word| word.to_string_lossy().into_owned())
            .collect();
        words.join(" ")
    };
    assert_eq!(
        arguments(Manager::Apk, false, false),
        "add --upgrade /tmp/aegis.pkg frivane"
    );
    assert_eq!(
        arguments(Manager::Apk, true, false),
        "--allow-untrusted add --upgrade /tmp/aegis.pkg frivane"
    );
    assert_eq!(
        arguments(Manager::Apk, false, true),
        "add --upgrade /tmp/aegis.pkg luci-app-frivane luci-app-aegis"
    );
    assert_eq!(
        arguments(Manager::Opkg, true, false),
        "install /tmp/aegis.pkg"
    );
}

#[test]
fn running_client_keeps_its_runtime_directory() {
    use std::os::unix::fs::symlink;
    let root = std::env::temp_dir().join(format!("aegis-proc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("self")).unwrap();
    std::fs::create_dir_all(root.join("41")).unwrap();
    symlink("/usr/bin/other", root.join("41/exe")).unwrap();
    symlink(crate::CLIENT, root.join("self/exe")).unwrap();
    let client = std::path::Path::new(crate::CLIENT);
    assert!(
        !crate::runtime::client_running(&root, client),
        "только числовые PID и только клиент"
    );
    std::fs::create_dir_all(root.join("4242")).unwrap();
    symlink(crate::CLIENT, root.join("4242/exe")).unwrap();
    assert!(crate::runtime::client_running(&root, client));
    assert!(!crate::runtime::client_running(
        &root.join("absent"),
        client
    ));
    std::fs::remove_dir_all(&root).unwrap();
}
