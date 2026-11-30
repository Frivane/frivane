use super::*;
use crate::profile::{self, Carriers, ProductMode, ProfileOffer};

fn proposed(carriers: Carriers) -> Vec<u8> {
    profile::profile_bytes(
        ProductMode::FullWideTun,
        "192.0.2.1".parse().unwrap(),
        443,
        9445,
        22,
        ProfileOffer::current(carriers),
        Lang::En,
    )
    .unwrap()
}

fn materials() -> Value {
    let wire = base64::engine::general_purpose::STANDARD
        .encode(br#"{"version":1,"server_names":["192.0.2.1","192.0.2.1","192.0.2.1"],"secure_grpc_path":"/examplePRIVATEpath12345","enrollment_grpc_path":"/differentEnrollmentMount456"}"#);
    serde_json::json!({"wire_b64": wire, "server_names": [
        "192.0.2.1", "192.0.2.1", "192.0.2.1"
    ]})
}

#[test]
fn new_tcp_and_quic_profiles_use_installed_names_at_every_tls_boundary() {
    for carriers in [Carriers::TcpOnly, Carriers::Quic] {
        let profile = bind_profile(proposed(carriers), &materials(), "install", Lang::En).unwrap();
        let profile: Value = serde_json::from_slice(&profile).unwrap();
        let names = materials()["server_names"].as_array().unwrap().clone();
        assert_eq!(profile["outer_server_name"], names[0]);
        assert_eq!(profile["inner_server_name"], names[1]);
        assert_eq!(profile["enrollment"]["outer_server_name"], names[0]);
        assert_eq!(profile["enrollment"]["inner_server_name"], names[2]);
        assert_eq!(
            profile["enrollment"]["authority_server"],
            profile["relay_server"]
        );
        assert_eq!(
            profile["enrollment"]["grpc_path"],
            "/differentEnrollmentMount456"
        );
        for endpoint in profile["relay_endpoints"].as_array().unwrap() {
            assert_eq!(endpoint["server_name"], names[0]);
        }
        assert!(!String::from_utf8(serde_json::to_vec(&profile).unwrap())
            .unwrap()
            .contains("own.aegis.invalid"));
    }
}

#[test]
fn update_preserves_legacy_and_random_profile_bytes_and_digest_exactly() {
    for carriers in [Carriers::TcpOnly, Carriers::Quic] {
        let legacy = proposed(carriers);
        let random = bind_profile(legacy.clone(), &materials(), "install", Lang::En).unwrap();
        for profile in [legacy, random] {
            let mut old = b" \n".to_vec();
            old.extend(profile);
            old.extend(b"\n");
            let input = serde_json::json!({"profile_b64": base64::engine::general_purpose::STANDARD.encode(&old)});
            let updated = bind_profile(proposed(carriers), &input, "update", Lang::En).unwrap();
            assert_eq!(updated, old);
            assert_eq!(
                profile::profile_digest(&updated, b"same-ca"),
                profile::profile_digest(&old, b"same-ca")
            );
        }
    }
}

#[test]
fn missing_invalid_duplicate_names_or_changed_update_fail_closed() {
    for value in [
        serde_json::json!({}),
        serde_json::json!({"server_names": ["a", "b", "c"]}),
        serde_json::json!({"server_names": ["192.0.2.1", "192.0.2.2", "192.0.2.1"]}),
    ] {
        assert!(bind_profile(proposed(Carriers::TcpOnly), &value, "install", Lang::En).is_err());
    }
    let mut changed: Value = serde_json::from_slice(&proposed(Carriers::TcpOnly)).unwrap();
    changed["relay_server"] = "192.0.2.99:443".into();
    let input = serde_json::json!({"profile_b64": base64::engine::general_purpose::STANDARD.encode(serde_json::to_vec(&changed).unwrap())});
    assert!(bind_profile(proposed(Carriers::TcpOnly), &input, "update", Lang::En).is_err());
    assert!(bind_profile(
        proposed(Carriers::TcpOnly),
        &serde_json::json!({}),
        "update",
        Lang::En
    )
    .is_err());
}

#[test]
fn route_metadata_version_size_and_mount_fail_closed_without_a_public_path_fallback() {
    for wire in [
        serde_json::json!({"version":2,"secure_grpc_path":"/validButUnsupported123"}),
        serde_json::json!({"version":1,"secure_grpc_path":"/tunnel.v1.Channel/Connect"}),
        serde_json::json!({"version":1,"secure_grpc_path":null}),
    ] {
        let mut input = materials();
        input["wire_b64"] = base64::engine::general_purpose::STANDARD
            .encode(serde_json::to_vec(&wire).unwrap())
            .into();
        assert!(bind_profile(proposed(Carriers::TcpOnly), &input, "install", Lang::En).is_err());
    }
    let mut input = materials();
    input["wire_b64"] = "a".repeat(2049).into();
    assert!(bind_profile(proposed(Carriers::TcpOnly), &input, "install", Lang::En).is_err());
}

/// Mandatory builder contract: actual installer producer -> actual server renderer.
/// Not a default unit PASS when the required exact-source executable is absent.
#[cfg(unix)]
#[test]
#[ignore = "requires exact-source server binary; run the documented builder contract explicitly"]
fn generated_installer_profiles_pass_server_same_tuple_transport() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    let server = std::path::PathBuf::from(
        std::env::var("AEGIS_TEST_OWN_SERVER_BINARY").expect("set exact-source server binary"),
    );
    assert!(server.is_absolute() && server.is_file());
    let expected = std::env::var("AEGIS_TEST_EXPECTED_SOURCE_SHA").expect("set exact source SHA");
    assert!(expected.len() == 40 && expected.bytes().all(|b| b.is_ascii_hexdigit()));
    let version = Command::new(&server).arg("--version").output().unwrap();
    assert!(version.status.success());
    assert!(String::from_utf8_lossy(&version.stdout).contains(expected.as_str()));
    let fixture = tempfile::tempdir().unwrap();
    let bundle = fixture.path().canonicalize().unwrap().join("etc/bundle");
    std::fs::create_dir_all(&bundle).unwrap();
    let file = bundle.join("profile.json");
    let render = || {
        Command::new(&server)
            .arg("installer-wire-transport")
            .arg("--profile")
            .arg(&file)
            .args(["--authority-port", "9445"])
            .output()
            .unwrap()
    };
    let mut checked = 0;
    for carriers in [Carriers::TcpOnly, Carriers::Quic] {
        // These are the very functions called by install::drive, not a JSON model.
        let bytes = bind_profile(proposed(carriers), &materials(), "install", Lang::En).unwrap();
        let mut value: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["enrollment"]["outer_server_name"], "192.0.2.1");
        assert_eq!(
            value["enrollment"]["authority_server"],
            value["relay_server"]
        );
        std::fs::write(&file, &bytes).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let output = render();
        assert!(
            output.status.success(),
            "server rejected an actual generated profile"
        );
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.contains("[transport.own_enrollment]"));
        assert!(text.contains("127.0.0.1:9445"));
        assert!(text.contains("192.0.2.1"));
        // The renderer must still reject a genuinely incomplete generated profile.
        assert!(value["enrollment"]
            .as_object_mut()
            .unwrap()
            .remove("outer_server_name")
            .is_some());
        std::fs::write(&file, serde_json::to_vec(&value).unwrap()).unwrap();
        let rejected = render();
        assert!(!rejected.status.success());
        assert!(
            String::from_utf8_lossy(&rejected.stderr).contains("enrollment forwarding rejected")
        );
        checked += 1;
    }
    assert_eq!(checked, 2);
}
