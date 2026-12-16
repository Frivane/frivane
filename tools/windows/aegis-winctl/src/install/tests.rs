use super::*;
#[test]
fn install_access_matches_service_identity() {
    assert_eq!(
        InstallAccess::for_profile(false, false),
        InstallAccess::User
    );
    assert_eq!(InstallAccess::for_profile(false, true), InstallAccess::User);
    assert_eq!(
        InstallAccess::for_profile(true, false),
        InstallAccess::LocalService
    );
    assert_eq!(
        InstallAccess::for_profile(true, true),
        InstallAccess::Machine
    );
    assert_eq!(
        InstallAccess::for_install(false, false, false),
        InstallAccess::User
    );
    assert_eq!(
        InstallAccess::for_install(false, false, true),
        InstallAccess::Machine
    );
    assert_eq!(
        InstallAccess::for_install(true, false, true),
        InstallAccess::LocalService
    );
    assert_eq!(
        InstallAccess::for_install(true, true, true),
        InstallAccess::Machine
    );
}

#[test]
fn receipt_access_is_explicit_and_legacy_user_execution_refuses_elevation() {
    let root = Path::new(r"C:\\synthetic\\aegis");
    let legacy_user = InstallAccess::for_receipt(false, false, None).unwrap();
    assert_eq!(legacy_user, InstallAccess::User);
    assert!(legacy_user.validate_execution(root, true).is_err());
    assert_eq!(
        InstallAccess::for_receipt(false, false, Some(InstallAccess::Machine)).unwrap(),
        InstallAccess::Machine
    );
    assert_eq!(
        InstallAccess::for_receipt(true, false, None).unwrap(),
        InstallAccess::LocalService
    );
    assert_eq!(
        InstallAccess::for_receipt(true, true, None).unwrap(),
        InstallAccess::Machine
    );
    assert!(InstallAccess::for_receipt(true, false, Some(InstallAccess::Machine)).is_err());
    assert!(InstallAccess::for_receipt(true, true, Some(InstallAccess::LocalService)).is_err());
    assert!(InstallAccess::for_receipt(false, false, Some(InstallAccess::LocalService)).is_err());
}

#[test]
fn receipt_access_policy_round_trips_and_legacy_service_receipts_remain_admissible() {
    for (service, system_tunnel, access) in [
        (false, false, InstallAccess::User),
        (false, false, InstallAccess::Machine),
        (true, false, InstallAccess::LocalService),
        (true, true, InstallAccess::Machine),
    ] {
        let receipt = Receipt {
            schema: 1,
            manifest_sha256: "a".repeat(64),
            publisher_signature_verified: false,
            service,
            binaries: BTreeMap::new(),
            license_files: BTreeMap::new(),
            driver: BTreeMap::new(),
            system_tunnel,
            managed_online: false,
            service_name: default_service_name(),
            access_policy: Some(access),
        };
        let encoded = serde_json::to_value(&receipt).unwrap();
        let decoded: Receipt = serde_json::from_value(encoded.clone()).unwrap();
        assert_eq!(decoded.access().unwrap(), access);
        let mut legacy = encoded;
        legacy.as_object_mut().unwrap().remove("access_policy");
        let decoded: Receipt = serde_json::from_value(legacy.clone()).unwrap();
        assert_eq!(
            decoded.access().unwrap(),
            InstallAccess::for_profile(service, system_tunnel)
        );
        legacy["access_policy"] = json!("unrecognized_policy");
        assert!(serde_json::from_value::<Receipt>(legacy).is_err());
    }
}

#[test]
#[ignore = "administrator; only synthetic ACL fixture files, no service or network mutation"]
fn service_install_rejects_user_owned_parent_before_staging() {
    let temp = tempfile::tempdir().unwrap();
    let parent = temp.path().join("user-owned-parent");
    windows_file::create_private_directory(&parent, false, false).unwrap();
    let root = parent.join("new-install");
    for access in [InstallAccess::LocalService, InstallAccess::Machine] {
        assert!(access.validate_parent(&root, true).is_err());
        assert!(!root.exists());
    }
    // The ordinary per-user SOCKS install retains its original boundary.
    InstallAccess::User.validate_parent(&root, false).unwrap();
    assert!(InstallAccess::User.validate_parent(&root, true).is_err());
}

#[test]
#[ignore = "administrator; only synthetic ACL fixture files, no service or network mutation"]
fn tunnel_install_files_exclude_shared_localservice_grants() {
    let temp = tempfile::tempdir().unwrap();
    for (name, access) in [
        ("socks", InstallAccess::LocalService),
        ("tunnel", InstallAccess::Machine),
    ] {
        let root = temp.path().join(name);
        access.create_directory(&root, false).unwrap();
        for member in ["config", "state"] {
            access
                .create_directory(&root.join(member), member == "state")
                .unwrap();
        }
        for member in [
            "config/device-key.pem",
            "config/aegis.toml",
            "rollback.json",
        ] {
            let path = root.join(member);
            access.write_new(&path, b"synthetic ACL fixture").unwrap();
            access.validate_file(&path).unwrap();
            let file = fs::File::open(&path).unwrap();
            assert_eq!(
                windows_file::validate_machine_private(&file).is_ok(),
                access == InstallAccess::Machine
            );
        }
        if access == InstallAccess::Machine {
            let config = root.join("config/aegis.toml");
            access
                .replace(&config, b"synthetic upgrade fixture")
                .unwrap_err();
            // Temp ancestry is intentionally per-user. A machine rewrite
            // must reject it rather than replace installed configuration.
            assert_eq!(fs::read(&config).unwrap(), b"synthetic ACL fixture");
        }
    }
}

#[test]
#[ignore = "administrator; fresh Machine fixture directories/files only, no service or network mutation"]
fn protected_install_parent_leaves_and_replacement_use_real_windows_acls() {
    let fixture = MachineFixture::new("acl-positive");
    for (name, service, tunnel, access) in [
        ("elevated-user", false, false, InstallAccess::Machine),
        ("socks", true, false, InstallAccess::LocalService),
        ("tunnel", true, true, InstallAccess::Machine),
    ] {
        let root = fixture.path().join(name);
        assert_eq!(InstallAccess::for_install(service, tunnel, true), access);
        access.validate_parent(&root, true).unwrap();
        access.create_directory(&root, false).unwrap();
        for member in ["bin", "config", "state"] {
            access
                .create_directory(&root.join(member), member == "state")
                .unwrap();
        }
        access.validate_execution(&root, true).unwrap();
        for member in [
            "bin/aegis-client.exe",
            "config/device-key.pem",
            "config/aegis.toml",
            "install.json",
        ] {
            let path = root.join(member);
            access
                .write_new(&path, b"synthetic positive ACL fixture")
                .unwrap();
            access.validate_file(&path).unwrap();
            let file = fs::File::open(&path).unwrap();
            assert_eq!(
                windows_file::validate_machine_private(&file).is_ok(),
                access == InstallAccess::Machine
            );
        }
        let config = root.join("config/aegis.toml");
        access
            .replace(&config, b"synthetic positive replacement")
            .unwrap();
        assert_eq!(
            fs::read(&config).unwrap(),
            b"synthetic positive replacement"
        );
        access.validate_file(&config).unwrap();
        access.validate_execution(&root, true).unwrap();
        assert_eq!(
            fs::read_dir(root.join("config")).unwrap().count(),
            2,
            "replacement leaves no temporary sidecar"
        );
    }
}

#[test]
#[ignore = "administrator; synthetic profile-selected credential files only, no service or network mutation"]
fn installed_inner_tls_identity_can_be_revalidated_and_upgraded() {
    let temp = MachineFixture::new("inner-tls");
    let identity = rcgen::generate_simple_self_signed(vec!["fixture.test".into()]).unwrap();
    let cert = temp.path().join("identity.pem");
    let key = temp.path().join("identity.key");
    let private_pem = identity.key_pair.serialize_pem();
    fs::write(&cert, identity.cert.pem()).unwrap();
    windows_file::write_private_new(&key, private_pem.as_bytes(), false).unwrap();
    for system_tunnel in [false, true] {
        let access = InstallAccess::for_profile(true, system_tunnel);
        let root = temp
            .path()
            .join(if system_tunnel { "tunnel" } else { "socks" });
        access.create_directory(&root, false).unwrap();
        access
            .create_directory(&root.join("config"), false)
            .unwrap();
        let mut cfg = Settings {
            mode: Mode::Relay,
            ..Default::default()
        };
        cfg.ingress.primary = IngressPrimary::Socks5;
        cfg.ingress.allow_fallback = false;
        cfg.relay.server = "127.0.0.1:443".into();
        cfg.relay.server_name = "fixture.test".into();
        cfg.relay.ca_cert = Some(cert.clone());
        cfg.relay.transport_priority = vec![aegis_core::TunnelTransportFamily::GrpcStream];
        cfg.relay.tls_backend = aegis_core::RelayTlsBackend::Rustls;
        cfg.relay.udp_transport_priority =
            Some(vec![aegis_core::TunnelTransportFamily::GrpcDatagram]);
        cfg.relay.inner_tls = Some(aegis_core::secure_channel::ClientSettings {
            kx_floor: None,
            server_name: "fixture.test".into(),
            server_ca: cert.clone(),
            cert: cert.clone(),
            key: key.clone(),
        });
        if system_tunnel {
            cfg.windows_tunnel = Some(Default::default());
        }
        let (config, credentials) = render_settings(&mut cfg, temp.path(), &root).unwrap();
        for (name, bytes) in credentials {
            access
                .write_new(&root.join("config").join(name), &bytes)
                .unwrap();
        }
        let config_path = root.join("config/aegis.toml");
        access.write_new(&config_path, &config).unwrap();
        let installed_key = root.join("config/device-key.pem");
        assert_eq!(
            aegis_core::secret_file::read(&installed_key, 1024 * 1024).is_ok(),
            system_tunnel
        );
        // Connect/doctor revalidate in place; upgrade renders into a new root.
        for destination in [&root, &root.join("next-version")] {
            let (_, copied) = render_config(&config_path, destination).unwrap();
            assert_eq!(copied["device-key.pem"], private_pem.as_bytes());
        }
    }
    // Service-readable does not mean service-writable: inherited LS full
    // control is rejected on the opened handle by the same read policy.
    let writable = temp.path().join("service-writable");
    windows_file::create_private_directory(&writable, true, true).unwrap();
    let unsafe_key = writable.join("key");
    fs::write(&unsafe_key, private_pem.as_bytes()).unwrap();
    assert!(aegis_core::secret_file::read_config(&unsafe_key, 1024 * 1024).is_err());
}

#[test]
#[ignore = "requires AEGIS_TEST_WINCTL; invokes only a packaged test controller as an intentionally invalid client, without a service"]
fn failed_preflight_retains_owned_uninstall_path() {
    let temp = MachineFixture::new("failed-preflight");
    let controller = PathBuf::from(std::env::var_os("AEGIS_TEST_WINCTL").unwrap());
    let kit = temp.path().join("kit");
    // This real PE accepts controller commands, not client preflight.
    // Its explicit test pin authenticates the fixture, not a release.
    let built = package::build(&controller, &controller, &kit, "0".repeat(40)).unwrap();
    let mut settings = Settings {
        mode: Mode::Relay,
        ..Default::default()
    };
    settings.ingress.primary = IngressPrimary::Socks5;
    settings.ingress.allow_fallback = false;
    settings.relay.server = "127.0.0.1:9".into();
    settings.relay.server_name = "fixture.test".into();
    settings.relay.tls_backend = aegis_core::RelayTlsBackend::Rustls;
    let source = temp.path().join("input.toml");
    windows_file::write_private_new(
        &source,
        toml::to_string(&settings).unwrap().as_bytes(),
        false,
    )
    .unwrap();
    let root = temp.path().join("failed-install");
    let error = install(InstallArgs {
        device_online_bundle: None,
        authenticode: Default::default(),
        package: kit,
        trust: package::trust::TrustArgs::pinned(built["manifest_sha256"].as_str().unwrap().into()),
        config: source,
        root: root.clone(),
        service: false,
        start: false,
        service_name: default_service_name(),
    })
    .unwrap_err();
    assert!(error.to_string().contains("preflight failed"), "{error}");
    assert!(root.join("install.json").exists());
    let config = fs::read(root.join("config/aegis.toml")).unwrap();
    run(ClientArgs {
        command: ClientCommand::Uninstall {
            root: root.clone(),
            remove_driver_certificate: false,
        },
    })
    .unwrap();
    assert!(!root.join("bin/aegis-client.exe").exists());
    assert_eq!(fs::read(root.join("config/aegis.toml")).unwrap(), config);
}

#[test]
#[ignore = "requires AEGIS_TEST_CLIENT and AEGIS_TEST_WINCTL built from this checkout"]
fn real_package_install_start_and_uninstall_preserve_private_material() {
    let temp = MachineFixture::new("package-positive");
    let kit = temp.path().join("kit");
    let built = package::build(
        &PathBuf::from(std::env::var_os("AEGIS_TEST_CLIENT").unwrap()),
        &PathBuf::from(std::env::var_os("AEGIS_TEST_WINCTL").unwrap()),
        &kit,
        "0".repeat(40),
    )
    .unwrap();
    let source = temp.path().join("input.toml");
    let mut settings = Settings {
        mode: Mode::Relay,
        ..Default::default()
    };
    settings.ingress.primary = IngressPrimary::Socks5;
    settings.ingress.allow_fallback = false;
    settings.socks.listen = "127.0.0.1:0".parse().unwrap();
    settings.relay.server = "127.0.0.1:9".into();
    settings.relay.server_name = "fixture.test".into();
    settings.relay.auth_token = "0123456789abcdef".repeat(4);
    settings.relay.tls_backend = aegis_core::RelayTlsBackend::Rustls;
    windows_file::write_private_new(
        &source,
        toml::to_string(&settings).unwrap().as_bytes(),
        false,
    )
    .unwrap();
    let root = temp.path().join("installed");
    install(InstallArgs {
        device_online_bundle: None,
        authenticode: Default::default(),
        package: kit.clone(),
        trust: package::trust::TrustArgs::pinned(built["manifest_sha256"].as_str().unwrap().into()),
        config: source,
        root: root.clone(),
        service: false,
        start: false,
        service_name: default_service_name(),
    })
    .unwrap();
    let config = root.join("config/aegis.toml");
    let before = aegis_core::secret_file::read_config(&config, 1024 * 1024).unwrap();
    let started = Command::new(root.join("bin/aegis-client.exe"))
        .arg("--config")
        .arg(&config)
        .arg("--exit-on-stdin-eof")
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert!(started.status.success(), "installed client did not start");
    let state = root.join("state/preserve.bin");
    windows_file::write_private_new(&state, b"synthetic private state", false).unwrap();
    let observed = run(ClientArgs {
        command: ClientCommand::Status { root: root.clone() },
    })
    .unwrap();
    assert_eq!(observed["binaries"]["aegis-client.exe"], true);
    for _ in 0..2 {
        run(ClientArgs {
            command: ClientCommand::Uninstall {
                root: root.clone(),
                remove_driver_certificate: false,
            },
        })
        .unwrap();
    }
    assert!(!root.join("bin/aegis-client.exe").exists());
    assert_eq!(
        *aegis_core::secret_file::read_config(&config, 1024 * 1024).unwrap(),
        *before
    );
    assert_eq!(
        *aegis_core::secret_file::read(&state, 1024).unwrap(),
        b"synthetic private state"
    );
    assert!(package::verify(&kit, built["manifest_sha256"].as_str().unwrap()).is_ok());
}
#[test]
fn refuses_linux_wide_profile_before_install_mutation() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("source.toml");
    windows_file::write_private_new(
        &source,
        b"mode='relay'\n[ingress]\nprimary='wide'\nallow_fallback=false\n",
        false,
    )
    .unwrap();
    let root = temp.path().join("new");
    assert!(render_config(&source, &root).is_err());
    assert!(!root.exists());
}
#[test]
fn root_rejects_relative_and_parent_traversal() {
    assert!(validate_root(Path::new("relative")).is_err());
    assert!(validate_root(Path::new("C:\\AEGIS\\..\\Windows")).is_err());
}
