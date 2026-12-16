//! Installed LocalService lifecycle without an adapter or external relay.
use super::*;

struct Fixture {
    service_name: String,
    kit: PathBuf,
    pin: String,
    source: PathBuf,
    directory: tempfile::TempDir,
}

impl Fixture {
    fn new(label: &str) -> Self {
        assert!(crate::is_elevated());
        let directory = tempfile::tempdir_in(std::env::var_os("ProgramData").unwrap()).unwrap();
        let root = directory.path();
        let service_name = format!("AegisSocks{label}{}", std::process::id());
        assert_eq!(service::query(&service_name).unwrap()["exists"], false);
        let kit = root.join("kit");
        let built = package::build(
            &PathBuf::from(std::env::var_os("AEGIS_TEST_CLIENT").unwrap()),
            &PathBuf::from(std::env::var_os("AEGIS_TEST_WINCTL").unwrap()),
            &kit,
            "1".repeat(40),
        )
        .unwrap();
        let mut settings = Settings {
            mode: Mode::Relay,
            ..Default::default()
        };
        settings.ingress.primary = IngressPrimary::Socks5;
        settings.ingress.allow_fallback = false;
        settings.ingress.wide.enabled = false;
        // A real installation has one fixed port, and the version being
        // replaced still holds it while the next one is staged.
        settings.socks.listen = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|free| free.local_addr())
            .unwrap();
        settings.relay.server = "127.0.0.1:9".into();
        settings.relay.server_name = "fixture.test".into();
        settings.relay.auth_token = "0123456789abcdef".repeat(4);
        settings.relay.tls_backend = aegis_core::RelayTlsBackend::Rustls;
        let source = root.join("input.toml");
        windows_file::write_private_new(
            &source,
            toml::to_string(&settings).unwrap().as_bytes(),
            false,
        )
        .unwrap();
        Self {
            service_name,
            kit,
            pin: built["manifest_sha256"].as_str().unwrap().to_owned(),
            source,
            directory,
        }
    }

    fn install(&self, version: &str) -> PathBuf {
        let root = self.directory.path().join(version);
        install(InstallArgs {
            device_online_bundle: None,
            authenticode: Default::default(),
            package: self.kit.clone(),
            trust: package::trust::TrustArgs::pinned(self.pin.clone()),
            config: self.source.clone(),
            root: root.clone(),
            service: true,
            start: true,
            service_name: self.service_name.clone(),
        })
        .unwrap();
        assert_eq!(self.state(), "RUNNING");
        root
    }

    fn upgrade(&self, from: &Path, version: &str) -> PathBuf {
        let root = self.directory.path().join(version);
        upgrade::run(
            from.to_path_buf(),
            self.kit.clone(),
            package::trust::TrustArgs::pinned(self.pin.clone()),
            Default::default(),
            root.clone(),
        )
        .unwrap();
        self.assert_active(&root);
        root
    }

    fn state(&self) -> Value {
        service::query(&self.service_name).unwrap()["state"].clone()
    }

    fn assert_active(&self, root: &Path) {
        service::require_binary_in(&self.service_name, &root.join("bin/aegis-client.exe")).unwrap();
        assert_eq!(self.state(), "RUNNING");
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = service::run(ServiceCommand::Uninstall(ServiceNameArg {
            service_name: self.service_name.clone(),
        }));
    }
}

fn uninstall(root: &Path) -> Result<Value, WinctlError> {
    run(ClientArgs {
        command: ClientCommand::Uninstall {
            root: root.to_path_buf(),
            remove_driver_certificate: false,
        },
    })
}

fn assert_no_programs(root: &Path) {
    assert!(!root.join("bin/aegis-client.exe").exists());
    assert!(!root.join("bin/aegis-winctl.exe").exists());
}

#[test]
#[ignore = "administrator, AEGIS_TEST_CLIENT/WINCTL; isolated LocalService, no driver or external traffic"]
fn socks_service_upgrade_rollback_and_uninstall() {
    let fixture = Fixture::new("Lifecycle");
    let v1 = fixture.install("v1");
    assert_eq!(
        receipt(&v1).unwrap().access().unwrap(),
        InstallAccess::LocalService
    );
    let state = v1.join("state/retained.txt");
    windows_file::write_private_new(&state, b"synthetic retained state", true).unwrap();
    let original_config =
        aegis_core::secret_file::read_config(&v1.join("config/aegis.toml"), 1024 * 1024).unwrap();
    operator::disconnect(&v1).unwrap();
    assert_eq!(fixture.state(), "STOPPED");
    operator::connect(&v1).unwrap();
    let v2 = fixture.upgrade(&v1, "v2");
    run(ClientArgs {
        command: ClientCommand::Rollback { root: v2.clone() },
    })
    .unwrap();
    fixture.assert_active(&v1);
    for version in [&v1, &v2] {
        uninstall(version).unwrap();
        assert_no_programs(version);
    }
    assert_eq!(
        service::query(&fixture.service_name).unwrap()["exists"],
        false
    );
    assert_eq!(
        *aegis_core::secret_file::read_config(&v1.join("config/aegis.toml"), 1024 * 1024).unwrap(),
        *original_config
    );
    assert_eq!(
        aegis_core::secret_file::read_config(&state, 1024)
            .unwrap()
            .as_slice(),
        b"synthetic retained state"
    );
    // Product uninstall deliberately preserves private material; the fixture
    // directory is removed with its guard after SCM and binary removal.
}

#[test]
#[ignore = "administrator, AEGIS_TEST_CLIENT/WINCTL; isolated LocalService, no driver or external traffic"]
fn uninstalling_the_previous_version_keeps_the_active_service() {
    let fixture = Fixture::new("Inactive");
    let v1 = fixture.install("v1");
    let v2 = fixture.upgrade(&v1, "v2");
    let result = uninstall(&v1).unwrap();
    assert_eq!(result["active_version_kept"], true);
    assert_no_programs(&v1);
    fixture.assert_active(&v2);
    assert_eq!(uninstall(&v2).unwrap()["active_version_kept"], false);
    assert_no_programs(&v2);
    assert_eq!(
        service::query(&fixture.service_name).unwrap()["exists"],
        false
    );
}

#[test]
#[ignore = "administrator, AEGIS_TEST_CLIENT/WINCTL; isolated LocalService, no driver or external traffic"]
fn an_installation_without_its_client_program_can_be_uninstalled() {
    let fixture = Fixture::new("Damaged");
    let v1 = fixture.install("v1");
    operator::disconnect(&v1).unwrap();
    remove_verified_binary(
        &v1.join("bin/aegis-client.exe"),
        Instant::now() + Duration::from_secs(60),
    )
    .unwrap();
    uninstall(&v1).unwrap();
    assert_no_programs(&v1);
    assert_eq!(
        service::query(&fixture.service_name).unwrap()["exists"],
        false
    );
}
