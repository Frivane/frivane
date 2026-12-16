use super::*;
use clap::Parser;

#[test]
fn emergency_command_accepts_no_root_config_or_receipt() {
    let cli = crate::Cli::try_parse_from([
        "aegis-winctl",
        "tunnel",
        "restore-internet",
        "--service-name",
        "AEGIS-Recovery-Test",
    ])
    .unwrap();
    assert!(matches!(
        cli.command,
        crate::TopCommand::Tunnel(TunnelArgs {
            command: TunnelCommand::RestoreInternet { service_name }
        }) if service_name == "AEGIS-Recovery-Test"
    ));
}

/// The reserved product identity is needed to exercise the actual operator
/// command. Refuse an existing installation; this test never needs a driver.
#[test]
#[ignore = "disposable Administrator guest, absent product protection and service, AEGIS_TEST_WINCTL; installs a test-EXE-scoped policy under the product identity"]
fn emergency_command_removes_boot_filters_without_installed_files() {
    use std::process::Command;
    let control = std::env::var_os("AEGIS_TEST_WINCTL").expect("current external winctl");
    assert_eq!(
        firewall::status().unwrap(),
        0,
        "existing product protection"
    );
    assert_eq!(service::query("AegisClient").unwrap()["exists"], false);
    let absent = format!("AEGIS-Recovery-Test-{}", std::process::id());
    assert_eq!(service::query(&absent).unwrap()["exists"], false);
    let exe = std::env::current_exe().unwrap();
    struct Cleanup;
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = firewall::disconnect();
        }
    }
    let _cleanup = Cleanup;
    let permit =
        firewall::install(0, &exe, &["192.0.2.1:443".parse().unwrap()], Some(&exe)).unwrap();
    drop(permit);
    let state = firewall::inspect(None).unwrap();
    // Isolated policy keeps every planned block, narrowed to TEST-NET where
    // a layer cannot carry the test executable's identity.
    use aegis_core::windows_tunnel_filter_plan as filter_plan;
    assert_eq!(state.boot_blocks, filter_plan::boot_block_count());
    assert_eq!(
        state.persistent_blocks,
        filter_plan::persistent_block_count()
    );
    for _ in 0..2 {
        let result = Command::new(&control)
            .args(["tunnel", "restore-internet", "--service-name", &absent])
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let value: Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(value["protection_removed"], true);
        assert_eq!(value["routes_recovered"], false);
        assert_eq!(firewall::status().unwrap(), 0);
    }
}
