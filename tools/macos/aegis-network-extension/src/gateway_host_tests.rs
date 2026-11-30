use super::*;
use crate::gateway_scope::Authority;

#[test]
fn gateway_host_parses_only_the_exact_verbs() {
    let parse = |args: &[&str]| parse_gateway_args(args);
    assert_eq!(
        parse(&["--gateway-status"]),
        Some(Ok(GatewayCommand::Status))
    );
    assert_eq!(
        parse(&["--gateway-disable"]),
        Some(Ok(GatewayCommand::Disable))
    );
    let Some(Ok(GatewayCommand::Enable { scope, interface })) = parse(&[
        "--gateway-enable",
        "bridge100",
        "192.168.64.0/24,192.168.64.128/25",
    ]) else {
        panic!("enable parses");
    };
    assert_eq!(interface, "bridge100");
    let parsed = GatewayScope::parse(&scope).unwrap();
    assert_eq!(parsed.schema, 1);
    assert_eq!(parsed.lan.client_cidrs.len(), 2);
    assert_eq!(scope, parsed.to_file_json().into_bytes());
    for (args, code) in [
        (&["--gateway-status", "x"][..], "gateway_operand_refused"),
        (
            &["--gateway-disable", "--force"][..],
            "gateway_operand_refused",
        ),
        (&["--gateway-enable"][..], "gateway_enable_operands"),
        (
            &["--gateway-enable", "bridge100"][..],
            "gateway_enable_operands",
        ),
        (
            &["--gateway-enable", "bridge100", "192.168.64.0/24", "--mac"][..],
            "gateway_enable_operands",
        ),
        (
            &["--gateway-enable", "--mac", "192.168.64.0/24"][..],
            "gateway_enable_operands",
        ),
        (
            &["--gateway-enable", "en0", "192.168.64.0/24"][..],
            "lan_interface_not_sharing_bridge",
        ),
        (
            &["--gateway-enable", "bridge100", "203.0.113.60/24"][..],
            "client_scope_not_private_ipv4",
        ),
        (
            &["--gateway-enable", "bridge100", "192.168.64.1/24"][..],
            "cidr_host_bits_set",
        ),
        (
            &["--gateway-enable", "bridge100", "192.168.64.0/24,"][..],
            "cidr_malformed",
        ),
        (
            &[
                "--gateway-enable",
                "bridge100",
                "192.168.64.0/24,192.168.64.0/24",
            ][..],
            "client_scope_duplicate",
        ),
    ] {
        assert_eq!(parse(args), Some(Err(code)), "{args:?}");
    }
    assert_eq!(parse(&["--status"]), None);
    assert_eq!(parse(&[]), None);
}

#[test]
fn gateway_host_registration_steps() {
    assert_eq!(Registration::from_raw(0), Registration::NotRegistered);
    assert_eq!(Registration::from_raw(1), Registration::Enabled);
    assert_eq!(Registration::from_raw(2), Registration::RequiresApproval);
    assert_eq!(Registration::from_raw(3), Registration::NotFound);
    assert_eq!(Registration::from_raw(9), Registration::Unknown(9));
    assert_eq!(
        registration_step(Registration::Enabled),
        RegistrationStep::Proceed
    );
    assert_eq!(
        registration_step(Registration::NotRegistered),
        RegistrationStep::Register
    );
    assert_eq!(
        registration_step(Registration::RequiresApproval),
        RegistrationStep::AwaitApproval
    );
    assert_eq!(
        registration_step(Registration::NotFound),
        RegistrationStep::Missing
    );
    assert_eq!(
        registration_step(Registration::Unknown(9)),
        RegistrationStep::Missing
    );
}

fn status(state: &str) -> HelperStatus {
    HelperStatus {
        state: state.into(),
        reason: "provider_gate_open".into(),
        scope_sha256: None,
        authority: Some(Authority::LocalAdministrator),
        lan: Some("bridge100:23:192.168.64.1/24".into()),
        clients: vec!["192.168.64.0/24".into()],
        tunnel: Some("utun6:31:1280".into()),
        kernel_build: "25D2128".into(),
        build_status: "candidate".into(),
        forwarding_v4: 0,
        forwarding_v6: 0,
        pf_enabled: true,
        tamper: 0,
        mac_scope_enforceable: false,
    }
}

#[test]
fn gateway_host_exit_code_table() {
    let cases: Vec<(Result<HelperReply, &'static str>, i32)> = vec![
        (Ok(HelperReply::Status(status("admitted"))), 0),
        (Ok(HelperReply::Status(status("closed"))), 0),
        (Ok(HelperReply::Status(status("off"))), 0),
        (
            Ok(HelperReply::Status(status("locked"))),
            EXIT_GATEWAY_LOCKED,
        ),
        (
            Ok(HelperReply::Refused("os_build_not_allowlisted".into())),
            EXIT_GATEWAY_REFUSED,
        ),
        (
            Ok(HelperReply::Refused(
                "client_scope_outside_lan_subnet".into(),
            )),
            EXIT_GATEWAY_REFUSED,
        ),
        (
            Ok(HelperReply::Refused("gateway_authorization_denied".into())),
            crate::host_lifecycle::EXIT_AUTHORIZATION_REFUSED,
        ),
        (Err("xpc_unavailable"), EXIT_GATEWAY_HELPER_UNAVAILABLE),
        (
            Err("peer_requirement_not_set"),
            EXIT_GATEWAY_HELPER_UNAVAILABLE,
        ),
        (
            Err("reply_malformed"),
            crate::host_lifecycle::EXIT_XPC_REFUSED,
        ),
    ];
    for (reply, code) in cases {
        assert_eq!(reply_exit(&reply), code, "{reply:?}");
    }
    // The new codes do not collide with the host's existing ones.
    let ours = [
        EXIT_GATEWAY_REFUSED,
        EXIT_GATEWAY_HELPER_UNAVAILABLE,
        EXIT_GATEWAY_APPROVAL_REQUIRED,
        EXIT_GATEWAY_REGISTRATION_FAILED,
        EXIT_GATEWAY_LOCKED,
    ];
    use crate::host_lifecycle::*;
    for existing in [
        EXIT_USAGE,
        EXIT_ACTIVATION_FAILED,
        EXIT_DEACTIVATION_FAILED,
        EXIT_FILTER_FAILED,
        EXIT_ENROLL_PACKAGE_REFUSED,
        EXIT_ENROLL_RECOVERY_REQUIRED,
        EXIT_ENROLL_PROFILE_DEFERRED,
        EXIT_XPC_REFUSED,
        EXIT_AUTHORIZATION_REFUSED,
        EXIT_XPC_UNAVAILABLE,
        EXIT_XPC_TIMEOUT,
        EXIT_IMPORT_COMMIT_UNKNOWN,
    ] {
        assert!(!ours.contains(&existing), "{existing}");
    }
}

#[test]
fn gateway_host_status_lines() {
    assert_eq!(
        status_line(Registration::RequiresApproval, None),
        "gateway registration:requires_approval"
    );
    let line = status_line(Registration::Enabled, Some(&status("admitted")));
    assert_eq!(
        line,
        "gateway registration:enabled state:admitted reason:provider_gate_open lan:bridge100:23:192.168.64.1/24 tunnel:utun6:31:1280 clients:192.168.64.0/24 authority:local_administrator build:25D2128/candidate forwarding:0/0 pf:on tamper:0 mac_scope:not_enforceable"
    );
    let mut off = status("off");
    off.lan = None;
    off.tunnel = None;
    off.clients.clear();
    off.authority = None;
    assert!(status_line(Registration::Enabled, Some(&off))
        .contains("lan:- tunnel:- clients:- authority:-"));
    assert!(approval_hint().contains("Login Items"));
}

/// The names the helper, the host, the assembler, the packaging script
/// and the uninstaller use for the gateway are one set.
#[test]
fn gateway_host_names_match_the_packaging() {
    let assembler = include_str!("../assemble-unsigned.py");
    assert!(assembler.contains("GATEWAY_LABEL='dev.aegis.macos.Gateway'"));
    assert!(assembler.contains("GATEWAY_EXE='aegis-gateway-helper'"));
    let script = include_str!("../packaging/build-sign-notarize.sh");
    assert!(script.contains("GATEWAY_ID=dev.aegis.macos.Gateway GATEWAY_EXE=aegis-gateway-helper"));
    let uninstall = include_str!("../packaging/uninstall-app.sh");
    assert!(uninstall.contains("\"/Library/Application Support/AEGIS/gateway-journal.json\""));
    assert!(uninstall.contains("GATEWAY_RIGHT=dev.aegis.macos.gateway-change"));
    assert!(uninstall.contains("--gateway-disable") && uninstall.contains("--gateway-status"));
    assert_eq!(HELPER_PLIST, format!("{HELPER_LABEL}.plist"));
    assert_eq!(HELPER_LABEL, crate::gateway_wire::HELPER_MACH_SERVICE);
    assert_eq!(
        crate::identity_import::authorization::GATEWAY_RIGHT
            .to_str()
            .unwrap(),
        "dev.aegis.macos.gateway-change"
    );
    assert_eq!(
        format!(
            "{}/{}",
            crate::gateway_sys::STATE_DIR,
            crate::gateway_sys::JOURNAL_FILE
        ),
        "/Library/Application Support/AEGIS/gateway-journal.json"
    );
    let cargo = include_str!("../Cargo.toml");
    assert!(cargo.contains("name = \"aegis-gateway-helper\""));
}
