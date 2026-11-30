use super::*;

#[test]
fn ownserver_rotation_timer_ack_requires_exact_action_and_no_acceptance_claim() {
    let mut reply = serde_json::json!({"schema":SCHEMA,"action":"configure-certificate-renewal",
        "enabled":true,"installed_acceptance":false});
    let check = |r: &serde_json::Value| {
        parse_reply(
            &serde_json::to_vec(r).unwrap(),
            &OwnerAction::ConfigureCertificateRenewal { defer_start: false },
        )
    };
    assert!(check(&reply).is_ok());
    reply["installed_acceptance"] = true.into();
    assert!(check(&reply).is_err());
    reply["installed_acceptance"] = false.into();
    reply["enabled"] = false.into();
    assert!(check(&reply).is_err());
}

#[test]
fn ownserver_os06_devices_reply_has_no_token_fields_and_rejects_duplicate_ids() {
    let mut reply = serde_json::json!({"schema":SCHEMA,"action":"devices","registry_generation":7,
        "installed_acceptance":false,"devices":[{"device_id":"phone","name":"Owner phone",
            "enrolled_at_unix_secs":null,"last_renewed_at_unix_secs":null,
            "certificate_not_after_unix_secs":1000,"revoked":false,"pending_invitation":false,"history_complete":false}]});
    assert!(parse_reply(&serde_json::to_vec(&reply).unwrap(), &OwnerAction::Devices).is_ok());
    let duplicate = reply["devices"][0].clone();
    reply["devices"].as_array_mut().unwrap().push(duplicate);
    assert!(parse_reply(&serde_json::to_vec(&reply).unwrap(), &OwnerAction::Devices).is_err());
    reply["devices"].as_array_mut().unwrap().pop();
    reply["devices"][0]["token"] = "must-not-cross".into();
    assert!(parse_reply(&serde_json::to_vec(&reply).unwrap(), &OwnerAction::Devices).is_err());
}

#[test]
fn ownserver_g05_owner_command_uses_only_installed_rust_binary_and_private_sudo_stdin() {
    let action = OwnerAction::RevokeDevice("lost_phone-1".into());
    let prepared =
        prepare_command("admin", &action, Some("fixture-private-password"), Lang::En).unwrap();
    assert!(prepared
        .command
        .contains("/opt/aegis-own/bin/aegis-server own-server revoke-device"));
    assert!(
        !prepared.command.contains("python")
            && !prepared.command.contains("fixture-private-password")
    );
    assert_eq!(&*prepared.stdin, b"fixture-private-password\n");
    assert!(prepare_command(
        "root",
        &OwnerAction::RevokeDevice("id;touch /foreign".into()),
        None,
        Lang::En
    )
    .is_err());
    assert!(prepare_command("admin", &action, Some("bad\nline"), Lang::En).is_err());
    let root = prepare_command("root", &action, None, Lang::En).unwrap();
    assert!(root.stdin.is_empty() && !root.command.contains("sudo"));
}

#[test]
fn ownserver_g05_acknowledgement_cannot_change_target_or_claim_unobserved_live_acceptance() {
    let action = OwnerAction::RevokeDevice("phone".into());
    let mut reply = serde_json::json!({"schema":SCHEMA,"action":"revoke-device","device_id":"phone",
        "revoked":true,"registry_generation":7,"software_enforcement_bound_ms":5000,
        "live_sessions_confirmed":false,"installed_acceptance":false});
    assert!(parse_reply(&serde_json::to_vec(&reply).unwrap(), &action).is_ok());
    reply["device_id"] = "foreign".into();
    assert!(parse_reply(&serde_json::to_vec(&reply).unwrap(), &action).is_err());
    reply["device_id"] = "phone".into();
    reply["live_sessions_confirmed"] = true.into();
    assert!(parse_reply(&serde_json::to_vec(&reply).unwrap(), &action).is_err());
}

#[test]
fn ownserver_g04_owner_status_retains_certificate_expiry_warning_without_secret_fields() {
    let reply = serde_json::json!({"schema":SCHEMA,"action":"status","observed_at_unix_secs":100,
        "certificate_action_required":true,"installed_acceptance":false,
        "certificates":[{"role":"ca","not_before_unix_secs":1,"not_after_unix_secs":100,
            "seconds_left":0,"state":"expired","action_required":true,"message":"Use verified owner recovery; never disable TLS checks."}]});
    let output = parse_reply(&serde_json::to_vec(&reply).unwrap(), &OwnerAction::Status).unwrap();
    let encoded = serde_json::to_string(&output).unwrap();
    assert!(encoded.contains("expired") && encoded.contains("never disable TLS"));
    let mut contradictory = reply.clone();
    contradictory["certificate_action_required"] = false.into();
    assert!(parse_reply(
        &serde_json::to_vec(&contradictory).unwrap(),
        &OwnerAction::Status
    )
    .is_err());
    let mut secret = reply;
    secret["password"] = "must-not-pass".into();
    assert!(parse_reply(&serde_json::to_vec(&secret).unwrap(), &OwnerAction::Status).is_err());
}

#[test]
fn renewal_help_is_the_installed_binary_and_does_not_pass_defer_start() {
    let root = prepare_renewal_help("root", None, Lang::En).unwrap();
    assert!(root.command.contains(
        "/opt/aegis-own/bin/aegis-server own-server configure-certificate-renewal --help"
    ));
    assert!(!root.command.contains("--defer-start"));
    assert!(root.stdin.is_empty() && !root.command.contains("sudo"));
    let admin = prepare_renewal_help("admin", Some("fixture-private-password"), Lang::En).unwrap();
    assert!(admin
        .command
        .contains("configure-certificate-renewal --help"));
    assert!(!admin.command.contains("--defer-start"));
    assert!(!admin.command.contains("fixture-private-password"));
    assert_eq!(&*admin.stdin, b"fixture-private-password\n");
}
