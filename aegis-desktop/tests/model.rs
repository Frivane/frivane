use aegis_desktop::{
    action::Action,
    model::{install_complete, service, Service, State, Step},
};

#[test]
fn strict_actions_reject_commands_options_and_paths() {
    for value in [
        "sh",
        "--help",
        "import /tmp/file",
        "connect --force",
        "../status",
        "",
    ] {
        assert!(Action::parse(value).is_none());
    }
    for action in [
        Action::Import,
        Action::Advance,
        Action::Status,
        Action::Connect,
        Action::Disconnect,
        Action::Diagnostics,
        Action::Uninstall,
        Action::Reboot,
    ] {
        assert_eq!(Action::parse(action.name()), Some(action));
    }
}

#[test]
fn only_changed_valid_boot_can_advance_the_reboot_barrier() {
    let old = "18f3dacf-82de-40b2-84b5-70984462e423";
    let new = "28f3dacf-82de-40b2-84b5-70984462e423";
    assert_eq!(Step::AwaitReboot.after_boot(old, old), Step::AwaitReboot);
    assert_eq!(Step::AwaitReboot.after_boot(old, new), Step::Verify);
    assert_eq!(Step::AwaitReboot.after_boot("", new), Step::AwaitReboot);
    assert_eq!(
        Step::AwaitReboot.after_boot(old, "not-a-boot-id"),
        Step::AwaitReboot
    );
    assert_eq!(
        Step::RedeemPending.after_boot(old, new),
        Step::RedeemPending
    );
}

#[test]
fn state_parse_refuses_unknown_steps_and_extra_fields() {
    assert!(serde_json::from_str::<State>(
        r#"{"step":"shell","device_id":"d","boot_id":"","owner":1}"#
    )
    .is_err());
    assert!(serde_json::from_str::<State>(
        r#"{"step":"installed","device_id":"d","boot_id":"","owner":1,"command":"sh"}"#
    )
    .is_err());
}

#[test]
fn service_parser_does_not_treat_active_exited_or_partial_data_as_running() {
    assert_eq!(
        service("ActiveState=active\nSubState=running\n"),
        Service::Running
    );
    assert_eq!(
        service("ActiveState=inactive\nSubState=dead\n"),
        Service::Disconnected
    );
    assert_eq!(
        service("ActiveState=failed\nSubState=failed\n"),
        Service::Disconnected
    );
    assert_eq!(
        service("ActiveState=activating\nSubState=start\n"),
        Service::Busy
    );
    assert_eq!(
        service("ActiveState=active\nSubState=exited\n"),
        Service::Unknown
    );
    assert_eq!(service("ActiveState=active\n"), Service::Unknown);
}

#[test]
fn install_success_requires_completed_unit_and_current_completion_line() {
    let ok = "ActiveState=inactive\nResult=success\nExecMainStatus=0\n";
    let line = "Device full-wide installation completed";
    assert!(install_complete(ok, line));
    assert!(!install_complete(ok, ""));
    for state in ["active", "activating", "deactivating", "failed"] {
        assert!(!install_complete(&ok.replace("inactive", state), line));
    }
    assert!(!install_complete(&ok.replace("Status=0", "Status=1"), line));
    assert!(!install_complete(&ok.replace("success", "exit-code"), line));
}

#[test]
fn ambiguous_redemption_never_counts_as_consumed() {
    assert!(!Step::RedeemPending.invitation_consumed());
    assert!(Step::Install.invitation_consumed());
    assert!(Step::Installing.invitation_consumed());
    assert!(Step::Installed.invitation_consumed());
}
