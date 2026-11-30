use super::*;

#[test]
fn gateway_menu_verbs_are_the_cli_gateway_commands() {
    use crate::gateway_host::GatewayCommand;
    assert_eq!(
        parse_host_args(&argv(&HostVerb::GatewayStatus)),
        Ok(HostCommand::Gateway(GatewayCommand::Status))
    );
    assert_eq!(
        parse_host_args(&argv(&HostVerb::GatewayDisable)),
        Ok(HostCommand::Gateway(GatewayCommand::Disable))
    );
    let enable = HostVerb::GatewayEnable {
        interface: "bridge100".into(),
        cidrs: "192.168.64.0/24".into(),
    };
    assert!(matches!(
        parse_host_args(&argv(&enable)),
        Ok(HostCommand::Gateway(GatewayCommand::Enable { .. }))
    ));
    // The prompt (120 s) and the helper fit inside the outer bound.
    assert!(enable.bound().as_secs() > 130);
    assert!(HostVerb::GatewayDisable.bound().as_secs() > 130);
    assert!(HostVerb::GatewayStatus.bound().as_secs() > 10);
    // The event log never carries an operand.
    assert_eq!(enable.name(), "gateway-enable");
}

#[test]
fn gateway_menu_flows_run_the_verb_then_read_the_status() {
    let mut obs = Observation::default();
    let mut runner = Fake::new(vec![
        ("gateway-enable", ok_run("gateway registration:enabled state:closed reason:opt_in\n")),
        (
            "gateway-status",
            ok_run("gateway registration:enabled state:admitted reason:provider_gate_open clients:192.168.64.0/24\n"),
        ),
    ]);
    let outcome = gateway_enable(&mut runner, &mut obs, "bridge100", "192.168.64.0/24");
    assert!(outcome.ok);
    assert_eq!(
        runner.calls[0],
        ["--gateway-enable", "bridge100", "192.168.64.0/24"]
    );
    assert_eq!(
        obs.gateway.as_ref().unwrap().state.as_deref(),
        Some("admitted")
    );
    // A refusal is a failed outcome with its own words; the status is read.
    let mut runner = Fake::new(vec![
        (
            "gateway-disable",
            failed_run(
                67,
                "",
                "gateway authorization refused code:gateway_authorization_cancelled\n",
            ),
        ),
        (
            "gateway-status",
            failed_run(51, "gateway registration:enabled\n", ""),
        ),
    ]);
    let outcome = gateway_disable(&mut runner, &mut obs);
    assert!(!outcome.ok);
    assert!(outcome.message.contains("administrator"));
    assert!(outcome.message.contains("No administrator approved it"));
    assert_eq!(obs.gateway, None);
    // CHG-2026-11-12-24: a rule refusal says why, with the code and rule.
    let rule = "authorization_rule right=dev.aegis.macos.gateway-change state=inadmissible failed=shared:absent keys=class";
    let mut runner = Fake::new(vec![
        (
            "gateway-disable",
            failed_run(
                67,
                "",
                &format!("{rule}\ngateway authorization refused code:gateway_authorization_right_inadmissible\n"),
            ),
        ),
        (
            "gateway-status",
            failed_run(51, "gateway registration:enabled\n", ""),
        ),
    ]);
    let outcome = gateway_disable(&mut runner, &mut obs);
    assert!(!outcome.ok);
    assert!(
        outcome.message.contains("could not ask for the administrator password")
            && outcome.message.contains("nothing was changed")
            && outcome.message.ends_with(
                "(code: gateway_authorization_right_inadmissible) (rule: inadmissible shared:absent)"
            ),
        "{}",
        outcome.message
    );
    assert!(!outcome.message.contains("No administrator approved it"));
    assert!(outcome.events.contains(&format!("gateway-disable {rule}")));
}

#[test]
fn gateway_menu_items_appear_only_after_a_status_read() {
    use crate::menu_model::{derive, ExtensionState};
    let mut obs = Observation {
        refreshed: true,
        in_applications: true,
        extension: ExtensionState::Enabled {
            build: Some("60".into()),
        },
        ..Observation::default()
    };
    let before = derive(&obs, 0);
    assert!(!before.actions.gateway_share && !before.actions.gateway_stop);
    obs.gateway = crate::gateway_menu::GatewayLine::parse("gateway registration:not_registered");
    let view = derive(&obs, 0);
    assert!(view.actions.gateway_share && !view.actions.gateway_stop);
    assert_eq!(view.details, before.details);
    obs.gateway = crate::gateway_menu::GatewayLine::parse(
        "gateway registration:enabled state:admitted clients:192.168.64.0/24",
    );
    let view = derive(&obs, 0);
    assert!(!view.actions.gateway_share && view.actions.gateway_stop);
    assert!(view.details.iter().any(|d| d.contains("192.168.64.0/24")));
}
