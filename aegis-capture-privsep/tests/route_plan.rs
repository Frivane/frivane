//! The helper performs the same IPv6 capture operations as the legacy root
//! engine, records only what it applied and rolls exactly that back.

use aegis_capture_privsep::route_plan::{
    apply, parse_default_gw_dev, plan, start, NoPinJournal, PlanError, RoutePlan, StepKind,
};
use aegis_capture_privsep::wire::IfName;
use aegis_capture_privsep::ANCHOR;
use std::net::Ipv6Addr;

fn name() -> IfName {
    IfName::new("aegis-tun0").unwrap()
}

fn argv(words: &[&str]) -> Vec<String> {
    words.iter().map(|word| word.to_string()).collect()
}

fn relay() -> Ipv6Addr {
    "2001:db8::443".parse().unwrap()
}

fn full_plan() -> RoutePlan {
    plan(&name(), ANCHOR, Some(("fe80::1", "eth0")), &[relay()]).unwrap()
}

#[test]
fn vm_mtu_is_required_before_link_up_and_out_of_range_is_refused() {
    use aegis_capture_privsep::route_plan::plan_with_mtu;
    let plan = plan_with_mtu(&name(), ANCHOR, None, &[], 1280).unwrap();
    assert_eq!(
        plan.steps[0].argv,
        argv(&["link", "set", "aegis-tun0", "mtu", "1280"])
    );
    assert_eq!(plan.steps[0].kind, StepKind::Required);
    assert_eq!(
        plan.steps[1].argv,
        argv(&["link", "set", "aegis-tun0", "up"])
    );
    let mut seen = Vec::new();
    let failure = start(&plan, &mut NoPinJournal, |args| {
        seen.push(args.to_vec());
        args != plan.steps[0].argv
    })
    .unwrap_err();
    assert!(failure.contains("required capture step 0 failed"));
    assert_eq!(
        seen,
        vec![
            plan.steps[0].argv.clone(),
            argv(&["link", "del", "aegis-tun0"])
        ]
    );
    for bad in [0, 1279, 1501, usize::MAX] {
        assert!(plan_with_mtu(&name(), ANCHOR, None, &[], bad).is_err());
    }
}

#[test]
fn parses_default_gateway_and_rejects_injection_tokens() {
    assert_eq!(
        parse_default_gw_dev("default via fe80::1 dev eth0 proto ra metric 100 pref medium\n"),
        Some(("fe80::1".to_string(), "eth0".to_string()))
    );
    for bad in [
        "default dev ppp0 metric 1\n",
        "default via fe80::1;id dev eth0\n",
        "default via fe80::1 dev eth0;reboot\n",
        "default via 192.0.2.1 dev eth0\n",
        "",
    ] {
        assert_eq!(parse_default_gw_dev(bad), None, "{bad:?}");
    }
}

#[test]
fn plan_matches_the_legacy_in_process_capture_order() {
    let plan = full_plan();
    let relay_route = ["2001:db8::443/128", "via", "fe80::1", "dev", "eth0"];
    let mut expected: Vec<(StepKind, Vec<String>, Option<Vec<String>>)> = vec![
        (
            StepKind::Required,
            argv(&["link", "set", "aegis-tun0", "up"]),
            None,
        ),
        (
            StepKind::Required,
            argv(&["-6", "addr", "add", "fd00:ae61::1/128", "dev", "aegis-tun0"]),
            None,
        ),
        // F43 T7: every WAN pin add and delete names protocol 242.
        (
            StepKind::Cleanup,
            argv(&[
                "-6",
                "route",
                "del",
                "::ffff:0:0/96",
                "via",
                "fe80::1",
                "dev",
                "eth0",
                "proto",
                "242",
            ]),
            None,
        ),
        (
            StepKind::Optional,
            argv(&[
                "-6",
                "route",
                "add",
                "::ffff:0:0/96",
                "via",
                "fe80::1",
                "dev",
                "eth0",
                "proto",
                "242",
            ]),
            Some(argv(&[
                "-6",
                "route",
                "del",
                "::ffff:0:0/96",
                "via",
                "fe80::1",
                "dev",
                "eth0",
                "proto",
                "242",
            ])),
        ),
    ];
    let mut del = argv(&["-6", "route", "del"]);
    del.extend(argv(&relay_route));
    del.extend(argv(&["proto", "242"]));
    let mut add = argv(&["-6", "route", "add"]);
    add.extend(argv(&relay_route));
    add.extend(argv(&["proto", "242"]));
    expected.push((StepKind::Cleanup, del.clone(), None));
    expected.push((StepKind::Required, add, Some(del)));
    for half in ["::/1", "8000::/1"] {
        expected.push((
            StepKind::Required,
            argv(&["-6", "route", "add", half, "dev", "aegis-tun0"]),
            Some(argv(&["-6", "route", "del", half, "dev", "aegis-tun0"])),
        ));
    }
    let actual: Vec<_> = plan
        .steps
        .iter()
        .map(|step| (step.kind, step.argv.clone(), step.undo.clone()))
        .collect();
    assert_eq!(actual, expected);
    assert_eq!(plan.pinned, vec![relay()]);
    assert_eq!(
        plan.pin_routes(),
        vec![
            "::ffff:0:0/96 via fe80::1 dev eth0".to_string(),
            "2001:db8::443/128 via fe80::1 dev eth0".to_string(),
        ]
    );
    assert_eq!(aegis_capture_privsep::WAN_PIN_PROTO, 242);
}

#[test]
fn no_gateway_keeps_capture_but_refuses_ipv6_relay_excludes() {
    let plan_without = plan(&name(), ANCHOR, None, &[]).unwrap();
    assert!(plan_without
        .steps
        .iter()
        .all(|step| !step.argv.iter().any(|word| word.contains("::ffff"))));
    assert_eq!(plan_without.steps.len(), 4);
    assert_eq!(
        plan(&name(), ANCHOR, None, &[relay()]).unwrap_err(),
        PlanError::RelayLoop
    );
    for bad in ["::1", "::", "ff02::1", "::ffff:192.0.2.1"] {
        assert_eq!(
            plan(
                &name(),
                ANCHOR,
                Some(("fe80::1", "eth0")),
                &[bad.parse().unwrap()]
            )
            .unwrap_err(),
            PlanError::PinnedAddress,
            "{bad}"
        );
    }
    let many: Vec<Ipv6Addr> = (1..=9u16)
        .map(|index| Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, index))
        .collect();
    assert_eq!(
        plan(&name(), ANCHOR, Some(("fe80::1", "eth0")), &many).unwrap_err(),
        PlanError::PinnedCount
    );
    let deduplicated = plan(
        &name(),
        ANCHOR,
        Some(("fe80::1", "eth0")),
        &[relay(), relay()],
    )
    .unwrap();
    assert_eq!(deduplicated.pinned, vec![relay()]);
    assert_eq!(
        plan(&name(), ANCHOR, Some(("fe80::1", "eth0;x")), &[]).unwrap_err(),
        PlanError::Token
    );
    assert_eq!(
        plan(&name(), ANCHOR, Some(("not-an-ip", "eth0")), &[]).unwrap_err(),
        PlanError::Token
    );
}

#[test]
fn required_failure_rolls_back_exactly_what_was_applied() {
    let plan = full_plan();
    let mut seen = Vec::new();
    let failure = apply(&plan, |argv| {
        seen.push(argv.to_vec());
        !(argv[2] == "add" && argv[3] == "::/1")
    })
    .unwrap_err();
    assert_eq!(failure.step, 6);
    assert_eq!(
        failure.teardown,
        vec![
            argv(&[
                "-6",
                "route",
                "del",
                "2001:db8::443/128",
                "via",
                "fe80::1",
                "dev",
                "eth0",
                "proto",
                "242"
            ]),
            argv(&[
                "-6",
                "route",
                "del",
                "::ffff:0:0/96",
                "via",
                "fe80::1",
                "dev",
                "eth0",
                "proto",
                "242"
            ]),
            argv(&["link", "del", "aegis-tun0"]),
        ]
    );
    assert!(!seen
        .iter()
        .any(|argv| argv.contains(&"8000::/1".to_string())));
}

#[test]
fn optional_v4_mapped_pin_failure_is_tolerated_like_the_legacy_engine() {
    let applied = apply(&full_plan(), |argv| {
        !(argv[2] == "add" && argv[3] == "::ffff:0:0/96")
    })
    .unwrap();
    let teardown = applied.teardown_commands();
    assert!(!teardown
        .iter()
        .any(|argv| argv.contains(&"::ffff:0:0/96".to_string())));
    assert_eq!(
        teardown,
        vec![
            argv(&["-6", "route", "del", "8000::/1", "dev", "aegis-tun0"]),
            argv(&["-6", "route", "del", "::/1", "dev", "aegis-tun0"]),
            argv(&[
                "-6",
                "route",
                "del",
                "2001:db8::443/128",
                "via",
                "fe80::1",
                "dev",
                "eth0",
                "proto",
                "242"
            ]),
            argv(&["link", "del", "aegis-tun0"]),
        ]
    );
}

#[test]
fn cleanup_failures_never_abort_and_teardown_ends_with_the_device() {
    let applied = apply(&full_plan(), |argv| argv[2] != "del").unwrap();
    let teardown = applied.teardown_commands();
    assert_eq!(
        teardown.first(),
        Some(&argv(&[
            "-6",
            "route",
            "del",
            "8000::/1",
            "dev",
            "aegis-tun0"
        ]))
    );
    assert_eq!(
        teardown.get(1),
        Some(&argv(&["-6", "route", "del", "::/1", "dev", "aegis-tun0"]))
    );
    assert_eq!(teardown.last(), Some(&argv(&["link", "del", "aegis-tun0"])));
    assert_eq!(teardown.len(), 5);
}

#[test]
fn a_first_step_failure_still_removes_the_device() {
    let failure = apply(&full_plan(), |_| false).unwrap_err();
    assert_eq!(failure.step, 0);
    assert_eq!(failure.teardown, vec![argv(&["link", "del", "aegis-tun0"])]);
}
