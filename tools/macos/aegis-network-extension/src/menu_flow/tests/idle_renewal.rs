use super::*;
use crate::{menu_flow::idle_renewal::request_once, provider_xpc::RenewReport};

fn ready() -> Observation {
    Observation {
        profiles: Probe::Ok(vec![profile(true, 1)]),
        provider: Probe::Ok(StatusReport {
            session_phase: "none".into(),
            session_refusal: None,
        }),
        identity_present: Some(true),
        ..Observation::default()
    }
}

#[test]
fn idle_menu_requests_once_per_launch_even_after_busy_or_failure() {
    for run in [
        ok_run(&json(&Reply::IdleRenew(RenewReport {
            outcome: "idle_renew_started".into(),
        }))),
        ok_run(&json(&Reply::IdleRenew(RenewReport {
            outcome: "busy".into(),
        }))),
        failed_run(69, "", "service_unavailable"),
    ] {
        let mut fake = Fake::new(vec![("idle-renew", run)]);
        let mut obs = ready();
        let mut events = Vec::new();
        request_once(&mut fake, &mut obs, &mut events);
        for _ in 0..3 {
            request_once(&mut fake, &mut obs, &mut events);
        }
        assert_eq!(fake.names(), vec!["--idle-renew"]);
        assert!(obs.idle_renew_requested);
    }
}

#[test]
fn idle_menu_waits_for_disconnected_reachable_and_identity() {
    let mut fake = Fake::new(Vec::new());
    let mut events = Vec::new();
    for status in [2, 3, 4, 5, 8] {
        let mut obs = ready();
        obs.profiles = Probe::Ok(vec![profile(true, status)]);
        request_once(&mut fake, &mut obs, &mut events);
        assert!(!obs.idle_renew_requested);
    }
    let mut obs = ready();
    obs.provider = Probe::Failed {
        exit: Some(69),
        code: None,
    };
    request_once(&mut fake, &mut obs, &mut events);
    assert!(!obs.idle_renew_requested);
    obs.provider = Probe::Unknown;
    request_once(&mut fake, &mut obs, &mut events);
    assert!(!obs.idle_renew_requested);
    obs = ready();
    for identity in [None, Some(false)] {
        obs.identity_present = identity;
        request_once(&mut fake, &mut obs, &mut events);
        assert!(!obs.idle_renew_requested);
    }
    assert!(fake.calls.is_empty());
}

#[test]
fn idle_menu_launch_flag_uses_the_host_parser() {
    assert_eq!(
        parse_host_args(&argv(&HostVerb::IdleRenew)),
        Ok(HostCommand::Xpc(Verb::IdleRenew))
    );
    assert_eq!(HostVerb::IdleRenew.name(), "idle-renew");
    assert!(HostVerb::IdleRenew.bound().as_secs() > 10);
}

fn refresh_fixture(at: u64) -> Fake {
    let status = || {
        ok_run(&json(&Reply::Status(StatusReport {
            session_phase: "none".into(),
            session_refusal: None,
        })))
    };
    let expired = CertStatusReport {
        state: "expired".into(),
        not_before: Some(at - 86400),
        not_after: Some(at - 1),
        renew_at: Some(at - 28800),
        attempts: 0,
        last_attempt_at: None,
        next_attempt_at: None,
        last_failure: None,
        failing_since: None,
        check: None,
    };
    let mut fake = Fake::new(vec![
        ("list", list(&[profile(true, 1)])),
        ("status", status()),
        ("ping", ping(true)),
        (
            "idle-renew",
            ok_run(&json(&Reply::IdleRenew(RenewReport {
                outcome: "idle_renew_started".into(),
            }))),
        ),
        (
            "cert-status",
            failed_run(
                65,
                &json(&Reply::Refused("no_epoch".into())),
                "code:no_epoch\n",
            ),
        ),
        ("filter-status", filter("ok", 0, "open")),
        ("list", list(&[profile(true, 1)])),
        ("status", status()),
        ("cert-status", ok_run(&json(&Reply::CertStatus(expired)))),
        ("list", list(&[profile(true, 1)])),
        ("status", status()),
    ]);
    fake.extension = ok_run(
        "*\t*\tABCDE12345\tdev.aegis.macos.PacketTunnel (0.1.0/39)\tFrivane\t[activated enabled]\n",
    );
    fake
}

#[test]
fn idle_menu_refresh_observes_expiry_after_async_step_without_retrying() {
    let at = 1_800_000_000;
    let mut fake = refresh_fixture(at);
    let mut obs = Observation::default();
    refresh(&mut fake, &mut obs, true, at);
    assert!(obs.cert.is_none());
    refresh(&mut fake, &mut obs, false, at + 1);
    assert!(obs.cert_facet(at + 1).text(at + 1).contains("expired"));
    refresh(&mut fake, &mut obs, false, at + 2);
    assert_eq!(
        fake.names()
            .iter()
            .filter(|name| *name == "--idle-renew")
            .count(),
        1
    );
    assert!(fake.script.is_empty());
}
