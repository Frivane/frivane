use super::*;
use crate::{
    configuration::LanAccess,
    menu_flow::profile_repair::rewrite_once,
    menu_model::{Activity, ExtensionState},
};

fn stale() -> Observation {
    Observation {
        in_applications: true,
        app_build: Some("64".into()),
        extension: ExtensionState::Enabled {
            build: Some("64".into()),
        },
        profiles: Probe::Ok(vec![profile(false, 1)]),
        provider: Probe::Ok(StatusReport {
            session_phase: "none".into(),
            session_refusal: None,
        }),
        identity_present: Some(true),
        ..Observation::default()
    }
}

fn run(obs: &mut Observation, script: Vec<(&'static str, Run)>) -> Vec<Vec<String>> {
    let mut fake = Fake::new(script);
    let mut events = Vec::new();
    for _ in 0..3 {
        rewrite_once(&mut fake, obs, &mut events);
    }
    assert!(fake.script.is_empty(), "every scripted verb ran");
    fake.calls
}

#[test]
fn a_stale_profile_is_rewritten_once_with_its_saved_lan_and_not_connected() {
    for lan_access in [LanAccess::Block, LanAccess::Allow] {
        for status in [0, 1] {
            let mut obs = stale();
            let mut line = profile(false, status);
            line.lan_access = lan_access;
            obs.profiles = Probe::Ok(vec![line]);
            let calls = run(
                &mut obs,
                vec![
                    ("profile-terms", terms()),
                    ("rewrite-stale-profile", saved(NEW_GENERATION)),
                ],
            );
            assert_eq!(calls.len(), 2);
            assert_eq!(
                calls[1],
                HostVerb::RewriteStaleProfile {
                    relay: relay(),
                    lan_access,
                }
                .args()
            );
        }
    }
}

#[test]
fn a_refusal_is_not_retried_in_this_launch() {
    for code in ["profile_not_stale", "stale_profile_absent"] {
        let mut obs = stale();
        let refused = failed_run(2, "", &format!("{code}\n"));
        let calls = run(
            &mut obs,
            vec![
                ("profile-terms", terms()),
                ("rewrite-stale-profile", refused),
            ],
        );
        assert_eq!(calls.len(), 2);
        assert!(obs.profile_rewrite_requested);
    }
    // Without the provider's signed terms nothing is saved.
    let mut obs = stale();
    let calls = run(
        &mut obs,
        vec![("profile-terms", failed_run(69, "", "service_unavailable"))],
    );
    assert_eq!(calls.len(), 1);
    assert!(obs.profile_rewrite_requested);
}

/// Anything that is not one selected, idle, unparsable AEGIS profile in front
/// of this build's idle provider is left alone, and stays eligible later.
#[test]
fn everything_else_is_left_alone() {
    type Change = fn(&mut Observation);
    type LineChange = fn(&mut ProfileLine);
    let set = |obs: &mut Observation, change: LineChange| {
        let mut line = profile(false, 1);
        change(&mut line);
        obs.profiles = Probe::Ok(vec![line]);
    };
    let mut cases: Vec<(&str, Observation)> = Vec::new();
    let changes: [(&str, Change); 17] = [
        ("not in /Applications", |obs| obs.in_applications = false),
        ("an action runs", |obs| {
            obs.activity = Some(Activity::Connecting)
        }),
        ("update pending", |obs| {
            obs.extension = ExtensionState::Enabled {
                build: Some("60".into()),
            }
        }),
        ("extension awaits approval", |obs| {
            obs.extension = ExtensionState::AwaitingApproval
        }),
        ("extension unknown", |obs| {
            obs.extension = ExtensionState::Unknown
        }),
        ("provider unreachable", |obs| {
            obs.provider = Probe::Failed {
                exit: Some(69),
                code: None,
            }
        }),
        ("provider not read", |obs| obs.provider = Probe::Unknown),
        ("a session runs", |obs| {
            obs.provider = Probe::Ok(StatusReport {
                session_phase: "ready".into(),
                session_refusal: None,
            })
        }),
        ("no identity", |obs| obs.identity_present = Some(false)),
        ("identity not read", |obs| obs.identity_present = None),
        ("no profile", |obs| obs.profiles = Probe::Ok(Vec::new())),
        ("two profiles", |obs| {
            obs.profiles = Probe::Ok(vec![profile(false, 1), profile(false, 1)])
        }),
        ("profiles unread", |obs| obs.profiles = Probe::Unknown),
        ("profiles refused", |obs| {
            obs.profiles = Probe::Failed {
                exit: Some(2),
                code: None,
            }
        }),
        ("extension newer than the app", |obs| {
            obs.extension = ExtensionState::Enabled {
                build: Some("65".into()),
            }
        }),
        ("app build not known", |obs| obs.app_build = None),
        ("extension build not known", |obs| {
            obs.extension = ExtensionState::Enabled { build: None }
        }),
    ];
    for (name, change) in changes {
        let mut obs = stale();
        change(&mut obs);
        cases.push((name, obs));
    }
    let lines: [(&str, LineChange); 3] = [
        ("valid profile", |line| line.intent_valid = true),
        ("not the selected VPN", |line| line.enabled = false),
        ("on-demand on", |line| line.on_demand_enabled = true),
    ];
    for (name, change) in lines {
        let mut obs = stale();
        set(&mut obs, change);
        cases.push((name, obs));
    }
    for state in [
        ExtensionState::Disabled,
        ExtensionState::Validating,
        ExtensionState::NotFound,
        ExtensionState::Inactive,
    ] {
        let mut obs = stale();
        obs.extension = state;
        cases.push(("extension not enabled", obs));
    }
    for phase in ["constructing", "sealed", "joined"] {
        let mut obs = stale();
        obs.provider = Probe::Ok(StatusReport {
            session_phase: phase.into(),
            session_refusal: None,
        });
        cases.push(("a session is being built", obs));
    }
    for status in [2, 3, 4, 5, 8] {
        let mut obs = stale();
        obs.profiles = Probe::Ok(vec![profile(false, status)]);
        cases.push(("busy", obs));
    }
    for (name, mut obs) in cases {
        assert!(run(&mut obs, Vec::new()).is_empty(), "{name}");
        assert!(!obs.profile_rewrite_requested, "{name}");
    }
}

#[test]
fn the_first_refresh_after_an_update_rewrites_before_the_idle_renewal() {
    let at = 1_800_000_000;
    let status = || {
        ok_run(&json(&Reply::Status(StatusReport {
            session_phase: "none".into(),
            session_refusal: None,
        })))
    };
    let mut fake = Fake::new(vec![
        ("list", list(&[profile(false, 1)])),
        ("status", status()),
        ("ping", ping(true)),
        ("profile-terms", terms()),
        ("rewrite-stale-profile", saved(NEW_GENERATION)),
        ("idle-renew", failed_run(69, "", "service_unavailable")),
        ("cert-status", failed_run(65, "", "code:no_epoch\n")),
        ("filter-status", filter("ok", 0, "open")),
        ("list", list(&[profile(true, 1)])),
        ("status", status()),
        ("cert-status", failed_run(65, "", "code:no_epoch\n")),
    ]);
    fake.extension = ok_run(
        "*\t*\tABCDE12345\tdev.aegis.macos.PacketTunnel (0.1.0/64)\tFrivane\t[activated enabled]\n",
    );
    let mut obs = Observation {
        in_applications: true,
        app_build: Some("64".into()),
        ..Observation::default()
    };
    refresh(&mut fake, &mut obs, true, at);
    refresh(&mut fake, &mut obs, false, at + 1);
    assert!(fake.script.is_empty());
    assert_eq!(
        fake.names()
            .iter()
            .filter(|name| *name == "--rewrite-stale-profile")
            .count(),
        1
    );
}
