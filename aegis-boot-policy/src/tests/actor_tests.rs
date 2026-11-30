use super::{quiet, Quiet};
use crate::actors::{self, Observer};
use std::io;

#[test]
fn inactive_failed_and_not_found_are_quiet() {
    for unit in actors::AUTO_UNITS {
        let valid = quiet(unit);
        assert!(actors::quiet(unit, &valid).is_ok());
        assert!(actors::quiet(unit, &valid.replace("loaded", "not-found")).is_ok());
        assert!(actors::quiet(
            unit,
            &valid
                .replace("inactive", "failed")
                .replace("dead", "failed")
        )
        .is_ok());
    }
    assert!(actors::observe(&mut Quiet).is_ok());
}

#[test]
fn every_service_property_is_mandatory_and_strict() {
    let unit = "aegis-auto-guardian.service";
    let valid = quiet(unit);
    for line in valid.lines() {
        assert!(
            actors::quiet(unit, &valid.replace(&format!("{line}\n"), "")).is_err(),
            "{line}"
        );
        assert!(
            actors::quiet(unit, &format!("{valid}{line}\n")).is_err(),
            "{line}"
        );
    }
    for (before, after) in [
        ("Id=aegis-auto-guardian.service", "Id=other.service"),
        ("LoadState=loaded", "LoadState=masked"),
        ("inactive", "active"),
        ("inactive", "activating"),
        ("MainPID=0", "MainPID=1"),
        ("ControlPID=0", "ControlPID=2"),
        ("NFileDescriptorStore=0", "NFileDescriptorStore=1"),
        ("ControlGroup=", "ControlGroup=/pending"),
    ] {
        assert!(
            actors::quiet(unit, &valid.replace(before, after)).is_err(),
            "{after}"
        );
    }
    assert!(actors::quiet(unit, &"x".repeat(4097)).is_err());
}

/// Only a dead or failed unit is quiet; every other systemd pair refuses.
#[test]
fn only_dead_and_failed_unit_states_are_quiet() {
    let unit = "aegis-auto-guardian.service";
    let actives = [
        "active",
        "reloading",
        "inactive",
        "failed",
        "activating",
        "deactivating",
        "maintenance",
        "refreshing",
    ];
    let subs = [
        "dead",
        "condition",
        "start-pre",
        "start",
        "start-post",
        "running",
        "exited",
        "reload",
        "stop",
        "stop-sigterm",
        "stop-sigkill",
        "stop-post",
        "final-sigterm",
        "failed",
        "auto-restart",
        "cleaning",
    ];
    for active in actives {
        for sub in subs {
            let raw = quiet(unit)
                .replace("ActiveState=inactive", &format!("ActiveState={active}"))
                .replace("SubState=dead", &format!("SubState={sub}"));
            assert_eq!(
                actors::quiet(unit, &raw).is_ok(),
                matches!((active, sub), ("inactive", "dead") | ("failed", "failed")),
                "{active}/{sub}"
            );
        }
    }
}

#[test]
fn each_auto_job_and_instance_job_refuses_but_the_roles_own_jobs_do_not() {
    for unit in actors::AUTO_UNITS {
        assert!(
            actors::jobs(&format!("1 {unit} start waiting\n")).is_err(),
            "{unit}"
        );
    }
    for prefix in actors::PREFIXES {
        assert!(actors::jobs(&format!(
            "1 {prefix}{}.service start waiting\n",
            "a".repeat(64)
        ))
        .is_err());
    }
    for unit in [
        "unrelated.service",
        "aegis-client.service",
        "aegis-device-egress-guard.service",
        "aegis-foreign-policy-monitor.service",
        "aegis-device-dhcp-refresh.service",
        "aegis-device-dhcp-refresh.timer",
    ] {
        assert!(
            actors::jobs(&format!("1 {unit} start waiting\n")).is_ok(),
            "{unit}"
        );
    }
    assert!(actors::jobs("invalid\n").is_err());
    assert!(actors::jobs("1 other.service start waiting\n1 other.service stop waiting\n").is_err());
}

struct Scripted {
    roster: String,
    live: Option<String>,
    fail: bool,
}
impl Observer for Scripted {
    fn run(&mut self, args: &[&str]) -> io::Result<String> {
        if self.fail {
            return Err(io::Error::other("unavailable"));
        }
        if args[0] == "list-units" {
            return Ok(self.roster.clone());
        }
        if args[0] == "show" {
            return actors::quiet_show(args, self.live.as_deref());
        }
        Ok(String::new())
    }
}

#[test]
fn every_auto_actor_is_observed_with_explicit_guard_exception() {
    for unit in actors::AUTO_UNITS {
        assert!(actors::observe(&mut Scripted {
            roster: String::new(),
            live: Some(unit.to_string()),
            fail: false
        })
        .is_err());
    }
}

#[test]
fn instances_are_enumerated_and_observed() {
    for prefix in actors::PREFIXES {
        let unit = format!("{prefix}{}.service", "a".repeat(64));
        let roster = format!("{unit} loaded inactive dead description\n");
        assert!(actors::observe(&mut Scripted {
            roster: roster.clone(),
            live: None,
            fail: false
        })
        .is_ok());
        assert!(actors::observe(&mut Scripted {
            roster,
            live: Some(unit),
            fail: false
        })
        .is_err());
    }
}

#[test]
fn malformed_duplicate_oversized_roster_and_observer_errors_refuse() {
    let line = format!(
        "aegis-auto@{}.service loaded inactive dead description\n",
        "a".repeat(64)
    );
    for roster in [
        "unexpected\n".to_string(),
        "aegis-auto@x.service loaded inactive dead\n".into(),
        format!("{line}{line}"),
        "x".repeat(65537),
    ] {
        assert!(actors::observe(&mut Scripted {
            roster,
            live: None,
            fail: false
        })
        .is_err());
    }
    assert!(actors::observe(&mut Scripted {
        roster: String::new(),
        live: None,
        fail: true
    })
    .is_err());
}
