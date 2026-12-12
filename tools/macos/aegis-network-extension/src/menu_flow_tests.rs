use super::*;
use crate::{
    configuration::WindowMode,
    host_lifecycle::{parse_host_args, HostCommand, OwnedVerb, ProfileLine},
    menu_model::{ExtensionState, Observation, Probe},
    profile_terms::ProfileTerms,
    provider_xpc::{
        encode_reply, CertStatusReport, ListenProbe, PingReport, Reply, StatusReport, Verb,
    },
};
use std::collections::VecDeque;

const GENERATION: &str = "0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0";
const NEW_GENERATION: &str = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE";
const RELAY: &str = "192.0.2.10";

fn relay() -> IpAddr {
    RELAY.parse().unwrap()
}

fn argv(verb: &HostVerb) -> Vec<String> {
    std::iter::once("aegis-ne-host".to_owned())
        .chain(verb.args())
        .collect()
}

/// Scripted runner: each host call must be the next scripted verb.
struct Fake {
    script: VecDeque<(&'static str, Run)>,
    calls: Vec<Vec<String>>,
    extension: Run,
}

impl Fake {
    fn new(script: Vec<(&'static str, Run)>) -> Self {
        Self {
            script: script.into(),
            calls: Vec::new(),
            extension: ok_run(""),
        }
    }

    fn names(&self) -> Vec<String> {
        self.calls.iter().map(|args| args[0].clone()).collect()
    }
}

impl Runner for Fake {
    fn host(&mut self, verb: &HostVerb, on_stderr: &mut dyn FnMut(&str)) -> Run {
        self.calls.push(verb.args());
        let (name, run) = self
            .script
            .pop_front()
            .unwrap_or_else(|| panic!("unscripted verb {}", verb.name()));
        assert_eq!(name, verb.name(), "verb order");
        for line in run.stderr.lines() {
            on_stderr(line);
        }
        run
    }

    fn extension_list(&mut self) -> Run {
        self.calls.push(vec!["systemextensionsctl".into()]);
        self.extension.clone()
    }
}

fn ok_run(stdout: &str) -> Run {
    Run {
        exit: Some(0),
        stdout: stdout.into(),
        ..Run::default()
    }
}

fn failed_run(exit: i32, stdout: &str, stderr: &str) -> Run {
    Run {
        exit: Some(exit),
        stdout: stdout.into(),
        stderr: stderr.into(),
        timed_out: false,
    }
}

fn json(reply: &Reply) -> String {
    String::from_utf8(encode_reply(reply).unwrap()).unwrap() + "\n"
}

fn terms() -> Run {
    ok_run(&json(&Reply::ProfileTerms(ProfileTerms {
        relay: format!("{RELAY}:443").parse().unwrap(),
        dns: vec!["198.19.255.2".parse().unwrap()],
        mtu: 1280,
        profile_sha256: "c".repeat(64),
    })))
}

fn list(profiles: &[ProfileLine]) -> Run {
    let mut out = String::new();
    for profile in profiles {
        out.push_str(&profile.format());
        out.push('\n');
    }
    out.push_str(&format!(
        "profiles={} native_acceptance=false\n",
        profiles.len()
    ));
    ok_run(&out)
}

fn profile(intent_valid: bool, status: isize) -> ProfileLine {
    ProfileLine {
        lan_access: crate::configuration::LanAccess::Block,
        index: 0,
        owner_generation: Some(GENERATION.into()),
        scutil_service_id: None,
        intent_valid,
        enabled: true,
        on_demand_enabled: false,
        native_vpn_status: status,
    }
}

fn filter(outcome: &str, exit: i32, mode: &str) -> Run {
    Run {
        exit: Some(exit),
        stdout: format!(
            "filter_result={outcome} exit_code={exit} configured=true enabled=true filter_packets=true filter_sockets=false packet_bundle_id=match grade=firewall attached=true pid_match=true mode={mode} armed_token=none dropped=0 allowed=0\n"
        ),
        ..Run::default()
    }
}

fn saved(generation: &str) -> Run {
    ok_run(&format!(
        "owner_generation={generation} saved=true profile_sha256={} native_vpn_status=1 native_acceptance=false\n",
        "c".repeat(64)
    ))
}

fn started(generation: &str) -> Run {
    ok_run(&format!(
        "owner_generation={generation} profile_sha256={} native_vpn_status=2 native_acceptance=false\n",
        "c".repeat(64)
    ))
}

fn ping(identity_present: bool) -> Run {
    ok_run(&json(&Reply::Ping(PingReport {
        euid: 0,
        sandboxed: true,
        container_url: None,
        container_realpath: None,
        realpath_errno: 0,
        custody: Vec::new(),
        container_ancestors: Vec::new(),
        container_open: None,
        loopback_listen: ListenProbe {
            stage: "ok".into(),
            errno: 0,
        },
        session_phase: "none".into(),
        identity_present,
    })))
}

// ---------------------------------------------------------------------------
// v45: joining with an invitation file (`--enroll`).

fn enrolled(exit: i32, result: &str, stderr: &str) -> Run {
    failed_run(
        exit,
        &format!(
            "enroll_result={result} stage=done redeem=issued import=committed staging=removed invite=removed\n"
        ),
        stderr,
    )
}

// ---------------------------------------------------------------------------
// B-06 macOS LAN gateway (G5).

#[path = "menu_flow/tests/commands.rs"]
mod commands;

#[path = "menu_flow/tests/connection.rs"]
mod connection;

#[path = "menu_flow/tests/server_switch.rs"]
mod server_switch;

#[path = "menu_flow/tests/setup.rs"]
mod setup;

#[path = "menu_flow/tests/join.rs"]
mod join;

#[path = "menu_flow/tests/gateway.rs"]
mod gateway;

#[path = "menu_flow/tests/authorization.rs"]
mod authorization;

#[path = "menu_flow/tests/idle_renewal.rs"]
mod idle_renewal;

#[path = "menu_flow/tests/profile_repair.rs"]
mod profile_repair;

#[path = "menu_flow/tests/held.rs"]
mod held;
