use super::*;
use crate::host_lifecycle::ProfileLine;
use crate::provider_xpc::{CertStatusReport, StatusReport};

const NOW: u64 = 1_793_000_000;
const GENERATION: &str = "0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0";

fn args(items: &[&str]) -> Vec<String> {
    std::iter::once("aegis-ne-host")
        .chain(items.iter().copied())
        .map(String::from)
        .collect()
}

fn profile(status: isize) -> ProfileLine {
    ProfileLine {
        lan_access: crate::configuration::LanAccess::Block,
        index: 0,
        owner_generation: Some(GENERATION.into()),
        scutil_service_id: None,
        intent_valid: true,
        enabled: true,
        on_demand_enabled: false,
        native_vpn_status: status,
    }
}

fn cert(state: &str, not_after: u64) -> CertStatusReport {
    CertStatusReport {
        state: state.into(),
        not_before: Some(not_after - 3 * 86_400),
        not_after: Some(not_after),
        renew_at: Some(not_after - 86_400),
        attempts: 0,
        last_attempt_at: None,
        next_attempt_at: None,
        last_failure: None,
        failing_since: None,
        check: None,
    }
}

fn filter(outcome: &str, mode: Option<&str>) -> Probe<FilterView> {
    Probe::Ok(FilterView {
        outcome: outcome.into(),
        mode: mode.map(str::to_owned),
    })
}

/// Set up and disconnected.
fn ready() -> Observation {
    Observation {
        refreshed: true,
        in_applications: true,
        app_build: Some("39".into()),
        extension: ExtensionState::Enabled {
            build: Some("39".into()),
        },
        profiles: Probe::Ok(vec![profile(1)]),
        provider: Probe::Ok(StatusReport {
            session_phase: "none".into(),
            session_refusal: None,
        }),
        identity_present: Some(true),
        cert: Some(cert("valid", NOW + 2 * 86_400)),
        filter: filter("ok", Some("open")),
        status_since: Some((1, NOW - 100)),
        ..Observation::default()
    }
}

fn with_status(status: isize, since: u64) -> Observation {
    Observation {
        profiles: Probe::Ok(vec![profile(status)]),
        status_since: Some((status, since)),
        ..ready()
    }
}

const LISTING: &str = "35 extension(s)\n\
--- com.apple.system_extension.network_extension (Go to 'System Settings > General > Login Items & Extensions > Network Extensions' to modify these system extension(s))\n\
enabled\tactive\tteamID\tbundleID (version)\tname\t[state]\n\
\t\tABCDE12345\tdev.aegis.macos.PacketTunnel (0.1.0/36)\tFrivane\t[terminated waiting to uninstall on reboot]\n\
*\t*\tABCDE12345\tdev.aegis.macos.PacketTunnel (0.1.0/38)\tFrivane\t[activated enabled]\n\
\t\tABCDE12345\tdev.aegis.macos.PacketTunnel (0.1.0/8)\tFrivane\t[terminated waiting to uninstall on reboot]\n";

fn listing(rows: &[(&str, &str, &str)]) -> String {
    let mut text = String::from("enabled\tactive\tteamID\tbundleID (version)\tname\t[state]\n");
    for (team, id, state) in rows {
        text.push_str(&format!("*\t*\t{team}\t{id}\tFrivane\t[{state}]\n"));
    }
    text
}

// ---------------------------------------------------------------------------
// v45: joining with an invitation file, and the Russian menu.

fn cyrillic(text: &str) -> bool {
    text.chars().any(|c| ('\u{0400}'..='\u{04FF}').contains(&c))
}

#[path = "menu_model/tests/state.rs"]
mod state;

#[path = "menu_model/tests/parsing.rs"]
mod parsing;

#[path = "menu_model/tests/certificate.rs"]
mod certificate;

#[path = "menu_model/tests/explanations.rs"]
mod explanations;

#[path = "menu_model/tests/authorization.rs"]
mod authorization;

#[path = "menu_model/tests/held.rs"]
mod held;
