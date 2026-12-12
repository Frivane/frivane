//! v39 (B-06 menu-bar app, source only; not yet run installed): what the
//! menu-bar app runs, as sequences of the host's own CLI verbs.
//!
//! Every step is one run of this same signed `aegis-ne-host` executable with
//! one existing verb (`HostVerb::args`, which the tests bind to
//! `host_lifecycle::parse_host_args`), bounded from outside as well
//! (`HostVerb::bound`, past the verb's own watchdog). The menu app therefore
//! inherits every check of the CLI unchanged: the identity gate and the
//! administrator prompt of `--import`, the reviewed filter of
//! `--enable-filter`, the provider's terms for `--save-profile` and
//! `--connect`, the exact-intent match of `--disconnect`. It never runs
//! `--disable-filter`, `--remove-filter`, `--forget-identity`, `--renew`,
//! `--remove-profile`, `--deactivate` or `--window-policy`, and it connects
//! only while the leak guard is configured, enabled and attached.

use crate::{
    configuration::{LanAccess, PROVIDER_ID},
    menu_l10n::tr,
    menu_model::{
        self, authorization_rule_line, explain, field, parse_extension_list, parse_filter_status,
        parse_list, result_line, stderr_code, ExtensionState, GuardState, JoinStep, NativeStatus,
        Observation, Probe, APPROVAL_STDERR_PREFIX,
    },
    provider_xpc::{decode_reply, Reply, Verb},
};
use std::{
    io::Read,
    net::IpAddr,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::mpsc,
    time::{Duration, Instant},
};

#[path = "menu_flow/process.rs"]
mod process;
pub use process::*;
mod idle_renewal;
mod profile_repair;

/// The result of one menu action.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    pub ok: bool,
    /// What the menu tells the user.
    pub message: String,
    /// Event-log lines (verb, exit, code; no operand).
    pub events: Vec<String>,
    /// An activation reported that it waits for the System Settings switch.
    pub approval_needed: bool,
}

impl Outcome {
    fn done(message: impl Into<String>, events: Vec<String>) -> Self {
        Self {
            ok: true,
            message: message.into(),
            events,
            approval_needed: false,
        }
    }

    fn failed(message: impl Into<String>, events: Vec<String>) -> Self {
        Self {
            ok: false,
            message: message.into(),
            events,
            approval_needed: false,
        }
    }
}

fn step(runner: &mut dyn Runner, verb: &HostVerb, events: &mut Vec<String>) -> Run {
    let run = runner.host(verb, &mut |_| {});
    events.push(run.summary(verb.name()));
    run
}

/// B-06 macOS LAN gateway (G5): read `--gateway-status` into the
/// observation (`None` when it fails or the host predates it). Run by the
/// menu app beside `refresh`, which it leaves unchanged.
pub fn refresh_gateway(runner: &mut dyn Runner, obs: &mut Observation) -> Vec<String> {
    let run = runner.host(&HostVerb::GatewayStatus, &mut |_| {});
    obs.gateway = if run.ok() {
        crate::gateway_menu::GatewayLine::parse(&run.stdout)
    } else {
        None
    };
    if run.ok() {
        Vec::new()
    } else {
        vec![run.summary("gateway-status")]
    }
}

/// `--gateway-enable BRIDGE CIDRS` (an administrator prompt, then the
/// helper), then the status read again.
pub fn gateway_enable(
    runner: &mut dyn Runner,
    obs: &mut Observation,
    interface: &str,
    cidrs: &str,
) -> Outcome {
    let mut events = Vec::new();
    let run = step(
        runner,
        &HostVerb::GatewayEnable {
            interface: interface.to_owned(),
            cidrs: cidrs.to_owned(),
        },
        &mut events,
    );
    let message = gateway_message(&run, true, &mut events);
    events.extend(refresh_gateway(runner, obs));
    if run.ok() {
        Outcome::done(message, events)
    } else {
        Outcome::failed(message, events)
    }
}

/// `--gateway-disable`, then the status read again.
pub fn gateway_disable(runner: &mut dyn Runner, obs: &mut Observation) -> Outcome {
    let mut events = Vec::new();
    let run = step(runner, &HostVerb::GatewayDisable, &mut events);
    let message = gateway_message(&run, false, &mut events);
    events.extend(refresh_gateway(runner, obs));
    if run.ok() {
        Outcome::done(message, events)
    } else {
        Outcome::failed(message, events)
    }
}

/// Read everything the menu shows. `full` also reads the slower or rarer
/// facts (the extension list, the certificate, the leak guard, identity
/// presence); a light refresh reads the profile and the provider's phase.
/// Also, once per application launch and only when disconnected, rewrites a
/// profile an older build saved and requests one idle renewal.
pub fn refresh(
    runner: &mut dyn Runner,
    obs: &mut Observation,
    full: bool,
    now: u64,
) -> Vec<String> {
    let mut events = Vec::new();
    let enabled_before = matches!(obs.extension, ExtensionState::Enabled { .. });
    if full || !enabled_before {
        let run = runner.extension_list();
        obs.extension = if run.ok() {
            parse_extension_list(&run.stdout)
        } else {
            events.push(run.summary("systemextensionsctl list"));
            ExtensionState::Unknown
        };
    }
    let enabled = matches!(obs.extension, ExtensionState::Enabled { .. });
    if enabled {
        obs.approval_requested = false;
    }
    let run = runner.host(&HostVerb::List, &mut |_| {});
    obs.profiles = if run.ok() {
        match parse_list(&run.stdout) {
            Ok(profiles) => Probe::Ok(profiles),
            Err(code) => Probe::Failed {
                exit: run.exit,
                code: Some(code.into()),
            },
        }
    } else {
        events.push(run.summary("list"));
        run.failed()
    };
    obs.note_status(now);
    // An unreadable extension list does not stop the provider queries: they
    // fail on their own (exit 69) when nothing answers.
    if !enabled && obs.extension != ExtensionState::Unknown {
        obs.provider = Probe::Unknown;
        obs.identity_present = None;
        obs.cert = None;
        obs.filter = Probe::Unknown;
        obs.refreshed = true;
        return events;
    }
    let run = runner.host(&HostVerb::ProviderStatus, &mut |_| {});
    obs.provider = match run.reply(Verb::Status) {
        Some(Reply::Status(status)) => Probe::Ok(status),
        _ => {
            events.push(run.summary("status"));
            run.failed()
        }
    };
    let reachable = !obs.provider.provider_unreachable();
    if reachable && (full || obs.identity_present != Some(true)) {
        let run = runner.host(&HostVerb::Ping, &mut |_| {});
        obs.identity_present = match run.reply(Verb::Ping) {
            Some(Reply::Ping(ping)) => Some(ping.identity_present),
            _ => {
                events.push(run.summary("ping"));
                None
            }
        };
    }
    let up = obs.native_status().is_some_and(NativeStatus::tunnel_up);
    profile_repair::rewrite_once(runner, obs, &mut events);
    idle_renewal::request_once(runner, obs, &mut events);
    if reachable && (full || up || obs.cert.is_none()) {
        let run = runner.host(&HostVerb::CertStatus, &mut |_| {});
        obs.cert = match run.reply(Verb::CertStatus) {
            Some(Reply::CertStatus(report)) => Some(report),
            // `no_epoch`: no record yet (no session since the provider
            // started); anything else is shown in the event log.
            _ => {
                if run.code().as_deref() != Some("no_epoch") {
                    events.push(run.summary("cert-status"));
                }
                None
            }
        };
    }
    // While a tunnel is up, a filter last read as not running is read every
    // time, and so is one the provider says has stopped: Turn On Leak Guard
    // must be offered, and withdrawn, as soon as it changes.
    let guard_changing =
        up && (obs.guard_stopped() || !matches!(obs.guard(), GuardState::On { .. }));
    if full || guard_changing || matches!(obs.filter, Probe::Unknown) {
        let run = runner.host(&HostVerb::FilterStatus, &mut |_| {});
        obs.filter = match parse_filter_status(&run.stdout) {
            Some(view) => Probe::Ok(view),
            None => {
                events.push(run.summary("filter-status"));
                run.failed()
            }
        };
    }
    obs.refreshed = true;
    events
}

/// The leak guard must be configured, enabled and attached before a
/// connect; a missing or disabled configuration is turned on first
/// (`--enable-filter`, macOS's Allow alert on the first save).
fn ensure_guard(runner: &mut dyn Runner, events: &mut Vec<String>) -> Result<(), String> {
    let read = |runner: &mut dyn Runner, events: &mut Vec<String>| {
        let run = step(runner, &HostVerb::FilterStatus, events);
        parse_filter_status(&run.stdout).map_or(GuardState::Failed, |view| view.guard())
    };
    let mut guard = read(runner, events);
    if guard == GuardState::Off {
        let run = step(runner, &HostVerb::EnableFilter, events);
        let outcome = result_line(&run.stdout, "filter_result=")
            .and_then(|line| field(line, "filter_result"));
        if outcome != Some("ok") {
            return Err(explain::enable_filter(outcome));
        }
        guard = read(runner, events);
    }
    match guard {
        GuardState::On { .. } => Ok(()),
        _ => Err(tr(
            "The leak guard is not running, so Frivane does not connect. Choose Turn On Leak Guard, or restart the Mac and try again.",
            "Защита от утечек не работает, поэтому Frivane не подключается. Выберите «Включить защиту от утечек…» или перезагрузите Mac и повторите.",
        )
        .into()),
    }
}

/// The relay host of the provider's held, signed terms.
fn held_relay(runner: &mut dyn Runner, events: &mut Vec<String>) -> Result<IpAddr, String> {
    let run = step(runner, &HostVerb::ProfileTerms, events);
    match run.reply(Verb::ProfileTerms) {
        Some(Reply::ProfileTerms(terms)) => Ok(terms.relay.ip()),
        _ => Err(explain::with_code(
            &explain::provider(run.exit),
            run.code().as_deref(),
        )),
    }
}

/// Save (or, `replace`, rewrite the one idle) AEGIS profile for `relay`;
/// the owner generation the host minted.
fn save(
    runner: &mut dyn Runner,
    relay: IpAddr,
    replace: bool,
    lan_access: LanAccess,
    events: &mut Vec<String>,
) -> Result<String, String> {
    let run = step(
        runner,
        &HostVerb::SaveProfile {
            relay,
            replace_existing: replace,
            lan_access,
        },
        events,
    );
    let line = result_line(&run.stdout, "owner_generation=");
    match (
        run.ok(),
        line.and_then(|l| field(l, "saved")),
        line.and_then(|l| field(l, "owner_generation")),
    ) {
        (true, Some("true"), Some(generation)) => Ok(generation.to_owned()),
        _ => {
            let code = run.code();
            Err(explain::with_code(
                &explain::profile(code.as_deref()),
                code.as_deref(),
            ))
        }
    }
}

/// The one AEGIS profile's owner generation, saving or rewriting it when
/// there is none or it no longer matches.
fn owned_generation(
    runner: &mut dyn Runner,
    relay: IpAddr,
    events: &mut Vec<String>,
) -> Result<(String, LanAccess), String> {
    let run = step(runner, &HostVerb::List, events);
    let profiles = parse_list(&run.stdout).map_err(|code| {
        explain::with_code(
            tr(
                "Frivane could not read its VPN configuration.",
                "Frivane не удалось прочитать свою конфигурацию VPN.",
            ),
            Some(code),
        )
    })?;
    match profiles.as_slice() {
        [] => save(runner, relay, false, LanAccess::Allow, events).map(|g| (g, LanAccess::Allow)),
        [profile] => match &profile.owner_generation {
            Some(generation) if profile.intent_valid => {
                Ok((generation.clone(), profile.lan_access))
            }
            _ if NativeStatus::from_raw(profile.native_vpn_status).tunnel_up() => {
                Err(explain::with_code(
                    &explain::profile(Some("existing_profile_not_idle")),
                    Some("existing_profile_not_idle"),
                ))
            }
            _ => save(runner, relay, true, profile.lan_access, events)
                .map(|g| (g, profile.lan_access)),
        },
        _ => Err(explain::with_code(
            &explain::profile(Some("multiple_provider_profiles_refused")),
            Some("multiple_provider_profiles_refused"),
        )),
    }
}

/// A connect that failed because the saved profile no longer matches the
/// held terms: the profile is rewritten once and the connect retried.
/// `--list` names no relay, so a profile saved for the server of an earlier
/// invitation is found here (`exact_owned_profile_required`). The host's
/// `save_target` still refuses a busy profile and more than one.
const STALE_PROFILE: [&str; 5] = [
    "exact_owned_profile_required",
    "saved_profile_typed_intent_mismatch",
    "saved_profile_generation_mismatch",
    "profile_generation_changed",
    "profile_relay_mismatch",
];

/// Connect: leak guard on, the held relay, the one profile (saved or
/// rewritten when needed), then `--connect`. A requested start is not an
/// observed connection; the menu's refresh shows what macOS reports.
pub fn connect(runner: &mut dyn Runner) -> Outcome {
    let mut events = Vec::new();
    if let Err(message) = ensure_guard(runner, &mut events) {
        return Outcome::failed(message, events);
    }
    let relay = match held_relay(runner, &mut events) {
        Ok(relay) => relay,
        Err(message) => return Outcome::failed(message, events),
    };
    let (generation, lan_access) = match owned_generation(runner, relay, &mut events) {
        Ok(generation) => generation,
        Err(message) => return Outcome::failed(message, events),
    };
    let start = |runner: &mut dyn Runner, generation: String, events: &mut Vec<String>| {
        step(
            runner,
            &HostVerb::Connect {
                owner_generation: generation,
                relay,
            },
            events,
        )
    };
    let mut run = start(runner, generation, &mut events);
    if !run.ok()
        && run
            .code()
            .is_some_and(|code| STALE_PROFILE.contains(&code.as_str()))
    {
        match save(runner, relay, true, lan_access, &mut events) {
            Ok(generation) => run = start(runner, generation, &mut events),
            Err(message) => return Outcome::failed(message, events),
        }
    }
    if run.ok() {
        Outcome::done(tr("Connecting…", "Подключение…"), events)
    } else {
        let code = run.code();
        Outcome::failed(
            explain::with_code(&explain::profile(code.as_deref()), code.as_deref()),
            events,
        )
    }
}

/// Apply a LAN choice only to the profile the user saw. A connected change
/// requires explicit confirmation, an observed disconnect, then a verified
/// save before a new start. A failed step never falls through to the next.
pub fn change_lan(
    runner: &mut dyn Runner,
    expected_generation: &str,
    lan_access: LanAccess,
    reconnect: bool,
) -> Outcome {
    let mut events = Vec::new();
    let refused = || {
        tr(
            "The VPN configuration changed. Refresh and try again.",
            "Конфигурация VPN изменилась. Обновите состояние и повторите.",
        )
        .to_owned()
    };
    let read = |runner: &mut dyn Runner, events: &mut Vec<String>| {
        let run = step(runner, &HostVerb::List, events);
        if !run.ok() {
            return Err(refused());
        }
        let profiles = parse_list(&run.stdout).map_err(|_| refused())?;
        match profiles.as_slice() {
            [profile]
                if profile.intent_valid
                    && profile.owner_generation.as_deref() == Some(expected_generation) =>
            {
                Ok(profile.clone())
            }
            _ => Err(refused()),
        }
    };
    let work = (|| {
        let profile = read(runner, &mut events)?;
        let status = NativeStatus::from_raw(profile.native_vpn_status);
        if (reconnect && status != NativeStatus::Connected)
            || (!reconnect && !matches!(status, NativeStatus::Disconnected | NativeStatus::Invalid))
        {
            return Err(refused());
        }
        let relay = held_relay(runner, &mut events)?;
        if reconnect {
            let stopped = step(
                runner,
                &HostVerb::Disconnect {
                    owner_generation: expected_generation.into(),
                    relay,
                },
                &mut events,
            );
            if !stopped.ok() {
                return Err(refused());
            }
            let until = Instant::now() + Duration::from_secs(20);
            loop {
                let profile = read(runner, &mut events)?;
                if matches!(
                    NativeStatus::from_raw(profile.native_vpn_status),
                    NativeStatus::Disconnected | NativeStatus::Invalid
                ) {
                    break;
                }
                if Instant::now() >= until {
                    return Err(refused());
                }
                std::thread::sleep(Duration::from_millis(250));
            }
        }
        let generation = save(runner, relay, true, lan_access, &mut events)?;
        Ok((generation, relay))
    })();
    let (generation, relay) = match work {
        Ok(saved) => saved,
        Err(message) => return Outcome::failed(message, events),
    };
    if reconnect {
        if let Err(message) = ensure_guard(runner, &mut events) {
            return Outcome::failed(message, events);
        }
        let run = step(
            runner,
            &HostVerb::Connect {
                owner_generation: generation,
                relay,
            },
            &mut events,
        );
        if run.ok() {
            Outcome::done(tr("Connecting…", "Подключение…"), events)
        } else {
            let code = run.code();
            Outcome::failed(
                explain::with_code(&explain::profile(code.as_deref()), code.as_deref()),
                events,
            )
        }
    } else {
        Outcome::done(crate::menu_l10n::local_network(), events)
    }
}

/// Disconnect the one profile by its exact saved intent; when that cannot
/// be named (no terms, a stale profile) or is refused, request a stop of
/// every AEGIS profile (`--emergency-stop`). A requested stop is not an
/// observed disconnect; the menu's refresh shows it.
pub fn disconnect(runner: &mut dyn Runner) -> Outcome {
    let mut events = Vec::new();
    let run = step(runner, &HostVerb::List, &mut events);
    let generation = parse_list(&run.stdout)
        .ok()
        .and_then(|profiles| match profiles.as_slice() {
            [profile] => profile.owner_generation.clone(),
            _ => None,
        });
    let relay = held_relay(runner, &mut events).ok();
    if let (Some(owner_generation), Some(relay)) = (generation, relay) {
        let run = step(
            runner,
            &HostVerb::Disconnect {
                owner_generation,
                relay,
            },
            &mut events,
        );
        if run.ok() {
            return Outcome::done(tr("Disconnecting…", "Отключение…"), events);
        }
    }
    let mut outcome = force_stop(runner);
    events.append(&mut outcome.events);
    outcome.events = events;
    outcome
}

/// `--emergency-stop`: a stop request for every AEGIS profile.
pub fn force_stop(runner: &mut dyn Runner) -> Outcome {
    let mut events = Vec::new();
    let run = step(runner, &HostVerb::EmergencyStop, &mut events);
    if run.ok() {
        Outcome::done(tr("Stop requested.", "Остановка запрошена."), events)
    } else {
        Outcome::failed(
            explain::with_code(
                tr(
                    "Frivane could not ask macOS to stop the tunnel. Open System Settings > VPN and switch Frivane off.",
                    "Frivane не удалось попросить macOS остановить туннель. Откройте «Системные настройки» > VPN и выключите Frivane.",
                ),
                run.code().as_deref(),
            ),
            events,
        )
    }
}

/// `--enable-filter` (macOS's "filter network content" Allow alert).
pub fn enable_guard(runner: &mut dyn Runner) -> Outcome {
    let mut events = Vec::new();
    let run = step(runner, &HostVerb::EnableFilter, &mut events);
    let outcome =
        result_line(&run.stdout, "filter_result=").and_then(|line| field(line, "filter_result"));
    let message = explain::enable_filter(outcome);
    if outcome == Some("ok") {
        Outcome::done(message, events)
    } else {
        Outcome::failed(message, events)
    }
}

/// `--request-activation`; `on_approval` runs as soon as the host reports
/// that Apple waits for the switch in System Settings.
pub fn activate(runner: &mut dyn Runner, on_approval: &mut dyn FnMut()) -> Outcome {
    let mut events = Vec::new();
    let mut approval = false;
    let run = runner.host(&HostVerb::RequestActivation, &mut |line| {
        if line.starts_with(APPROVAL_STDERR_PREFIX) && !approval {
            approval = true;
            on_approval();
        }
    });
    events.push(run.summary("request-activation"));
    let reported_line = result_line(&run.stdout, "activation_result=");
    let reported =
        reported_line.and_then(|line| field(line, "needs_user_approval")) == Some("true");
    let service_error = reported_line.and_then(|line| field(line, "provider_service_error"));
    let message = explain::activation(run.exit, service_error);
    let mut outcome = if run.ok() {
        Outcome::done(message, events)
    } else {
        Outcome::failed(message, events)
    };
    outcome.approval_needed = !run.ok() && (approval || reported || run.exit == Some(14));
    outcome
}

/// `--import DIR [--remove-source]`: the host's own admission, the
/// administrator prompt and the manifest check.
pub fn import(runner: &mut dyn Runner, dir: &Path, remove_source: bool) -> Outcome {
    let mut events = Vec::new();
    let verb = HostVerb::Import {
        dir: dir.to_path_buf(),
        remove_source,
    };
    let run = step(runner, &verb, &mut events);
    let code = run.code();
    let message = explain::import(run.exit, code.as_deref());
    let rule = rule_event(&run, verb.name(), &mut events);
    // 73 and 74 committed the new identity; the rest did not, or may not.
    if matches!(run.exit, Some(0 | 73 | 74)) {
        Outcome::done(message, events)
    } else {
        Outcome::failed(
            explain::with_rule(
                &explain::with_code(&message, code.as_deref()),
                rule.as_deref(),
            ),
            events,
        )
    }
}

/// Setup's VPN step: the one profile for the held relay ("Add VPN
/// Configurations" on its first save).
pub fn add_vpn_configuration(runner: &mut dyn Runner) -> Outcome {
    let mut events = Vec::new();
    let relay = match held_relay(runner, &mut events) {
        Ok(relay) => relay,
        Err(message) => return Outcome::failed(message, events),
    };
    match owned_generation(runner, relay, &mut events) {
        Ok(_) => Outcome::done(
            tr(
                "The VPN configuration is ready.",
                "Конфигурация VPN готова.",
            ),
            events,
        ),
        Err(message) => Outcome::failed(message, events),
    }
}

/// A committed enrollment leaves the one profile where Connect would, and
/// does not connect.
///
/// The path is [`owned_generation`]: `--list` (this provider only), create
/// the first profile with Allow, keep one valid idle profile (Connect
/// rewrites it when it names another server), and rewrite
/// one idle profile whose intent does not parse with `--replace-existing`
/// and that profile's saved LAN. A busy profile or more than one is the
/// same typed refusal Connect uses, before any save. The host still admits
/// the write only through `save_target` (this provider, exactly one, idle)
/// and `verify_reloaded`. This step does not prompt; the administrator
/// prompt already ran for the identity import.
pub fn save_enrolled_profile(runner: &mut dyn Runner) -> Outcome {
    let mut events = Vec::new();
    let saved = held_relay(runner, &mut events)
        .and_then(|relay| owned_generation(runner, relay, &mut events).map(|_| ()));
    match saved {
        Ok(()) => Outcome::done(crate::menu_l10n::local_network(), events),
        Err(message) => Outcome::failed(message, events),
    }
}

/// The stderr code at the end of a menu explanation (`(code: …)` /
/// `(код: …)`), when one was attached.
pub fn refusal_code(message: &str) -> Option<String> {
    let rest = message
        .rfind("(code: ")
        .map(|index| index + "(code: ".len())
        .or_else(|| message.rfind("(код: ").map(|index| index + "(код: ".len()))?;
    let token = message[rest..].split(')').next()?.trim();
    if token.is_empty()
        || token.len() > 96
        || !token.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"_:.-".contains(&byte)
        })
    {
        return None;
    }
    Some(token.to_owned())
}

/// Exit of `--enroll` after the identity import has committed and the
/// profile step failed. Adopting a profile the host refused
/// (`existing_provider_profile_refused`, `exact_owned_profile_required`)
/// stays exit 2 with that code. Every other refusal is exit 47
/// (`EXIT_ENROLL_PROFILE_DEFERRED`): the identity stays, and the menu says
/// to choose Connect instead of "Joining failed".
pub fn committed_enroll_profile_exit(code: Option<&str>) -> i32 {
    match code {
        Some("existing_provider_profile_refused" | "exact_owned_profile_required") => 2,
        _ => crate::host_lifecycle::EXIT_ENROLL_PROFILE_DEFERRED,
    }
}

/// v45: `--enroll COPY --remove-source [--replace-identity]`: the host's
/// package admission, precheck, staging and redeem, then the existing
/// import with its administrator prompt. `on_step` hears each progress
/// line. Joined only for a committed import (`enroll_result=joined`).
pub fn join(
    runner: &mut dyn Runner,
    path: &Path,
    replace_identity: bool,
    on_step: &mut dyn FnMut(JoinStep),
) -> Outcome {
    let verb = HostVerb::Enroll {
        path: path.to_path_buf(),
        replace_identity,
    };
    let run = runner.host(&verb, &mut |line| {
        if let Some(step) = JoinStep::from_progress(line) {
            on_step(step);
        }
    });
    let mut events = vec![run.summary(verb.name())];
    let rule = rule_event(&run, verb.name(), &mut events);
    let code = run.code();
    let message = explain::join(run.exit, code.as_deref());
    let joined = result_line(&run.stdout, "enroll_result=")
        .and_then(|line| field(line, "enroll_result"))
        == Some("joined");
    if joined
        && matches!(
            run.exit,
            Some(0 | 73 | 74 | crate::host_lifecycle::EXIT_ENROLL_PROFILE_DEFERRED)
        )
    {
        // 0, 73 and 74 keep their own sentences. Exit 47 already names
        // its typed code inside `explain::join`.
        Outcome::done(message, events)
    } else {
        // An adoption refusal already names its code. Other failures
        // still get the code here, once.
        let named = if message.contains("(code: ") || message.contains("(код: ") {
            message
        } else {
            explain::with_code(&message, code.as_deref())
        };
        Outcome::failed(explain::with_rule(&named, rule.as_deref()), events)
    }
}

/// Whether the menu may start an import now (the provider refuses one while
/// a session is live; the menu says so first).
pub fn import_allowed(obs: &Observation) -> bool {
    !obs.native_status()
        .is_some_and(menu_model::NativeStatus::tunnel_up)
}

/// v45: a join is allowed when an import is (no tunnel).
pub fn join_allowed(obs: &Observation) -> bool {
    import_allowed(obs)
}

#[cfg(test)]
#[path = "menu_flow_tests.rs"]
mod tests;

fn gateway_message(run: &Run, enable: bool, events: &mut Vec<String>) -> String {
    let outcome = crate::gateway_menu::outcome(run.exit, enable);
    if run.exit != Some(67) {
        return outcome.into();
    }
    let code = run.code();
    let code = code
        .as_deref()
        .map(|code| code.strip_prefix("code:").unwrap_or(code));
    let verb = if enable {
        "gateway-enable"
    } else {
        "gateway-disable"
    };
    let rule = rule_event(run, verb, events);
    match explain::no_prompt(explain::Approval::Gateway, code) {
        Some(message) => explain::with_rule(&explain::with_code(&message, code), rule.as_deref()),
        None => outcome.into(),
    }
}

fn rule_event(run: &Run, verb: &str, events: &mut Vec<String>) -> Option<String> {
    let line = authorization_rule_line(&run.stderr)?;
    events.push(format!("{verb} {line}"));
    Some(line)
}
