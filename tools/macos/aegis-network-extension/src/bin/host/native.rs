use aegis_network_extension::host_lifecycle::{
    parse_host_args, protocol_flags_text, save_refusal_may_be_durable, ActivationTracker,
    DeactivationTracker, HostCommand, OwnedVerb, ProfileLine, ReplacementDecision, ResultClaim,
    ACTIVATION_TIMEOUT_SECS, DEACTIVATION_TIMEOUT_SECS, EXIT_USAGE, UNAVAILABLE, USAGE,
};
use objc2::runtime::ProtocolObject;
use objc2::{define_class, msg_send, rc::Retained, AnyThread};
use objc2_foundation::NSError;
use objc2_foundation::{NSObject, NSObjectProtocol, NSString};
use objc2_system_extensions::{
    OSSystemExtensionErrorDomain, OSSystemExtensionManager, OSSystemExtensionProperties,
    OSSystemExtensionReplacementAction, OSSystemExtensionRequest, OSSystemExtensionRequestDelegate,
    OSSystemExtensionRequestResult,
};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

#[path = "fleet_commands.rs"]
pub(super) mod fleet_commands;

#[path = "runtime.rs"]
mod runtime;
use runtime::*;

/// S16a: the held tree's public terms from the provider, bounded like
/// any XPC verb (10 s, and never past the verb's own deadline), before
/// any profile preference is touched. The requested relay must be the
/// held signed relay host; DNS and MTU are the provider's. No host-side
/// `Aegis/` tree is read.
fn provider_policy(
    relay: std::net::IpAddr,
    operation: &aegis_network_extension::manager::Operation,
) -> Result<
    (
        aegis_network_extension::profile_terms::ProfileTerms,
        aegis_network_extension::policy::FullWide,
    ),
    aegis_network_extension::profile_terms::TermsFailure,
> {
    use aegis_network_extension::{
        profile_terms::{host_policy, TermsFailure},
        provider_xpc::{query_provider, Verb},
    };
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = sender.send(query_provider(Verb::ProfileTerms));
    });
    match receiver.recv_timeout(Duration::from_secs(10).min(operation.remaining())) {
        Ok(reply) => host_policy(reply, relay),
        Err(_) => Err(TermsFailure::Timeout),
    }
}

fn run_save_or_owned(command: HostCommand) -> ! {
    use aegis_network_extension::{
        configuration::PROVIDER_ID,
        manager::{
            self, fresh_owner_generation, Action, Operation, OwnedTarget, ProfileIntent, SaveMode,
        },
    };
    use std::sync::Arc;
    // One deadline for the whole verb: the terms query and the
    // preference operation both spend from it.
    let operation = Operation::begin();
    let save_mode = match command {
        HostCommand::SaveProfile {
            replace_existing: true,
            ..
        } => Some(SaveMode::ReplaceExisting),
        HostCommand::SaveProfile { .. } => Some(SaveMode::New),
        HostCommand::RewriteStaleProfile { .. } => Some(SaveMode::RewriteStale),
        _ => None,
    };
    let save = save_mode.is_some();
    let lan_access = match &command {
        HostCommand::SaveProfile { lan_access, .. }
        | HostCommand::RewriteStaleProfile { lan_access, .. } => *lan_access,
        _ => aegis_network_extension::configuration::LanAccess::Block,
    };
    let (generation, relay, action) = match command {
        HostCommand::SaveProfile { relay, .. } | HostCommand::RewriteStaleProfile { relay, .. } => {
            (fresh_owner_generation(), relay, None)
        }
        HostCommand::Owned {
            verb,
            owner_generation,
            relay,
            window,
        } => (
            owner_generation,
            relay,
            Some(match verb {
                OwnedVerb::Connect => Action::Connect(window),
                OwnedVerb::Disconnect => Action::Disconnect,
                OwnedVerb::Status => Action::Status,
                OwnedVerb::RepairRuntime => Action::RepairRuntime,
            }),
        ),
        _ => unreachable!("only save/owned verbs reach this path"),
    };
    // A save, connect or repair needs the provider's admitted terms. A
    // disconnect or status read does not: it matches the saved profile's
    // own typed intent, so a stop never depends on provider XPC or on
    // the held tree (S16a). Nothing is saved before the terms are
    // admitted, so a refusal here is a known-unsaved result.
    let mut profile_sha256 = None;
    let target = if action.is_none_or(Action::needs_terms) {
        let (terms, policy) = match provider_policy(relay, &operation) {
            Ok(admitted) => admitted,
            Err(failure) => {
                if save {
                    println!("owner_generation={generation} saved=false");
                }
                eprintln!("owner_generation={generation} {}", failure.code());
                std::process::exit(failure.exit());
            }
        };
        profile_sha256 = Some(terms.profile_sha256);
        OwnedTarget::Terms(ProfileIntent {
            lan_access,
            provider_id: PROVIDER_ID.into(),
            owner_generation: generation.clone(),
            policy,
        })
    } else {
        OwnedTarget::Saved {
            provider_id: PROVIDER_ID.into(),
            owner_generation: generation.clone(),
            relay,
        }
    };
    // A save may be durable before any result is known, so its owner
    // generation reaches stdout on every outcome, expiry included.
    watchdog(
        &operation,
        if save {
            format!("owner_generation={generation} saved=unknown")
        } else {
            format!("owner_generation={generation} result=unknown")
        },
    );
    let digest = profile_sha256
        .map(|digest| format!(" profile_sha256={digest}"))
        .unwrap_or_default();
    let owned_completion = |generation: String, digest: String| -> manager::Completion {
        Arc::new(move |result| {
            claim_result();
            match result {
                Ok(status) => {
                    println!(
                        "owner_generation={generation}{digest} native_vpn_status={} native_acceptance=false",
                        status.0
                    );
                    std::process::exit(0);
                }
                Err(code) => {
                    eprintln!("owner_generation={generation} {code}");
                    std::process::exit(2);
                }
            }
        })
    };
    let save_completion = |generation: String, digest: String| -> manager::SaveCompletion {
        Arc::new(move |result| {
            claim_result();
            match result {
                Ok(report) => {
                    println!(
                        "owner_generation={generation} saved=true{digest} native_vpn_status={} native_acceptance=false",
                        report.status.0
                    );
                    if report.replaced {
                        eprintln!("owner_generation={generation} replaced_existing_profile");
                    }
                    std::process::exit(0);
                }
                Err(failure) => {
                    let saved = if save_refusal_may_be_durable(failure.code) {
                        "unknown"
                    } else {
                        "false"
                    };
                    println!("owner_generation={generation} saved={saved}");
                    eprintln!("owner_generation={generation} {}", failure.code);
                    if let Some(line) = failure.reloaded_line(&generation) {
                        eprintln!("{line}");
                    }
                    std::process::exit(2);
                }
            }
        })
    };
    match (save_mode, action, target) {
        (Some(mode), None, OwnedTarget::Terms(intent)) => {
            manager::save_profile(intent, mode, operation, save_completion(generation, digest))
        }
        (Some(_), _, _) | (None, None, _) => {
            unreachable!("a save always has terms and no owned action")
        }
        (None, Some(action), target) => manager::act_owned(
            target,
            action,
            operation,
            owned_completion(generation, digest),
        ),
    }
    run_profile_loop();
}

fn run_list() -> ! {
    use aegis_network_extension::manager::{list_provider, ListCompletion, Operation};
    use std::sync::Arc;
    let operation = Operation::begin();
    watchdog(&operation, "profiles=unknown".into());
    let completion: ListCompletion = Arc::new(|result| {
        claim_result();
        match result {
            Ok(profiles) => {
                for (index, p) in profiles.iter().enumerate() {
                    let line = ProfileLine {
                        lan_access: p.lan_access,
                        index,
                        owner_generation: p.owner_generation.clone(),
                        scutil_service_id: p.scutil_service_id.clone(),
                        intent_valid: p.intent_valid,
                        enabled: p.enabled,
                        on_demand_enabled: p.on_demand_enabled,
                        native_vpn_status: p.status.0,
                    };
                    println!("{}", line.format());
                    // Diagnosis only, on stderr so the stable stdout line
                    // format the harness parses is unchanged.
                    eprintln!(
                        "profile_diag index={index} intent_error={} {} lan={}",
                        p.intent_error.unwrap_or("none"),
                        protocol_flags_text(p.flags),
                        p.lan_access.code()
                    );
                }
                println!("profiles={} native_acceptance=false", profiles.len());
                std::process::exit(0);
            }
            Err(code) => {
                eprintln!("{code}");
                std::process::exit(2);
            }
        }
    });
    list_provider(operation, completion);
    run_profile_loop();
}

fn run_emergency_stop() -> ! {
    use aegis_network_extension::manager::{emergency_stop, Operation, StopCompletion};
    use std::sync::Arc;
    let operation = Operation::begin();
    watchdog(&operation, "emergency_stop_requested=unknown".into());
    let completion: StopCompletion = Arc::new(|result| {
        claim_result();
        match result {
            Ok(stopped) => {
                for (index, s) in stopped.iter().enumerate() {
                    println!(
                    "stop_requested index={index} owner_generation={} native_vpn_status_before={} on_demand_enabled={}",
                    s.owner_generation.as_deref().unwrap_or(UNAVAILABLE),
                    s.status_before.0,
                    s.on_demand_enabled
                );
                    if s.on_demand_enabled {
                        eprintln!("on-demand is enabled for profile {index} and may restart the tunnel; run --remove-profile");
                    }
                }
                // A stop request is not an observed disconnect.
                println!(
                    "emergency_stop_requested={} disconnected=unknown",
                    stopped.len()
                );
                std::process::exit(0);
            }
            Err(code) => {
                eprintln!("{code}");
                std::process::exit(2);
            }
        }
    });
    emergency_stop(operation, completion);
    run_profile_loop();
}

fn run_remove() -> ! {
    use aegis_network_extension::manager::{
        remove_provider_profiles, Operation, RemovalCompletion,
    };
    use std::sync::Arc;
    let operation = Operation::begin();
    watchdog(&operation, "profiles_removed=unknown".into());
    let completion: RemovalCompletion = Arc::new(|result| {
        claim_result();
        match result {
            Ok(report) => {
                println!(
                    "profiles_found={} profiles_removed={} removal_failed={} profiles_remaining={}",
                    report.found, report.removed, report.failed, report.remaining
                );
                std::process::exit(if report.complete() { 0 } else { 2 });
            }
            Err(code) => {
                println!("profiles_removed=unknown");
                eprintln!("{code}");
                std::process::exit(2);
            }
        }
    });
    remove_provider_profiles(operation, completion);
    run_profile_loop();
}

/// One bounded `--ping`/`--status`/`--profile-terms`/`--forget-identity` exchange with the
/// installed provider; `--forget-identity` and `--renew` first need an
/// administrator's password at the system prompt (67 without it, nothing
/// sent). Exit 0 with one JSON line; 65 for a provider
/// refusal or malformed reply (v30: and a closed `--identity-gate`); 69
/// when the service is unavailable or its signer is refused; 74 when a
/// forget left key material it should have removed; 75 when no reply
/// arrives within the budget.
fn run_xpc(verb: aegis_network_extension::provider_xpc::Verb) -> ! {
    use aegis_network_extension::{
        identity_import::authorization::IdentityChange,
        provider_xpc::{query_provider, query_provider_authorized, Verb},
    };
    if verb.requires_authorization() {
        // `--forget-identity` / `--renew`: an administrator approves
        // this one request before anything is sent.
        let change = if verb == Verb::Renew {
            IdentityChange::Renew
        } else {
            IdentityChange::Forget
        };
        let approval = authorize_or_exit(None, &change);
        start_xpc_watchdog(None);
        finish_xpc(query_provider_authorized(verb, approval))
    }
    start_xpc_watchdog(None);
    let started = std::time::Instant::now();
    let reply = query_provider(verb);
    // v31: `--status` and `--ping` also show a renewal that needs
    // attention (failing, deferred beside the armed guard, expired), on
    // stderr, within what is left of the XPC bound.
    if aegis_network_extension::host_lifecycle::renewal_line_wanted(verb, &reply) {
        if let Some(line) = renewal_line_within(RENEWAL_LINE_BOUND, started) {
            eprintln!("{line}");
        }
    }
    finish_xpc(reply)
}

#[path = "identity_commands.rs"]
mod identity_commands;
use identity_commands::*;

/// S20b: the filter verbs' watchdog. A dispatched save or removal whose
/// result did not arrive in time is unknown, never success.
fn filter_watchdog(operation: &aegis_network_extension::manager::Operation) {
    use aegis_network_extension::host_lifecycle::FilterOutcome;
    let owner = operation.clone();
    std::thread::spawn(move || {
        std::thread::sleep(owner.remaining());
        owner.cancel();
        if !RESULT.claim() {
            return;
        }
        println!("{} result=unknown", FilterOutcome::Timeout.prefix());
        eprintln!("filter operation expired; pending result unknown");
        std::process::exit(FilterOutcome::Timeout.exit());
    });
}

/// The one `filter_result=` stdout line (and, for `--filter-status`, the
/// provider's decoded reply on a second line) and the outcome's exit.
fn finish_filter(
    outcome: aegis_network_extension::host_lifecycle::FilterOutcome,
    fields: &str,
    reply: Option<String>,
) -> ! {
    claim_result();
    println!("{} {fields}", outcome.prefix());
    if let Some(reply) = reply {
        println!("{reply}");
    }
    if let Some(detail) = outcome.detail() {
        eprintln!("{detail}");
    }
    std::process::exit(outcome.exit());
}

/// The provider's `filter-status`, bounded like any XPC verb (10 s and
/// never past the verb's own deadline).
fn filter_attachment(
    operation: &aegis_network_extension::manager::Operation,
) -> aegis_network_extension::host_lifecycle::FilterAttachment {
    use aegis_network_extension::{
        host_lifecycle::{xpc_error_exit, FilterAttachment, EXIT_XPC_REFUSED},
        provider_xpc::{query_provider, Reply, Verb},
    };
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = sender.send(query_provider(Verb::FilterStatus));
    });
    match receiver.recv_timeout(Duration::from_secs(10).min(operation.remaining())) {
        Ok(Ok(Reply::FilterStatus(report))) => FilterAttachment::Report(report),
        Ok(Ok(Reply::Refused(code))) => FilterAttachment::Refused(code),
        Ok(Ok(_)) => FilterAttachment::Refused("reply_verb_mismatch".into()),
        Ok(Err(code)) if xpc_error_exit(code) == EXIT_XPC_REFUSED => {
            FilterAttachment::Refused(code.into())
        }
        Ok(Err(code)) => FilterAttachment::Unavailable(code),
        Err(_) => FilterAttachment::Unavailable("xpc_timeout"),
    }
}

/// S20b `--filter-status`, `--enable-filter`, `--disable-filter` and
/// `--remove-filter`: one bounded NEFilterManager operation (30 s; 120 s
/// for an enable, which may wait for the user's answer to macOS's
/// "would like to filter network content" alert). Exit codes and the
/// result line are in `host_lifecycle` (`FilterOutcome`).
fn run_filter(command: HostCommand) -> ! {
    use aegis_network_extension::{
        filter_manager::{disable_filter, enable_filter, read_filter, remove_filter},
        host_lifecycle::{
            attachment_fields, disable_outcome, enable_outcome, filter_failure, remove_outcome,
            status_outcome, FilterAttachment, FilterOutcome, FILTER_ENABLE_SECS, FILTER_VERB_SECS,
        },
        manager::Operation,
        provider_xpc::{encode_reply, Reply},
    };
    use std::sync::Arc;
    // v26: before the verb's own bound starts, so the prompt's wait
    // never eats into the NEFilterManager operation.
    if aegis_network_extension::host_lifecycle::filter_requires_authorization(&command) {
        approve_filter_or_exit();
    }
    let budget = if command == HostCommand::EnableFilter {
        FILTER_ENABLE_SECS
    } else {
        FILTER_VERB_SECS
    };
    let operation = Operation::with_budget(Duration::from_secs(budget));
    filter_watchdog(&operation);
    match command {
        HostCommand::FilterStatus => {
            let bound = operation.clone();
            read_filter(
                operation,
                Arc::new(move |result| match result {
                    Ok(readback) => {
                        // The provider is asked only about an exact,
                        // enabled configuration.
                        let attachment = (enable_outcome(&readback) == FilterOutcome::Ok)
                            .then(|| filter_attachment(&bound));
                        let outcome = attachment.as_ref().map_or_else(
                            || enable_outcome(&readback),
                            |a| status_outcome(&readback, a),
                        );
                        let reply = match &attachment {
                            Some(FilterAttachment::Report(report)) => {
                                encode_reply(&Reply::FilterStatus(report.clone()))
                                    .ok()
                                    .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                            }
                            _ => None,
                        };
                        let fields = format!(
                            "{} {}",
                            readback.fields(),
                            attachment_fields(attachment.as_ref())
                        );
                        finish_filter(outcome, &fields, reply)
                    }
                    Err(code) => finish_filter(filter_failure(code), "configured=unknown", None),
                }),
            );
        }
        HostCommand::EnableFilter => enable_filter(
            operation,
            Arc::new(|result| match result {
                Ok(readback) => finish_filter(enable_outcome(&readback), &readback.fields(), None),
                Err(code) => finish_filter(filter_failure(code), "filter_saved=unknown", None),
            }),
        ),
        HostCommand::DisableFilter => disable_filter(
            operation,
            Arc::new(|result| match result {
                Ok(readback) => finish_filter(disable_outcome(&readback), &readback.fields(), None),
                Err(code) => finish_filter(filter_failure(code), "filter_saved=unknown", None),
            }),
        ),
        HostCommand::RemoveFilter => remove_filter(
            operation,
            Arc::new(|result| match result {
                Ok((found, after)) => finish_filter(
                    remove_outcome(&after),
                    &format!(
                        "filter_found={} filter_remaining={}",
                        u8::from(found),
                        u8::from(after.configured)
                    ),
                    None,
                ),
                Err(code) => finish_filter(filter_failure(code), "filter_removed=unknown", None),
            }),
        ),
        _ => unreachable!("only filter verbs reach this path"),
    }
    run_profile_loop();
}

/// Explicit user-operated activation request for this provider only. The
/// run loop stops on the finish or failure callback and the host gives up
/// after `ACTIVATION_TIMEOUT_SECS`. Exit codes are in `host_lifecycle`.
fn run_activation() -> ! {
    use aegis_network_extension::configuration::PROVIDER_ID;
    if objc2::MainThreadMarker::new().is_none() {
        eprintln!("main_thread_required");
        std::process::exit(EXIT_USAGE);
    }
    *activation() = Some(ActivationTracker::default());
    let id = NSString::from_str(PROVIDER_ID);
    // The request's delegate is weak; both stay alive until exit.
    let delegate: Retained<ApprovalDelegate> =
        unsafe { msg_send![ApprovalDelegate::alloc(), init] };
    let request = unsafe {
        OSSystemExtensionRequest::activationRequestForExtension_queue(
            &id,
            dispatch2::DispatchQueue::main(),
        )
    };
    unsafe {
        request.setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
        OSSystemExtensionManager::sharedManager().submitRequest(&request);
    }
    wait_for_request(
        ACTIVATION_TIMEOUT_SECS,
        || activation().as_ref().is_some_and(|t| t.outcome().is_some()),
        || {
            if let Some(t) = activation().as_mut() {
                t.timed_out();
            }
        },
    );
    // Apple's completed callback is not a Mach-service readiness signal.
    // Probe only then (never dial the old provider on pending/reboot), and
    // pin the host's build as well as the signer on every fresh connection.
    // A final version mismatch is checked once without the version: an
    // older AEGIS build still answers the signer requirement.
    let outcome = activation().as_ref().and_then(|t| t.outcome().cloned());
    let started = Instant::now();
    let readiness = aegis_network_extension::host_lifecycle::distinguish_unsatisfied_peer(
        aegis_network_extension::host_lifecycle::wait_for_provider_service(
            outcome.as_ref(),
            aegis_network_extension::provider_xpc::probe_provider_service,
            || started.elapsed(),
            std::thread::sleep,
        ),
        aegis_network_extension::provider_xpc::probe_signed_aegis_provider,
    );
    let service_ready = match readiness {
        Ok(true) => "true",
        Ok(false) => "not_checked",
        Err(code) => {
            eprintln!(
                "{}",
                aegis_network_extension::host_lifecycle::provider_service_failure_text(code)
            );
            if let Some(t) = activation().as_mut() {
                t.service_readiness_failed(code);
            }
            "false"
        }
    };
    let (line, code) = {
        let guard = activation();
        let t = guard.as_ref().expect("activation tracker installed");
        (t.report_line(), t.exit_code())
    };
    println!("{line} provider_service_ready={service_ready}");
    drop((delegate, request));
    std::process::exit(code);
}

/// Runs the main run loop in slices until the request settles or
/// `timeout_secs` pass; on expiry `expire` settles it as a timeout.
fn wait_for_request(timeout_secs: u64, settled: impl Fn() -> bool, expire: impl Fn()) {
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    loop {
        if settled() {
            break;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            expire();
            break;
        }
        let slice = remaining.min(Duration::from_secs(1)).as_secs_f64();
        if unsafe { CFRunLoopRunInMode(kCFRunLoopDefaultMode, slice, 0) } == RUN_LOOP_FINISHED {
            // The main run loop services the main queue, so an empty mode
            // is unexpected; wait out the slice instead of spinning.
            std::thread::sleep(Duration::from_secs_f64(slice));
        }
    }
}

/// S21: explicit user-operated deactivation request for this provider
/// only, bounded like an activation (`DEACTIVATION_TIMEOUT_SECS`). The
/// run loop stops on the finish or failure callback. One
/// `deactivation_result=` stdout line; exit codes in `host_lifecycle`.
fn run_deactivation() -> ! {
    use aegis_network_extension::configuration::PROVIDER_ID;
    if objc2::MainThreadMarker::new().is_none() {
        eprintln!("main_thread_required");
        std::process::exit(EXIT_USAGE);
    }
    *deactivation() = Some(DeactivationTracker::default());
    let id = NSString::from_str(PROVIDER_ID);
    // The request's delegate is weak; both stay alive until exit.
    let delegate: Retained<ApprovalDelegate> =
        unsafe { msg_send![ApprovalDelegate::alloc(), init] };
    let request = unsafe {
        OSSystemExtensionRequest::deactivationRequestForExtension_queue(
            &id,
            dispatch2::DispatchQueue::main(),
        )
    };
    unsafe {
        request.setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
        OSSystemExtensionManager::sharedManager().submitRequest(&request);
    }
    wait_for_request(
        DEACTIVATION_TIMEOUT_SECS,
        || {
            deactivation()
                .as_ref()
                .is_some_and(|t| t.outcome().is_some())
        },
        || {
            if let Some(t) = deactivation().as_mut() {
                t.timed_out();
            }
        },
    );
    let (line, code) = {
        let guard = deactivation();
        let t = guard.as_ref().expect("deactivation tracker installed");
        (t.report_line(), t.exit_code())
    };
    println!("{line}");
    drop((delegate, request));
    std::process::exit(code);
}

pub fn run() {
    let args: Vec<_> = std::env::args().collect();
    fleet_commands::try_run(&args);
    // v39: opened from Finder (no verb, not a terminal) it is the
    // menu-bar app, which runs these same verbs as children. A terminal
    // start without a verb keeps the usage error below.
    let stdin_is_terminal = unsafe { libc::isatty(libc::STDIN_FILENO) } == 1;
    if aegis_network_extension::menu_model::launched_as_app(&args, stdin_is_terminal) {
        crate::menu_app::run();
    }
    let command = match parse_host_args(&args) {
        Ok(command) => command,
        Err(code) => {
            eprintln!("{code}\n{USAGE}");
            std::process::exit(EXIT_USAGE);
        }
    };
    match command {
        HostCommand::Xpc(verb) => run_xpc(verb),
        HostCommand::Import { dir, remove_source } => run_import(&dir, remove_source),
        HostCommand::Enroll {
            path,
            remove_source,
            replace_identity,
        } => run_enroll(&path, remove_source, replace_identity),
        HostCommand::RequestActivation => run_activation(),
        HostCommand::Deactivate => run_deactivation(),
        HostCommand::List => run_list(),
        HostCommand::RemoveProfile => run_remove(),
        HostCommand::EmergencyStop => run_emergency_stop(),
        command @ (HostCommand::FilterStatus
        | HostCommand::EnableFilter
        | HostCommand::DisableFilter
        | HostCommand::RemoveFilter) => run_filter(command),
        command @ (HostCommand::SaveProfile { .. }
        | HostCommand::RewriteStaleProfile { .. }
        | HostCommand::Owned { .. }) => run_save_or_owned(command),
        HostCommand::Gateway(command) => {
            std::process::exit(aegis_network_extension::gateway_host::run(command))
        }
    }
}
