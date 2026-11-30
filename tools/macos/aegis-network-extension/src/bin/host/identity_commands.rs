use super::*;

/// v31: the most the renewal line may add, and the margin it leaves
/// before the 10 s XPC watchdog.
pub(super) const RENEWAL_LINE_BOUND: Duration = Duration::from_secs(3);
pub(super) const XPC_WATCHDOG_MARGIN: Duration = Duration::from_secs(9);

/// v31: one bounded `cert-status` query for the renewal line; nothing
/// when it is slow, refused or healthy.
pub(super) fn renewal_line_within(bound: Duration, started: std::time::Instant) -> Option<String> {
    use aegis_network_extension::{
        host_lifecycle::renewal_line,
        provider_xpc::{query_provider, Verb},
    };
    let budget = bound.min(XPC_WATCHDOG_MARGIN.saturating_sub(started.elapsed()));
    if budget.is_zero() {
        return None;
    }
    let (sent, received) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = sent.send(renewal_line(&query_provider(Verb::CertStatus)));
    });
    received.recv_timeout(budget).ok().flatten()
}

/// Set once the administrator prompt has been answered (or refused);
/// the prompt watchdog exits only while it is still open.
static PROMPT: ResultClaim = ResultClaim::new();

/// Wait for one administrator prompt (`acquire`), bounded by
/// `PROMPT_TIMEOUT_SECS`. On a refusal, a cancellation or no answer,
/// `refused` prints the verb's stdout line, the code goes to stderr and
/// the host exits `EXIT_AUTHORIZATION_REFUSED`; nothing has been sent or
/// changed. The caller writes its banner first.
pub(super) fn prompt_or_exit<T>(
    timeout_code: &'static str,
    refused: impl Fn(&'static str) + Copy + Send + 'static,
    acquire: impl FnOnce() -> Result<T, &'static str>,
) -> T {
    use aegis_network_extension::{
        host_lifecycle::EXIT_AUTHORIZATION_REFUSED,
        identity_import::authorization::{refusal_report, PROMPT_TIMEOUT_SECS},
    };
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(PROMPT_TIMEOUT_SECS));
        if !PROMPT.claim() {
            return;
        }
        refused(timeout_code);
        eprintln!("{timeout_code}");
        std::process::exit(EXIT_AUTHORIZATION_REFUSED);
    });
    let acquired = acquire();
    if !PROMPT.claim() {
        // The prompt watchdog is exiting.
        loop {
            std::thread::park();
        }
    }
    match acquired {
        Ok(approved) => approved,
        Err(code) => {
            refused(code);
            if let Some(report) = refusal_report(code) {
                eprintln!("{report}");
            }
            eprintln!("{code}");
            std::process::exit(EXIT_AUTHORIZATION_REFUSED);
        }
    }
}

/// Ask for the administrator's approval of one identity change
/// (`identity_import::authorization`, v30: a password-only prompt that
/// names `change`, then the proof for the provider). The system prompt
/// is bounded by `PROMPT_TIMEOUT_SECS`; nothing has been sent when it is
/// refused, cancelled or unanswered. `refused_line` is printed first on
/// stdout (`--import`'s not-sent line). Exit `EXIT_AUTHORIZATION_REFUSED`.
pub(super) fn authorize_or_exit(
    refused_line: Option<&'static str>,
    change: &aegis_network_extension::identity_import::authorization::IdentityChange,
) -> aegis_network_extension::identity_import::authorization::IdentityApproval {
    use aegis_network_extension::identity_import::authorization::{
        approve_identity_change, PROMPT_TIMEOUT_SECS,
    };
    eprintln!(
        "administrator approval required for this identity change; answer the system prompt (at most {PROMPT_TIMEOUT_SECS}s)"
    );
    prompt_or_exit(
        "identity_authorization_timeout",
        move |_| {
            if let Some(line) = refused_line {
                println!("{line}");
            }
        },
        || approve_identity_change(change),
    )
}

/// v26: `--disable-filter` and `--remove-filter` weaken the leak guard,
/// so an administrator approves each at the system prompt
/// (`approve_filter_weakening`, its own right) before NEFilterManager is
/// touched. Refused: one `filter_result=authorization_refused
/// exit_code=67` line, the code on stderr, nothing changed.
pub(super) fn approve_filter_or_exit() {
    use aegis_network_extension::{
        host_lifecycle::FilterOutcome,
        identity_import::authorization::{approve_filter_weakening, PROMPT_TIMEOUT_SECS},
    };
    eprintln!(
        "administrator approval required for this leak-guard change; answer the system prompt (at most {PROMPT_TIMEOUT_SECS}s)"
    );
    prompt_or_exit(
        "filter_authorization_timeout",
        |code| {
            println!(
                "{} filter_changed=false",
                FilterOutcome::AuthorizationRefused(code).prefix()
            )
        },
        approve_filter_weakening,
    )
}

/// `--import DIR [--remove-source]` (S15): admit `DIR` (canonical, 0700,
/// the caller's, no link, only import members), send it in one bounded
/// request and compare the provider's committed manifest with every
/// sent path, length and digest (the provider-rewritten bridge
/// sidecar: presence only). Only an exact match, and only with
/// `--remove-source`, removes `DIR`. An administrator approves the
/// import at the system prompt before it is sent (67 without it). One
/// stdout line of codes and counts; exit codes in `host_lifecycle` (0,
/// 65, 66, 67, 69, 73, 74, 75, 76, 77).
pub(super) fn run_import(dir: &std::path::Path, remove_source: bool) -> ! {
    use aegis_network_extension::{
        host_import::{
            conclude_import, record_import_attempt, SourceTree, JOURNAL_REFUSED,
            JOURNAL_REFUSED_LINE, SOURCE_REFUSED_LINE, TIMEOUT_LINE,
        },
        host_lifecycle::EXIT_IMPORT_SOURCE_REFUSED,
        provider_xpc::query_provider_import,
    };
    let source = match SourceTree::open(dir) {
        Ok(source) => source,
        Err(code) => {
            println!("{SOURCE_REFUSED_LINE}");
            eprintln!("{code}");
            std::process::exit(EXIT_IMPORT_SOURCE_REFUSED);
        }
    };
    // Recorded before anything is sent: an uninstall resume marker
    // written earlier no longer stands once key material may be back.
    let home = std::env::var_os("HOME").filter(|home| std::path::Path::new(home).is_absolute());
    if home.is_none_or(|home| record_import_attempt(std::path::Path::new(&home)).is_err()) {
        println!("{JOURNAL_REFUSED_LINE}");
        eprintln!("{JOURNAL_REFUSED}");
        std::process::exit(EXIT_IMPORT_SOURCE_REFUSED);
    }
    // Nothing has been sent if the administrator does not approve.
    let change =
        aegis_network_extension::identity_import::authorization::IdentityChange::import_of(dir);
    let approval = authorize_or_exit(Some(SOURCE_REFUSED_LINE), &change);
    start_xpc_watchdog(Some(TIMEOUT_LINE));
    let reply = query_provider_import(source.payload(), approval);
    // Claimed before any removal: a reply after the deadline removes
    // nothing, and the watchdog cannot exit during a removal.
    claim_result();
    let outcome = conclude_import(&source, reply, remove_source);
    println!("{}", outcome.stdout);
    if let Some(code) = &outcome.stderr {
        eprintln!("{code}");
    }
    std::process::exit(outcome.exit);
}

/// v45: one bounded provider query (10 s) for the join's precheck.
pub(super) fn bounded_query(
    verb: aegis_network_extension::provider_xpc::Verb,
) -> Result<aegis_network_extension::provider_xpc::Reply, (i32, &'static str)> {
    use aegis_network_extension::{
        host_lifecycle::{xpc_error_exit, EXIT_XPC_REFUSED, EXIT_XPC_TIMEOUT},
        provider_xpc::{query_provider, Reply},
    };
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = sender.send(query_provider(verb));
    });
    match receiver.recv_timeout(Duration::from_secs(10)) {
        Ok(Ok(Reply::Refused(_))) => Err((EXIT_XPC_REFUSED, "provider_refused")),
        Ok(Ok(reply)) => Ok(reply),
        Ok(Err(code)) => Err((xpc_error_exit(code), code)),
        Err(_) => Err((EXIT_XPC_TIMEOUT, "xpc_timeout")),
    }
}

/// v45: what the provider says before a join: identity presence, the
/// session phase and, when it answers, the certificate's state.
pub(super) fn provider_view() -> Result<
    aegis_network_extension::host_enroll::ProviderView,
    aegis_network_extension::host_enroll::Failure,
> {
    use aegis_network_extension::{
        host_enroll::{Failure, ProviderView},
        provider_xpc::{Reply, Verb},
    };
    let provider = |(exit, code)| Failure::Provider(exit, code);
    let identity_present = match bounded_query(Verb::Ping).map_err(provider)? {
        Reply::Ping(ping) => ping.identity_present,
        _ => return Err(Failure::Provider(65, "reply_verb_mismatch")),
    };
    let (session_phase, session_refusal) = match bounded_query(Verb::Status).map_err(provider)? {
        Reply::Status(status) => (status.session_phase, status.session_refusal),
        _ => return Err(Failure::Provider(65, "reply_verb_mismatch")),
    };
    let (cert_state, not_after) = match bounded_query(Verb::CertStatus) {
        Ok(Reply::CertStatus(report)) => (Some(report.state), report.not_after),
        _ => (None, None),
    };
    Ok(ProviderView {
        identity_present,
        session_phase,
        session_refusal,
        cert_state,
        not_after,
    })
}

/// v45 `--enroll FILE [--remove-source] [--replace-identity]`
/// (`host_enroll`): admit the package, ask the provider, stage and
/// redeem the invitation in a private staging tree, then import that
/// tree exactly as `--import DIR --remove-source` does (administrator
/// prompt, one bounded request, exact manifest check, staging removed
/// only on an exact commit). With `--remove-source` the package file
/// goes after a commit. One `enroll_result=` stdout line; progress
/// (`enroll_progress=`) and at most one code on stderr; exit codes in
/// `host_lifecycle` (0, 40-46, 65-77).
pub(super) fn run_enroll(path: &std::path::Path, remove_source: bool, replace_identity: bool) -> ! {
    use aegis_network_extension::{
        host_enroll::{self, Failure, APPROVAL_REFUSED_LINE, IMPORT_UNKNOWN_LINE, PROGRESS},
        host_import::{conclude_import, record_import_attempt, SourceTree, JOURNAL_REFUSED},
        host_lifecycle::EXIT_IMPORT_SOURCE_REFUSED,
        identity_import::authorization::IdentityChange,
        invite_package::{read_package, remove_package},
        menu_l10n::{self, Lang},
        provider_xpc::query_provider_import,
    };
    fn fail(failure: Failure) -> ! {
        println!("{}", failure.line());
        eprintln!("{}", failure.code());
        std::process::exit(failure.exit());
    }
    let progress = |step: &str| eprintln!("{PROGRESS}{step}");
    let (package, source) = read_package(path).unwrap_or_else(|code| fail(Failure::Package(code)));
    progress("checking");
    let view = provider_view().unwrap_or_else(|failure| fail(failure));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    if let Err(failure) = host_enroll::precheck(&view, replace_identity, now) {
        fail(failure);
    }
    let home = std::env::var_os("HOME")
        .map(std::path::PathBuf::from)
        .filter(|home| home.is_absolute())
        .unwrap_or_else(|| fail(Failure::Local("enroll_home_unset")));
    let root = host_enroll::staging_root(&home).unwrap_or_else(|failure| fail(failure));
    let staged = host_enroll::stage(&package, &root, &mut |step| progress(step))
        .unwrap_or_else(|failure| fail(failure));
    let not_sent = |code: &str| -> ! {
        println!(
            "enroll_result=failed stage=import redeem={} import=not_sent staging=kept invite=kept",
            staged.redeemed.token()
        );
        eprintln!("{code}");
        std::process::exit(EXIT_IMPORT_SOURCE_REFUSED);
    };
    let tree = SourceTree::open(&staged.dir).unwrap_or_else(|code| not_sent(code));
    // What is sent is exactly this package's issued identity.
    if let Err(code) = host_enroll::admit_payload(&package, &staged, tree.payload()) {
        not_sent(code);
    }
    // Recorded before anything is sent, as `--import` does.
    if record_import_attempt(&home).is_err() {
        not_sent(JOURNAL_REFUSED);
    }
    progress("approving");
    let change = IdentityChange::join_of(
        package.device_id(),
        menu_l10n::system() == Lang::Ru,
        view.identity_present,
    );
    let approval = authorize_or_exit(Some(APPROVAL_REFUSED_LINE), &change);
    progress("importing");
    start_xpc_watchdog(Some(IMPORT_UNKNOWN_LINE));
    let reply = query_provider_import(tree.payload(), approval);
    // Claimed before any removal, as `--import` does.
    claim_result();
    let outcome = conclude_import(&tree, reply, true);
    drop(tree);
    if host_enroll::import_committed(&outcome) {
        // Other joins that never got a certificate are moot now.
        host_enroll::sweep_unissued(&root);
    }
    let invite = if host_enroll::import_committed(&outcome) && remove_source {
        match remove_package(path, &source) {
            Ok(()) => "removed",
            Err(_) => "remove_failed",
        }
    } else {
        "kept"
    };
    drop(package);
    println!(
        "{}",
        host_enroll::import_line(staged.redeemed, &outcome, invite)
    );
    if let Some(code) = &outcome.stderr {
        eprintln!("{code}");
    } else if invite == "remove_failed" {
        eprintln!("invite_not_removed");
    }
    if host_enroll::import_committed(&outcome) {
        // The import's result/watchdog has already been claimed. A new
        // bounded child owns the independent preference save and runloop;
        // never reuse that claimed result gate for another operation.
        let exe = std::env::current_exe().unwrap_or_else(|_| {
            eprintln!("enroll_profile_host_unavailable");
            std::process::exit(2);
        });
        let mut runner = aegis_network_extension::menu_flow::ProcessRunner::new(exe);
        let saved = aegis_network_extension::menu_flow::save_enrolled_profile(&mut runner);
        if !saved.ok {
            // The import already committed. `code` owns the token so the
            // exit decision borrows it only for this statement.
            let code = aegis_network_extension::menu_flow::refusal_code(&saved.message);
            match code.as_deref() {
                Some(token) => {
                    eprintln!("{token}");
                    std::process::exit(
                        aegis_network_extension::menu_flow::committed_enroll_profile_exit(Some(
                            token,
                        )),
                    );
                }
                None => {
                    eprintln!("enroll_profile_save_failed");
                    std::process::exit(
                        aegis_network_extension::menu_flow::committed_enroll_profile_exit(None),
                    );
                }
            }
        }
    }
    std::process::exit(outcome.exit);
}

pub(super) fn start_xpc_watchdog(stdout_line: Option<&'static str>) {
    use aegis_network_extension::host_lifecycle::EXIT_XPC_TIMEOUT;
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(10));
        if !RESULT.claim() {
            return;
        }
        if let Some(line) = stdout_line {
            println!("{line}");
        }
        eprintln!("xpc_timeout");
        std::process::exit(EXIT_XPC_TIMEOUT);
    });
}

pub(super) fn finish_xpc(
    reply: Result<aegis_network_extension::provider_xpc::Reply, &'static str>,
) -> ! {
    use aegis_network_extension::{
        host_lifecycle::{xpc_error_exit, xpc_reply_exit, EXIT_XPC_REFUSED},
        provider_xpc::{encode_reply, Reply},
    };
    claim_result();
    match reply {
        Ok(Reply::Refused(code)) => {
            eprintln!("provider_refused {code}");
            std::process::exit(EXIT_XPC_REFUSED);
        }
        Ok(reply) => match encode_reply(&reply) {
            Ok(bytes) => {
                println!("{}", String::from_utf8_lossy(&bytes));
                // v30: the identity gate's summary line, and what
                // closes it on stderr.
                if let Reply::IdentityGate(report) = &reply {
                    println!("{}", report.line());
                    if let Some(blocker) = report.blocker() {
                        eprintln!("identity_gate_closed {blocker}");
                    }
                }
                std::process::exit(xpc_reply_exit(&reply));
            }
            Err(code) => {
                eprintln!("{code}");
                std::process::exit(EXIT_XPC_REFUSED);
            }
        },
        Err(code) => {
            eprintln!("{code}");
            std::process::exit(xpc_error_exit(code));
        }
    }
}

#[cfg(test)]
mod profile_step_tests {
    use aegis_network_extension::host_lifecycle::EXIT_ENROLL_PROFILE_DEFERRED;
    use aegis_network_extension::menu_flow::{committed_enroll_profile_exit, refusal_code};

    /// The enroll child prints this exit after the import has committed.
    /// Adoption refusals stay 2. Anything else is the deferred exit, so the
    /// menu does not say Joining failed. The owned `String` outlives the
    /// borrow passed to the exit decision.
    #[test]
    fn a_committed_join_defers_unless_adoption_was_refused() {
        assert_eq!(
            committed_enroll_profile_exit(Some("existing_provider_profile_refused")),
            2
        );
        assert_eq!(
            committed_enroll_profile_exit(Some("exact_owned_profile_required")),
            2
        );
        assert_eq!(
            committed_enroll_profile_exit(Some("profile_flags_not_persisted")),
            EXIT_ENROLL_PROFILE_DEFERRED
        );
        let message = String::from(
            "The VPN configuration could not be used. (code: existing_provider_profile_refused)",
        );
        let parsed = refusal_code(&message);
        assert_eq!(parsed.as_deref(), Some("existing_provider_profile_refused"));
        assert_eq!(committed_enroll_profile_exit(parsed.as_deref()), 2);
    }
}
