//! Process-wide output policy of the server binaries. The panic hook, the
//! global subscriber and the `log` bridge are set once per process, so each
//! case runs the exact production setup in a fresh child of this test binary.
//! Every value below is a synthetic marker, not a credential or a client.

use std::process::Command;

const CHILD: &str = "AEGIS_TEST_PROCESS_OUTPUT_CHILD";
const PEER: &str = "198.51.100.73:41021";
const TOKEN: &str = "f21-fake-bearer-token-not-a-secret";
const INVITATION: &str = "f21-fake-invitation-body";
const STATIC_PANIC: &str = "f21-static-panic-literal";
const SECRETS: [&str; 4] = [PEER, TOKEN, INVITATION, STATIC_PANIC];

struct ChildOutput {
    success: bool,
    stdout: String,
    stderr: String,
}

impl ChildOutput {
    fn all(&self) -> String {
        format!("{}{}", self.stdout, self.stderr)
    }
}

fn child_mode() -> Option<String> {
    std::env::var(CHILD).ok()
}

fn run_child(test: &str, mode: &str) -> ChildOutput {
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env(CHILD, mode)
        .env("NO_COLOR", "1")
        .env_remove("RUST_LOG")
        .env_remove("RUST_BACKTRACE")
        .env_remove("RUST_LIB_BACKTRACE")
        .output()
        .unwrap();
    ChildOutput {
        success: output.status.success(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

fn production_setup(mode: &str) {
    aegis_server::process_output::install_panic_hook();
    aegis_server::process_output::init_subscriber();
    if mode == "opt_in" {
        aegis_server::process_output::enable_sensitive_context();
    }
}

fn assert_no_secret(output: &ChildOutput, case: &str) {
    for secret in SECRETS {
        assert!(
            !output.all().contains(secret),
            "{case}: process output contains {secret:?}:\n{}",
            output.all()
        );
    }
}

/// A literal panic message reaches the hook as a `&'static str` payload.
fn static_literal_panic() {
    panic!("f21-static-panic-literal")
}

// The literal Err is the point: its unwrap/expect payload is what a
// panicking request handler hands to the panic hook.
#[allow(clippy::unnecessary_literal_unwrap)]
#[test]
fn request_task_panic_withholds_payload_and_keeps_unwind_semantics() {
    if let Some(mode) = child_mode() {
        production_setup(&mode);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let request = tokio::spawn(async {
                // A request handler unwrapping a failure that names its peer,
                // bearer and invitation, as unwrap/expect payloads do.
                let failure: Result<(), String> =
                    Err(format!("peer={PEER} token={TOKEN} invitation={INVITATION}"));
                failure.expect("request handling failed");
            });
            let error = request.await.expect_err("request task must panic");
            assert!(error.is_panic(), "the hook must not swallow the panic");
            let payload = error.into_panic();
            let text = payload
                .downcast_ref::<String>()
                .expect("formatted payload reaches the join handle");
            assert!(text.contains(TOKEN));
            println!("child_join_payload_preserved");
        });
        let caught = std::panic::catch_unwind(static_literal_panic);
        let payload = caught.expect_err("catch_unwind still observes the panic");
        assert_eq!(
            payload.downcast_ref::<&str>(),
            Some(&"f21-static-panic-literal")
        );
        println!("child_unwind_preserved");
        return;
    }

    let private = run_child(
        "request_task_panic_withholds_payload_and_keeps_unwind_semantics",
        "private",
    );
    assert!(private.success, "private child failed:\n{}", private.all());
    assert!(private.stdout.contains("child_join_payload_preserved"));
    assert!(private.stdout.contains("child_unwind_preserved"));
    assert_no_secret(&private, "default policy");
    assert_eq!(
        private
            .stderr
            .matches("event_code=\"process_panicked\"")
            .count(),
        2,
        "each panic leaves one minimal record:\n{}",
        private.stderr
    );
    assert!(private.stderr.contains("payload_class=\"string\""));
    assert!(private.stderr.contains("payload_class=\"static_str\""));
    assert!(private
        .stderr
        .contains("location=\"aegis-server/tests/process_output_policy.rs:"));

    let opted_in = run_child(
        "request_task_panic_withholds_payload_and_keeps_unwind_semantics",
        "opt_in",
    );
    assert!(opted_in.success, "opt-in child failed:\n{}", opted_in.all());
    assert!(opted_in.stderr.contains(TOKEN), "{}", opted_in.stderr);
    assert!(
        opted_in.stderr.contains(STATIC_PANIC),
        "{}",
        opted_in.stderr
    );
}

// The literal Err is the point: its unwrap/expect payload is what a
// panicking request handler hands to the panic hook.
#[allow(clippy::unnecessary_literal_unwrap)]
#[test]
fn std_thread_panic_without_subscriber_keeps_minimal_stderr_record() {
    if child_mode().is_some() {
        // aegis-bundle-token-status installs only the hook, no subscriber.
        aegis_server::process_output::install_panic_hook();
        let worker = std::thread::spawn(|| {
            let failure: Result<(), String> = Err(format!("token={TOKEN}"));
            failure.unwrap();
        });
        assert!(worker.join().is_err(), "the thread must still panic");
        println!("child_thread_panic_observed");
        return;
    }
    let output = run_child(
        "std_thread_panic_without_subscriber_keeps_minimal_stderr_record",
        "private",
    );
    assert!(output.success, "child failed:\n{}", output.all());
    assert!(output.stdout.contains("child_thread_panic_observed"));
    assert_no_secret(&output, "hook without subscriber");
    assert!(
        output.stderr.contains("event_code=\"process_panicked\""),
        "{}",
        output.stderr
    );
}

#[test]
fn unreviewed_events_are_minimized_and_reviewed_events_keep_their_format() {
    if let Some(mode) = child_mode() {
        production_setup(&mode);
        // A dependency using the `log` crate, bridged by tracing-log.
        log::warn!(target: "rustls::common_state", "alert from {PEER} for {TOKEN}");
        // A dependency using tracing with a Display field.
        tracing::warn!(target: "quinn_proto::connection", remote = %PEER, "token {TOKEN}");
        // A first-party library emitter outside the reviewed server crate.
        tracing::warn!(
            target: "aegis_core::brain",
            event_code = "brain_state_persist_failed",
            error = %INVITATION,
            "could not persist Brain state"
        );
        {
            // A reviewed server emitter inside a dependency span that names
            // the peer: the span must not decorate the reviewed record.
            let span =
                tracing::info_span!(target: "h2::proto::connection", "connection", peer = %PEER);
            let _entered = span.enter();
            let logging = aegis_server::config::OperationalLoggingConfig::default();
            aegis_server::log_process_alias_failure(&logging, TOKEN, &INVITATION);
        }
        println!("child_events_emitted");
        return;
    }

    let private = run_child(
        "unreviewed_events_are_minimized_and_reviewed_events_keep_their_format",
        "private",
    );
    assert!(private.success, "private child failed:\n{}", private.all());
    assert!(private.stdout.contains("child_events_emitted"));
    assert_no_secret(&private, "default policy");
    for target in ["log_bridge", "quinn_proto::connection", "aegis_core::brain"] {
        let line = private
            .stdout
            .lines()
            .find(|line| line.contains(target))
            .unwrap_or_else(|| panic!("no record for {target}:\n{}", private.stdout));
        assert!(line.contains("WARN"), "{line}");
        assert!(
            line.contains("event detail withheld by logging policy"),
            "{line}"
        );
    }
    assert!(private
        .stdout
        .contains("event_code=\"brain_state_persist_failed\""));
    let reviewed = private
        .stdout
        .lines()
        .find(|line| line.contains("process_alias_failed"))
        .unwrap_or_else(|| panic!("reviewed record missing:\n{}", private.stdout));
    assert!(
        reviewed.contains("WARN aegis_server::operational_log: failed to apply process alias"),
        "reviewed emitter format changed: {reviewed}"
    );

    let opted_in = run_child(
        "unreviewed_events_are_minimized_and_reviewed_events_keep_their_format",
        "opt_in",
    );
    assert!(opted_in.success, "opt-in child failed:\n{}", opted_in.all());
    assert!(opted_in.stdout.contains(TOKEN), "{}", opted_in.stdout);
    assert!(opted_in.stdout.contains(PEER), "{}", opted_in.stdout);
}

#[test]
fn spoofed_targets_and_secret_shaped_values_never_reach_default_output() {
    // Shaped to pass any syntax check: module-path target, lowercase hex code.
    const SPOOF: &str = "f21-spoofed-first-party-secret";
    const PATH_SECRET: &str = "abc123deadbeef0123456789";
    const CODE_SECRET: &str = "f21c0ffee0123456789abcdef0123456";
    if child_mode().is_some() {
        production_setup("private");
        // Another crate (this test crate) claiming the server's target.
        tracing::warn!(target: "aegis_server::spoof", "spoofed first-party record {SPOOF}");
        // A dependency `log` record claiming the same target.
        log::warn!(target: "aegis_server::spoof", "bridged spoof {SPOOF}");
        // A runtime `log` target shaped like a module path.
        let target = format!("aegis_core::{PATH_SECRET}");
        log::warn!(target: target.as_str(), "token-shaped log target");
        // A runtime event code shaped like a static code.
        let code = CODE_SECRET.to_owned();
        tracing::warn!(target: "aegis_core::brain", event_code = code.as_str(), "secret-shaped code");
        println!("child_spoofs_emitted");
        return;
    }
    let output = run_child(
        "spoofed_targets_and_secret_shaped_values_never_reach_default_output",
        "private",
    );
    assert!(output.success, "child failed:\n{}", output.all());
    assert!(output.stdout.contains("child_spoofs_emitted"));
    for secret in [SPOOF, PATH_SECRET, CODE_SECRET] {
        assert!(
            !output.all().contains(secret),
            "default output contains {secret:?}:\n{}",
            output.all()
        );
    }
    assert!(
        output
            .stdout
            .contains("WARN log_bridge: event detail withheld by logging policy"),
        "{}",
        output.stdout
    );
    assert!(
        output.stdout.contains("event_code=\"unreviewed_event\""),
        "{}",
        output.stdout
    );
}
