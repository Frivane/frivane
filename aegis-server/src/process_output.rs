//! Process-wide output policy for the server binaries.
//!
//! Relay emitters in this crate already choose their fields from the
//! per-runtime operational log policy. This module covers the output that
//! policy cannot see: panics on any thread, events from other crates
//! (first-party libraries, third-party `tracing` callsites and `log` records
//! bridged by `tracing-log`) and spans opened by those crates.
//!
//! By default such output keeps only a level, the record's compile-time
//! tracing target (or the constant `log_bridge` for a bridged `log` record),
//! an event code from an exact reviewed list and a source location. Messages,
//! field values, runtime `log` targets, unreviewed event codes, dependency
//! span fields and panic payloads stay withheld until a loaded server
//! configuration sets `logging.include_sensitive_context`. `RUST_LOG` still
//! selects verbosity; it cannot widen what is printed.

use std::any::Any;
use std::fmt;
use std::io::Write as _;
use std::panic::Location;
use std::sync::atomic::{AtomicBool, Ordering};

use tracing::field::{Field, Visit};
use tracing::{Event, Metadata, Subscriber};
use tracing_subscriber::filter::{filter_fn, Directive, EnvFilter, FilterExt, LevelFilter};
use tracing_subscriber::fmt::format::{Format, Writer};
use tracing_subscriber::fmt::time::{FormatTime, SystemTime};
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields, MakeWriter};
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::util::SubscriberInitExt as _;
use tracing_subscriber::Layer;

const PANIC_EVENT_CODE: &str = "process_panicked";
const WITHHELD: &str = "event detail withheld by logging policy";
/// Every bridged `log` record carries a runtime target; it is never printed.
const LOG_BRIDGE_LABEL: &str = "log_bridge";
/// Printed in place of any event code that is not in the reviewed list.
const UNREVIEWED_EVENT_CODE: &str = "unreviewed_event";
/// Exactly the `event_code` literals of the first-party library crates the
/// server links (aegis-core, aegis-web-carrier, aegis-webrtc, aegis-geneva,
/// aegis-chrome-profile). `reviewed_library_event_codes_match_the_library_sources`
/// keeps this list equal to those sources. Server codes need no entry: server
/// records keep their reviewed full format.
const REVIEWED_LIBRARY_EVENT_CODES: &[&str] = &[
    "brain_state_persist_failed",
    "state_latency_semantics_migrated",
    "state_orphaned_key_quarantined",
    "windows_bridge_wake_refused",
];

static SENSITIVE_CONTEXT: AtomicBool = AtomicBool::new(false);

/// Install the process panic hook. Call it first in every server binary.
///
/// The hook replaces the standard one, which prints the raw payload: an
/// `unwrap`/`expect` payload is the Debug text of the failure and may name a
/// peer, target, path, token or invitation. It writes one line to stderr, the
/// stream the standard hook used, outside tracing, so a panic inside a
/// subscriber cannot recurse into it and a closed stdout cannot drop it. It
/// returns normally: unwinding, `catch_unwind`, task `JoinError`s, the exit
/// status and `panic = "abort"` behave as before.
pub fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let record = PanicRecord::new(info.location(), info.payload(), sensitive_context());
        let _ = std::io::stderr()
            .lock()
            .write_all(record.to_string().as_bytes());
    }));
}

/// Install the process tracing subscriber and the `log` bridge.
///
/// Same writer (stdout), timestamped full format, `RUST_LOG` filter and
/// `info` default as before. Records from this crate keep that format;
/// everything else passes through the minimal `PolicyEventFormat`.
pub fn init_subscriber() {
    tracing_subscriber::registry()
        .with(output_layer(std::io::stdout))
        .init();
}

/// Process-wide opt-in for sensitive diagnostic context. Once enabled it
/// stays enabled for the life of the process.
pub fn enable_sensitive_context() {
    SENSITIVE_CONTEXT.store(true, Ordering::SeqCst);
}

/// Apply a loaded server configuration's logging choice to process output.
/// The default configuration keeps process output minimal.
pub fn apply_logging_policy(logging: &crate::config::OperationalLoggingConfig) {
    if logging.include_sensitive_context {
        enable_sensitive_context();
    }
}

fn sensitive_context() -> bool {
    SENSITIVE_CONTEXT.load(Ordering::SeqCst)
}

pub(crate) fn output_layer<S, W>(writer: W) -> impl Layer<S>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    W: for<'w> MakeWriter<'w> + Send + Sync + 'static,
{
    let filter = EnvFilter::from_default_env().add_directive(Directive::from(LevelFilter::INFO));
    // Spans from other crates are never recorded for this output, so their
    // fields cannot decorate a server record. The hint keeps the env filter's
    // maximum level for the `log` bridge.
    let spans = filter_fn(span_is_first_party).with_max_level_hint(LevelFilter::TRACE);
    tracing_subscriber::fmt::layer()
        .log_internal_errors(true)
        .event_format(PolicyEventFormat::default())
        .with_writer(writer)
        .with_filter(filter.and(spans))
}

/// Emitters of this crate are reviewed against the operational log policy.
///
/// Provenance comes from the callsite's module path, which the tracing macros
/// fill with `module_path!()` at compile time; an emitter chooses `target:`
/// but not that path. A record is first-party only when its module path is in
/// this crate and it keeps that path as its target. A dependency or test crate
/// claiming `aegis_server::…` as its target fails, and a bridged `log` record
/// (static target `log`, no module path) always fails.
fn is_first_party(metadata: &Metadata<'_>) -> bool {
    metadata.module_path().is_some_and(|path| {
        path == metadata.target() && path.split("::").next() == Some(env!("CARGO_CRATE_NAME"))
    })
}

fn span_is_first_party(metadata: &Metadata<'_>) -> bool {
    !metadata.is_span() || is_first_party(metadata)
}

fn module_path_like(target: &str) -> bool {
    !target.is_empty()
        && target.len() <= 128
        && target
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b':')
}

#[derive(Clone, Copy, Default)]
enum EventCode {
    #[default]
    Absent,
    Reviewed(&'static str),
    Unreviewed,
}

/// Classifies an event code against the reviewed list; prints nothing from
/// the record. Every other value, including the message, is dropped without
/// being formatted.
#[derive(Default)]
struct MinimalFields {
    event_code: EventCode,
}

impl Visit for MinimalFields {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "event_code" {
            self.event_code = REVIEWED_LIBRARY_EVENT_CODES
                .iter()
                .copied()
                .find(|code| *code == value)
                .map_or(EventCode::Unreviewed, EventCode::Reviewed);
        }
    }

    fn record_debug(&mut self, field: &Field, _value: &dyn fmt::Debug) {
        if field.name() == "event_code" {
            self.event_code = EventCode::Unreviewed;
        }
    }
}

#[derive(Default)]
struct PolicyEventFormat {
    full: Format,
}

impl<S, N> FormatEvent<S, N> for PolicyEventFormat
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let metadata = event.metadata();
        if is_first_party(metadata) || sensitive_context() {
            return self.full.format_event(ctx, writer, event);
        }
        let mut fields = MinimalFields::default();
        event.record(&mut fields);
        // A tracing target lives in the callsite's static metadata and is a
        // compile-time constant. A bridged `log` record's target is a runtime
        // value carried in a field, so only the constant label is printed.
        let target = metadata.target();
        let target = if target == "log" {
            LOG_BRIDGE_LABEL
        } else if module_path_like(target) {
            target
        } else {
            "unreviewed"
        };
        if SystemTime.format_time(&mut writer).is_err() {
            writer.write_str("<unknown time>")?;
        }
        write!(
            writer,
            " {:>5} {target}: {WITHHELD}",
            metadata.level().as_str()
        )?;
        // Only an entry of the reviewed list is ever written, never the
        // record's own string.
        match fields.event_code {
            EventCode::Absent => {}
            EventCode::Reviewed(code) => write!(writer, " event_code=\"{code}\"")?,
            EventCode::Unreviewed => write!(writer, " event_code=\"{UNREVIEWED_EVENT_CODE}\"")?,
        }
        writeln!(writer)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PayloadClass {
    StaticStr,
    String,
    Other,
}

impl PayloadClass {
    fn of(payload: &(dyn Any + Send)) -> Self {
        if payload.is::<&'static str>() {
            Self::StaticStr
        } else if payload.is::<String>() {
            Self::String
        } else {
            Self::Other
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::StaticStr => "static_str",
            Self::String => "string",
            Self::Other => "other",
        }
    }
}

struct PanicRecord<'a> {
    file: &'a str,
    line: u32,
    column: u32,
    class: PayloadClass,
    /// Present only after the explicit opt-in.
    payload: Option<&'a str>,
}

impl<'a> PanicRecord<'a> {
    fn new(
        location: Option<&'a Location<'a>>,
        payload: &'a (dyn Any + Send),
        include_payload: bool,
    ) -> Self {
        let (file, line, column) = location.map_or(("unknown", 0, 0), |location| {
            (
                location_file(location.file()),
                location.line(),
                location.column(),
            )
        });
        let class = PayloadClass::of(payload);
        let payload = include_payload.then(|| payload_text(payload)).flatten();
        Self {
            file,
            line,
            column,
            class,
            payload,
        }
    }
}

fn payload_text(payload: &(dyn Any + Send)) -> Option<&str> {
    match payload.downcast_ref::<&'static str>() {
        Some(text) => Some(*text),
        None => payload.downcast_ref::<String>().map(String::as_str),
    }
}

impl fmt::Display for PanicRecord<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "aegis process panic: event_code=\"{PANIC_EVENT_CODE}\" location=\"{}:{}:{}\" payload_class=\"{}\"",
            self.file,
            self.line,
            self.column,
            self.class.as_str()
        )?;
        match self.payload {
            // Debug keeps an opted-in payload on one escaped line.
            Some(payload) => writeln!(f, " payload={payload:?}"),
            None => writeln!(f, " payload=\"withheld\""),
        }
    }
}

/// Workspace and standard-library locations are already relative. An
/// absolute location names the build host (a registry checkout under a home
/// directory, for example), so only its crate-relative tail is kept.
fn location_file(file: &str) -> &str {
    if !(file.starts_with('/') || file.starts_with('\\') || file.get(1..3) == Some(":\\")) {
        return file;
    }
    // Each marker is followed by one host-specific component to skip.
    for marker in ["/registry/src/", "/git/checkouts/", "/rustc/"] {
        if let Some(index) = file.rfind(marker) {
            let tail = &file[index + marker.len()..];
            if let Some((_, rest)) = tail.split_once('/') {
                return rest;
            }
        }
    }
    file.rsplit(['/', '\\']).next().unwrap_or(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    struct CaptureWriter(Arc<Mutex<Vec<u8>>>);

    impl<'a> MakeWriter<'a> for Capture {
        type Writer = CaptureWriter;

        fn make_writer(&'a self) -> Self::Writer {
            CaptureWriter(self.0.clone())
        }
    }

    impl std::io::Write for CaptureWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct MustNotFormat;

    impl fmt::Display for MustNotFormat {
        fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
            panic!("process output formatted a withheld value")
        }
    }

    impl fmt::Debug for MustNotFormat {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            fmt::Display::fmt(self, f)
        }
    }

    fn capture(emit: impl FnOnce()) -> String {
        let capture = Capture::default();
        let subscriber = tracing_subscriber::registry().with(output_layer(capture.clone()));
        tracing::subscriber::with_default(subscriber, emit);
        let output = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
        strip_ansi(&output)
    }

    /// The full format may colour reviewed records unless NO_COLOR is set.
    fn strip_ansi(text: &str) -> String {
        let mut plain = String::with_capacity(text.len());
        let mut escape = false;
        for c in text.chars() {
            if escape {
                escape = !c.is_ascii_alphabetic();
            } else if c == '\u{1b}' {
                escape = true;
            } else {
                plain.push(c);
            }
        }
        plain
    }

    #[test]
    fn unreviewed_records_never_format_messages_or_field_values() {
        let output = capture(|| {
            tracing::warn!(
                target: "quinn_proto::connection",
                remote = %MustNotFormat,
                detail = ?MustNotFormat,
                "{}",
                MustNotFormat
            );
            tracing::warn!(
                target: "h3::server",
                event_code = "dependency_code",
                "dependency field named like an aegis event code"
            );
            tracing::warn!(
                target: "aegis_core::example",
                event_code = "Not A Code 198.51.100.4",
                "first-party code outside the static form"
            );
        });
        let lines: Vec<_> = output.lines().collect();
        assert_eq!(lines.len(), 3, "{output}");
        for (line, suffix) in lines.iter().zip([
            " WARN quinn_proto::connection: event detail withheld by logging policy",
            " WARN h3::server: event detail withheld by logging policy event_code=\"unreviewed_event\"",
            " WARN aegis_core::example: event detail withheld by logging policy event_code=\"unreviewed_event\"",
        ]) {
            assert!(line.ends_with(suffix), "{line}");
        }
    }

    #[test]
    fn first_party_library_keeps_only_a_static_event_code() {
        let output = capture(|| {
            tracing::warn!(
                target: "aegis_core::brain",
                event_code = "brain_state_persist_failed",
                error = %MustNotFormat,
                "could not persist Brain state"
            );
        });
        assert!(
            output.trim_end().ends_with(
                " WARN aegis_core::brain: event detail withheld by logging policy event_code=\"brain_state_persist_failed\""
            ),
            "{output}"
        );
    }

    /// The Brain latency semantics migration (aegis-core state_v2) carries
    /// only two row counts beside its static code. The counts reach the
    /// visitor as integers and are withheld like any other field value.
    #[test]
    fn latency_migration_keeps_only_its_static_event_code() {
        let output = capture(|| {
            tracing::info!(
                target: "aegis_core::state_v2::persist",
                event_code = "state_latency_semantics_migrated",
                restamped = 48_213_usize,
                relay_means_invalidated = 7_391_usize,
                "Brain state latency semantics migrated; unrelated learning preserved"
            );
        });
        let lines: Vec<_> = output.lines().collect();
        assert_eq!(lines.len(), 1, "{output}");
        assert!(
            lines[0].ends_with(
                " INFO aegis_core::state_v2::persist: event detail withheld by logging policy event_code=\"state_latency_semantics_migrated\""
            ),
            "{output}"
        );
        for withheld in ["restamped", "relay_means", "learning preserved"] {
            assert!(!output.contains(withheld), "{output}");
        }
    }

    #[test]
    fn reviewed_records_keep_full_format_without_dependency_spans() {
        let output = capture(|| {
            let span =
                tracing::info_span!(target: "h2::proto", "connection", peer = %MustNotFormat);
            let _entered = span.enter();
            crate::operational_log::warn_process_alias_failure(
                crate::operational_log::OperationalLogPolicy::default(),
                "synthetic-alias",
                &MustNotFormat,
            );
        });
        assert!(
            output.contains(
                " WARN aegis_server::operational_log: failed to apply process alias event_code=\"process_alias_failed\""
            ),
            "{output}"
        );
        assert!(!output.contains("connection"), "{output}");
    }

    // Synthetic secrets with the shape a shape check would accept.
    const HEX_SECRET: &str = "f21c0ffee0123456789abcdef0123456";
    const PATH_SECRET: &str = "abc123deadbeef0123456789";
    const SPOOF_SECRET: &str = "f21-spoofed-first-party-secret";

    #[test]
    fn library_event_code_outside_the_reviewed_list_is_never_printed() {
        let code = HEX_SECRET.to_owned();
        let output = capture(|| {
            tracing::warn!(
                target: "aegis_core::brain",
                event_code = code.as_str(),
                "could not persist Brain state"
            );
        });
        assert!(!output.contains(HEX_SECRET), "{output}");
        assert!(
            output.trim_end().ends_with(
                " WARN aegis_core::brain: event detail withheld by logging policy event_code=\"unreviewed_event\""
            ),
            "{output}"
        );
    }

    #[test]
    fn bridged_log_target_is_never_printed() {
        // The field layout tracing-log gives a bridged `log` record.
        let target = format!("aegis_core::{PATH_SECRET}");
        let output = capture(|| {
            // `event!` parses the dotted field after `target:`; `warn!` cannot.
            tracing::event!(
                target: "log",
                tracing::Level::WARN,
                log.target = target.as_str(),
                "bridged record"
            );
        });
        assert!(!output.contains(PATH_SECRET), "{output}");
        assert!(
            output
                .trim_end()
                .ends_with(" WARN log_bridge: event detail withheld by logging policy"),
            "{output}"
        );
    }

    #[test]
    fn a_target_naming_this_crate_is_not_first_party_provenance() {
        let output = capture(|| {
            tracing::warn!(target: "aegis_server::spoof", "spoofed record {SPOOF_SECRET}");
        });
        assert!(!output.contains(SPOOF_SECRET), "{output}");
        assert!(
            output
                .trim_end()
                .ends_with(" WARN aegis_server::spoof: event detail withheld by logging policy"),
            "{output}"
        );
    }

    #[test]
    fn panic_record_withholds_every_payload_class_by_default() {
        let location = Location::caller();
        let formatted: Box<dyn Any + Send> = Box::new(String::from("token=f21-fake-token"));
        let literal: Box<dyn Any + Send> = Box::new("f21-static-literal");
        let other: Box<dyn Any + Send> = Box::new(7_u8);
        for (payload, class) in [
            (&formatted, "string"),
            (&literal, "static_str"),
            (&other, "other"),
        ] {
            let record = PanicRecord::new(Some(location), payload.as_ref(), false).to_string();
            assert!(record.starts_with(&format!(
                "aegis process panic: event_code=\"process_panicked\" location=\"aegis-server/src/process_output.rs:{}:",
                location.line()
            )));
            assert!(
                record.ends_with(&format!("payload_class=\"{class}\" payload=\"withheld\"\n")),
                "{record}"
            );
            assert!(!record.contains("f21-"), "{record}");
            assert_eq!(record.lines().count(), 1);
        }
        let opted_in = PanicRecord::new(Some(location), formatted.as_ref(), true).to_string();
        assert!(
            opted_in.ends_with("payload=\"token=f21-fake-token\"\n"),
            "{opted_in}"
        );
        let multiline: Box<dyn Any + Send> = Box::new(String::from("a\nb"));
        let escaped = PanicRecord::new(None, multiline.as_ref(), true).to_string();
        assert_eq!(escaped.lines().count(), 1, "{escaped}");
        assert!(escaped.contains("location=\"unknown:0:0\""));
    }

    /// Every `event_code` in the linked first-party library crates must be a
    /// string literal, and the literals must be exactly the reviewed list.
    #[test]
    fn reviewed_library_event_codes_match_the_library_sources() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap();
        let mut pending: Vec<_> = [
            "aegis-core",
            "aegis-web-carrier",
            "aegis-webrtc",
            "aegis-geneva",
            "aegis-chrome-profile",
        ]
        .iter()
        .map(|krate| root.join(krate).join("src"))
        .collect();
        let mut files = 0;
        let mut found = std::collections::BTreeSet::new();
        while let Some(directory) = pending.pop() {
            for entry in std::fs::read_dir(&directory).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    pending.push(path);
                    continue;
                }
                if path.extension().is_none_or(|extension| extension != "rs") {
                    continue;
                }
                files += 1;
                let text = std::fs::read_to_string(&path).unwrap();
                for (index, _) in text.match_indices("event_code") {
                    let code = text[index + "event_code".len()..]
                        .trim_start()
                        .strip_prefix('=')
                        .map(str::trim_start)
                        .and_then(|rest| rest.strip_prefix('"'))
                        .and_then(|rest| rest.split_once('"'))
                        .map(|(code, _)| code)
                        .unwrap_or_else(|| panic!("non-literal event_code in {}", path.display()));
                    found.insert(code.to_owned());
                }
            }
        }
        assert!(
            files > 100,
            "library sources missing under {}",
            root.display()
        );
        let reviewed: std::collections::BTreeSet<_> = REVIEWED_LIBRARY_EVENT_CODES
            .iter()
            .map(|code| code.to_string())
            .collect();
        assert_eq!(found, reviewed);
    }

    #[test]
    fn location_keeps_relative_paths_and_drops_build_host_prefixes() {
        assert_eq!(
            location_file("aegis-server/src/lib.rs"),
            "aegis-server/src/lib.rs"
        );
        assert_eq!(
            location_file("library/std/src/io/stdio.rs"),
            "library/std/src/io/stdio.rs"
        );
        assert_eq!(
            location_file(
                "/home/builder/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/tokio-1.47.1/src/runtime/park.rs"
            ),
            "tokio-1.47.1/src/runtime/park.rs"
        );
        assert_eq!(
            location_file("/rustc/0123abcd/library/core/src/result.rs"),
            "library/core/src/result.rs"
        );
        assert_eq!(location_file("/home/builder/private/build.rs"), "build.rs");
        assert_eq!(location_file("C:\\Users\\builder\\x\\y.rs"), "y.rs");
    }
}
