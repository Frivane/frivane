//! Diagnostic record of the Windows tunnel's path decisions.
//!
//! Written only when `path-events.log` already exists beside the tunnel
//! journal: a test or a support session creates the empty file to switch it
//! on, and nothing is recorded otherwise. Each line is the Unix time in
//! milliseconds and one decision: a changed physical path with the old and
//! new path, a rebuild, a rebuild still waiting for the network, the tunnel
//! ready again. The file stops growing at 1 MiB.
use std::io::Write;
use std::path::{Path, PathBuf};

const LIMIT: u64 = 1 << 20;

#[derive(Clone, Default)]
pub(crate) struct PathEvents(Option<PathBuf>);

/// The service's record, for code that has no handle to it (carrier outcomes).
static GLOBAL: std::sync::RwLock<PathEvents> = std::sync::RwLock::new(PathEvents(None));

/// Make `events` the record [`note_global`] writes to.
pub(crate) fn install(events: &PathEvents) {
    if let Ok(mut global) = GLOBAL.write() {
        *global = events.clone();
    }
}

tokio::task_local! {
    /// The relayed flow a carrier dial is made for, if any.
    pub(crate) static FLOW: u64;
}

/// A new flow number for [`FLOW`].
pub(crate) fn next_flow() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// The flow of the running task, or zero.
pub(crate) fn current_flow() -> u64 {
    FLOW.try_with(|flow| *flow).unwrap_or(0)
}

/// A short identity for one carrier connection: its shared state's address.
pub(crate) fn connection_id<T>(state: &std::sync::Arc<T>) -> usize {
    (std::sync::Arc::as_ptr(state) as usize >> 3) & 0xff_ffff
}

/// One step of the running flow (a carrier stream sent, its headers, the
/// flow ready) on carrier connection `connection`, or nothing outside a flow.
pub(crate) fn mark(step: &str, connection: usize) {
    let flow = current_flow();
    if flow != 0 {
        note_global(format_args!(
            "mark flow={flow} {step} conn={connection:06x}"
        ));
    }
}

/// Whether a record is installed: the opt-in `path-events.log` exists.
pub(crate) fn recording() -> bool {
    GLOBAL.read().is_ok_and(|global| global.0.is_some())
}

/// Note into the installed record, if any.
pub(crate) fn note_global(what: std::fmt::Arguments<'_>) {
    if let Ok(global) = GLOBAL.read() {
        global.note(what);
    }
}

impl PathEvents {
    /// Record into `path-events.log` in `dir` if that file exists.
    pub(crate) fn beside(dir: Option<&Path>) -> Self {
        let file = dir.map(|dir| dir.join("path-events.log"));
        Self(file.filter(|file| file.is_file()))
    }

    pub(crate) fn note(&self, what: std::fmt::Arguments<'_>) {
        let Some(file) = &self.0 else { return };
        if std::fs::metadata(file).map_or(true, |m| m.len() >= LIMIT) {
            return;
        }
        let millis = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis());
        // One write per line: lines from several threads never interleave.
        let line = format!("{millis} {what}\n");
        if let Ok(mut out) = std::fs::OpenOptions::new().append(true).open(file) {
            let _ = out.write_all(line.as_bytes());
        }
    }

    /// Record the kill-switch WFP transactions finished since the last call,
    /// with begin and end time, and warn about one held open past the limit:
    /// an open transaction holds the filter engine lock.
    pub(crate) fn note_wfp_transactions(
        &self,
        log: &aegis_core::windows_tunnel_filter_timing::TransactionLog,
    ) {
        for done in log.drain() {
            self.note(format_args!("{done}"));
            if done.too_long() {
                tracing::warn!(
                    label = done.label,
                    held_ms = done.held.as_millis() as u64,
                    waited_ms = done.waited.as_millis() as u64,
                    "kill-switch filter transaction was open longer than 200 ms"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_only_into_an_existing_file() {
        let dir = std::env::temp_dir().join(format!("path-events-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("path-events.log");
        let _ = std::fs::remove_file(&file);
        PathEvents::beside(Some(&dir)).note(format_args!("change"));
        assert!(!file.exists());
        std::fs::write(&file, "").unwrap();
        PathEvents::beside(Some(&dir)).note(format_args!("rebuild"));
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(text.trim_end().ends_with(" rebuild"), "{text}");
        PathEvents::beside(None).note(format_args!("nowhere"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn records_each_filter_transaction_once_and_marks_a_long_one() {
        use aegis_core::windows_tunnel_filter_timing::{Outcome, Timer, TransactionLog};
        let dir = std::env::temp_dir().join(format!("path-events-wfp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("path-events.log");
        std::fs::write(&file, "").unwrap();
        let log = TransactionLog::new();
        let mut quick = Timer::ask("live_permit");
        quick.begun();
        quick.end(Outcome::Committed, &log);
        let mut slow = Timer::ask("protection");
        slow.begun();
        std::thread::sleep(std::time::Duration::from_millis(220));
        slow.end(Outcome::Committed, &log);
        let events = PathEvents::beside(Some(&dir));
        events.note_wfp_transactions(&log);
        events.note_wfp_transactions(&log);
        let text = std::fs::read_to_string(&file).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{text}");
        assert!(
            lines[0].contains("wfp transaction label=live_permit "),
            "{text}"
        );
        assert!(lines[0].ends_with(" committed"), "{text}");
        assert!(
            lines[1].contains("wfp transaction label=protection "),
            "{text}"
        );
        assert!(lines[1].ends_with(" committed LONG"), "{text}");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
