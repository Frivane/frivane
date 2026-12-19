use crate::runtime_events::RuntimeEventCode;
use aegis_core::{ExternalCalibrationSnapshot, ExternalKnowledgePrior};
use serde::Serialize;
use serde_json::{json, Value};
use std::fs::{create_dir_all, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

static GLOBAL_STREAM: OnceLock<Option<RuntimeEventStream>> = OnceLock::new();

#[path = "runtime_event_stream/explain_format.rs"]
mod explain_format;
pub mod privacy;
pub use explain_format::init_explain_only;
pub use privacy::PrivateEventFormat;

// Detailed diagnostics require an explicit command-line opt-in. Forensic mode
// is a separate stronger policy: it also disables persistent events and state.
static PRIVATE_LOGS: AtomicBool = AtomicBool::new(true);

pub fn set_private_logs(on: bool) {
    PRIVATE_LOGS.store(on, Ordering::Relaxed);
    if on {
        crate::connection::clear_feed();
    }
}

pub fn private_logs_enabled() -> bool {
    PRIVATE_LOGS.load(Ordering::Relaxed) || forensic_redact_enabled()
}

// Stronger policy: private structured diagnostics plus no new persistent
// runtime events or Brain state. Does not erase existing logs or state.
static FORENSIC_REDACT: AtomicBool = AtomicBool::new(false);

pub fn set_forensic_redact(on: bool) {
    FORENSIC_REDACT.store(on, Ordering::Relaxed);
    if on {
        crate::connection::clear_feed();
    }
}

/// Audit F4: other subsystems (the Brain state store) consult this to also go
/// RAM-only on seizable hosts, so no persistent activity trail is left.
pub fn forensic_redact_enabled() -> bool {
    FORENSIC_REDACT.load(Ordering::Relaxed)
}

/// Audit 50: finite on-disk policy for a regular-file sink. The active file
/// and one rotated predecessor (`<name>.1`) each stay at or below this size,
/// so the sink never holds more than two such files. Special sinks such as
/// `/dev/null` or a pipe are not disk files and are not rotated.
///
/// One sink instance owns a regular path at a time, through an exclusive
/// advisory lock on the private sidecar `<name>.lock`; the sidecar also
/// records the identity of the owner's last rotated predecessor, so only a
/// file this sink produced is ever replaced. A writer that does not take the
/// lock (for example an older client still running) is outside the bound.
const RUNTIME_EVENT_FILE_MAX_BYTES: u64 = 32 * 1024 * 1024;
/// While another instance owns the path, ownership is retried at most this
/// often; records in between are dropped and counted.
const OWNER_RETRY_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);
const OWNER_MAGIC: &[u8] = b"aegis-runtime-event-sink v1\n";
const OWNER_RECORD_MAX_BYTES: u64 = 4096;

pub struct RuntimeEventStream {
    sink: Mutex<EventSink>,
}

// One complete JSONL record per write. A record larger than a whole file is
// dropped, never split. After any write or rotation error the sink stops: it
// never retries into a file it could not verify as its own.
struct EventSink {
    path: PathBuf,
    max_file_bytes: u64,
    // Special sinks (/dev/null, pipes) are written as they are, unbounded.
    special: Option<File>,
    // A regular sink writes only while this instance owns the path.
    owned: Option<OwnedLog>,
    next_owner_attempt: Option<std::time::Instant>,
    waiting_reported: bool,
    stopped: bool,
    stop_reason: Option<&'static str>,
    dropped: u64,
}

struct OwnedLog {
    file: File,
    // Held for the lifetime of ownership; never unlinked.
    lock: File,
    // The configured name itself (not a symlink) names this regular file.
    rotatable: bool,
}

enum Acquire {
    Owned(OwnedLog),
    Busy,
    Refused(&'static str),
}

#[derive(Debug, Serialize)]
struct JsonRuntimeEvent {
    ts_unix_ms: u128,
    level: &'static str,
    event_code: &'static str,
    message: &'static str,
    fields: Value,
}

impl RuntimeEventStream {
    // Unused in a forensic-safe build (the sink is never constructed there).
    #[cfg_attr(forensic_safe, allow(dead_code))]
    pub fn new(path: &Path) -> io::Result<Self> {
        Self::with_file_limit(path, RUNTIME_EVENT_FILE_MAX_BYTES)
    }

    #[cfg_attr(forensic_safe, allow(dead_code))]
    fn with_file_limit(path: &Path, max_file_bytes: u64) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let parent_existed = parent.exists();
                create_dir_all(parent)?;
                #[cfg(unix)]
                if !parent_existed {
                    use std::os::unix::fs::PermissionsExt;
                    // The supplied sink can live in an existing shared
                    // directory, including /dev. Change only a new log dir.
                    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
                }
                #[cfg(not(unix))]
                let _ = parent_existed;
            }
        }
        // Classify without creating or changing anything: a regular path is
        // created, tightened and written only by the instance that owns it.
        let special = match std::fs::metadata(path) {
            Ok(metadata) if !metadata.is_file() => {
                // An existing special sink (/dev/null, a pipe) is written as
                // it is, unbounded and without an owner.
                Some(OpenOptions::new().append(true).open(path)?)
            }
            Ok(_) => None,
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        let mut sink = EventSink {
            path: path.to_path_buf(),
            max_file_bytes,
            special: None,
            owned: None,
            next_owner_attempt: None,
            waiting_reported: false,
            stopped: false,
            stop_reason: None,
            dropped: 0,
        };
        match special {
            Some(file) => sink.special = Some(file),
            None => {
                sink.acquire();
                if sink.stop_reason == Some("open_failed") {
                    // As before, a sink file that cannot be opened at all is
                    // a startup error rather than a silent stop.
                    return Err(io::Error::other(
                        "runtime event sink file could not be opened",
                    ));
                }
            }
        }
        Ok(Self {
            sink: Mutex::new(sink),
        })
    }

    fn emit(
        &self,
        level: &'static str,
        code: RuntimeEventCode,
        message: &'static str,
        fields: Value,
    ) {
        self.emit_raw(level, code.as_str(), message, fields);
    }

    fn emit_raw(
        &self,
        level: &'static str,
        event_code: &'static str,
        message: &'static str,
        fields: Value,
    ) {
        let event = JsonRuntimeEvent {
            ts_unix_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
            level,
            event_code,
            message,
            fields,
        };
        let Ok(mut line) = serde_json::to_vec(&event) else {
            return;
        };
        line.push(b'\n');
        let Ok(mut sink) = self.sink.lock() else {
            return;
        };
        sink.append(&line);
    }

    #[cfg(test)]
    fn dropped_events(&self) -> u64 {
        self.sink
            .lock()
            .map(|sink| sink.dropped)
            .unwrap_or(u64::MAX)
    }

    #[allow(dead_code)]
    fn emit_external_calibration_applied(&self, snapshot: &ExternalCalibrationSnapshot) {
        self.emit(
            "info",
            RuntimeEventCode::ExternalCalibrationApplied,
            "external calibration applied",
            json!({
                "schema_version": snapshot.schema_version,
                "source": snapshot.source,
                "generated_at_unix_ms": snapshot.generated_at_unix_ms,
                "freshness_half_life_secs": snapshot.freshness_half_life_secs,
                "witness_label_count": snapshot.witness.len(),
                "adversarial_transport_count": snapshot.adversarial.len(),
                "knowledge_prior_count": snapshot.knowledge.len(),
                "verdict_status": snapshot.verdict.status,
                "acceptance_degraded": snapshot.verdict.acceptance_degraded,
                "reason_count": snapshot.verdict.reasons.len()
            }),
        );
    }

    #[allow(dead_code)]
    fn emit_knowledge_prior_applied(&self, prior: &ExternalKnowledgePrior) {
        self.emit(
            "info",
            RuntimeEventCode::KnowledgePriorApplied,
            "knowledge prior applied",
            json!({
                "target_class": prior.target_class,
                "region_id": prior.region_id,
                "score": prior.score,
                "confidence": prior.confidence,
                "hard_excluded": prior.hard_excluded,
                "fail_closed": prior.fail_closed,
                "generated_at_unix_ms": prior.generated_at_unix_ms
            }),
        );
    }
}

impl EventSink {
    fn append(&mut self, line: &[u8]) {
        if self.stopped {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        if let Some(file) = self.special.as_mut() {
            if write_record(file, line).is_err() {
                self.stop("write_failed");
            }
            return;
        }
        let len = line.len() as u64;
        if len > self.max_file_bytes {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        if self.owned.is_none() {
            let due = self
                .next_owner_attempt
                .is_none_or(|at| std::time::Instant::now() >= at);
            if due {
                self.acquire();
            }
            if self.owned.is_none() {
                self.dropped = self.dropped.saturating_add(1);
                return;
            }
        }
        let max = self.max_file_bytes;
        let Some(owned) = self.owned.as_mut() else {
            return;
        };
        // fstat of the owned file, re-read after any rotation.
        let mut current = match owned.file.metadata() {
            Ok(metadata) => metadata.len(),
            Err(_) => return self.stop("metadata_failed"),
        };
        if current.saturating_add(len) > max {
            if !owned.rotatable {
                // Without a verifiable own rotation the bound still holds:
                // the sink stops instead of touching another file.
                return self.stop("bound_reached_unrotatable");
            }
            if let Err(reason) = owned.retire(&self.path, max) {
                return self.stop(reason);
            }
            current = match owned.file.metadata() {
                Ok(metadata) => metadata.len(),
                Err(_) => return self.stop("metadata_failed"),
            };
            if current.saturating_add(len) > max {
                return self.stop("successor_over_bound");
            }
        }
        if let Err(written) = write_record(&mut owned.file, line) {
            if written > 0 {
                // Remove only this record's own partial tail, and only when
                // no other appender has written after it.
                if owned
                    .file
                    .metadata()
                    .is_ok_and(|metadata| metadata.len() == current + written as u64)
                {
                    let _ = owned.file.set_len(current);
                }
            }
            self.stop("write_failed");
        }
    }

    fn acquire(&mut self) {
        match acquire_owned_log(&self.path, self.max_file_bytes) {
            Acquire::Owned(owned) => {
                self.owned = Some(owned);
                self.next_owner_attempt = None;
            }
            Acquire::Busy => {
                self.next_owner_attempt = Some(std::time::Instant::now() + OWNER_RETRY_INTERVAL);
                if !self.waiting_reported {
                    self.waiting_reported = true;
                    tracing::warn!(
                        event_code = "runtime_event_sink_owner_busy",
                        "runtime event sink path is owned by another writer; records are dropped until it is released"
                    );
                }
            }
            Acquire::Refused(reason) => self.stop(reason),
        }
    }

    fn stop(&mut self, reason: &'static str) {
        if !self.stopped {
            tracing::warn!(
                event_code = "runtime_event_sink_stopped",
                reason,
                "runtime event sink stopped"
            );
        }
        self.stopped = true;
        if self.stop_reason.is_none() {
            self.stop_reason = Some(reason);
        }
        // A stopped instance never writes again; release the path.
        self.owned = None;
        self.dropped = self.dropped.saturating_add(1);
    }
}

impl OwnedLog {
    /// Move the full active file out of the bounded name set. Only the
    /// owner's own inode at the configured name is moved, and only a
    /// predecessor whose identity this owner recorded is replaced.
    fn retire(&mut self, path: &Path, max: u64) -> Result<(), &'static str> {
        let own = self.file.metadata().map_err(|_| "metadata_failed")?;
        let named = std::fs::symlink_metadata(path).map_err(|_| "name_changed")?;
        if !named.file_type().is_file() || !same_inode(&named, &own) {
            return Err("name_changed");
        }
        let rotated = rotated_event_path(path);
        self.check_predecessor(&rotated)?;
        if own.len() <= max && ends_with_newline(&mut self.file, own.len()) {
            std::fs::rename(path, &rotated).map_err(|_| "rotate_failed")?;
            // Provenance first: the moved file is ours even if the
            // successor below cannot be created.
            let produced = std::fs::symlink_metadata(&rotated).map_err(|_| "rotate_failed")?;
            self.record_predecessor(&produced)?;
            #[cfg(test)]
            run_after_rotate_rename_hook();
            // A successor someone else created is never adopted.
            self.file = open_fresh_event_file(path).map_err(|_| "successor_refused")?;
            Ok(())
        } else {
            // Larger than one file or ending in a torn record (for example
            // a log written before this policy): keep only the newest whole
            // records that fit one file.
            copy_newest_records(&self.file, own.len(), max, path, &rotated)?;
            let produced = std::fs::symlink_metadata(&rotated).map_err(|_| "rotate_failed")?;
            self.record_predecessor(&produced)?;
            self.file.set_len(0).map_err(|_| "truncate_failed")
        }
    }

    fn check_predecessor(&mut self, rotated: &Path) -> Result<(), &'static str> {
        match std::fs::symlink_metadata(rotated) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err("predecessor_unreadable"),
            Ok(existing) => {
                // Same uid is not provenance: replace only the file this
                // owner recorded as its own last rotation.
                let recorded = self.recorded_predecessor();
                if existing.file_type().is_file()
                    && recorded.is_some_and(|id| id == file_identity(&existing))
                {
                    Ok(())
                } else {
                    Err("unverified_predecessor")
                }
            }
        }
    }

    fn recorded_predecessor(&mut self) -> Option<(u64, u64, u64)> {
        let record = read_owner_record(&mut self.lock).ok()?;
        let text = std::str::from_utf8(record.strip_prefix(OWNER_MAGIC)?).ok()?;
        let mut fields = text.trim_end().strip_prefix("rotated ")?.split(' ');
        let mut value =
            |name: &str| -> Option<u64> { fields.next()?.strip_prefix(name)?.parse().ok() };
        Some((value("dev=")?, value("ino=")?, value("len=")?))
    }

    fn record_predecessor(&mut self, produced: &std::fs::Metadata) -> Result<(), &'static str> {
        use std::io::{Seek, SeekFrom};
        let (dev, ino, len) = file_identity(produced);
        let mut record = OWNER_MAGIC.to_vec();
        record.extend_from_slice(format!("rotated dev={dev} ino={ino} len={len}\n").as_bytes());
        self.lock.set_len(0).map_err(|_| "owner_record_failed")?;
        self.lock
            .seek(SeekFrom::Start(0))
            .and_then(|_| self.lock.write_all(&record))
            .map_err(|_| "owner_record_failed")
    }
}

fn owner_lock_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".lock");
    PathBuf::from(name)
}

fn read_owner_record(lock: &mut File) -> io::Result<Vec<u8>> {
    use std::io::{Read, Seek, SeekFrom};
    lock.seek(SeekFrom::Start(0))?;
    let mut record = Vec::new();
    lock.take(OWNER_RECORD_MAX_BYTES + 1)
        .read_to_end(&mut record)?;
    if record.len() as u64 > OWNER_RECORD_MAX_BYTES {
        return Err(io::Error::other("oversized owner record"));
    }
    Ok(record)
}

fn acquire_owned_log(path: &Path, max: u64) -> Acquire {
    let lock_path = owner_lock_path(path);
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let Ok(mut lock) = options.open(&lock_path) else {
        return Acquire::Refused("owner_file_refused");
    };
    let Ok(lock_meta) = lock.metadata() else {
        return Acquire::Refused("owner_file_refused");
    };
    if !lock_meta.is_file() || !owned_by_this_process(&lock_meta) {
        return Acquire::Refused("owner_file_foreign");
    }
    match lock.try_lock() {
        Ok(()) => {}
        Err(std::fs::TryLockError::WouldBlock) => return Acquire::Busy,
        Err(std::fs::TryLockError::Error(_)) => return Acquire::Refused("owner_lock_failed"),
    }
    // The lock must still be the one the name refers to; otherwise another
    // owner may hold a different inode under that name.
    if !names_same_regular_file(&lock_path, &lock_meta) && cfg!(unix) {
        return Acquire::Busy;
    }
    match read_owner_record(&mut lock) {
        Ok(record) if record.is_empty() => {
            // A new or empty sidecar is claimed; nothing is overwritten.
            if lock.write_all(OWNER_MAGIC).is_err() {
                return Acquire::Refused("owner_record_failed");
            }
        }
        Ok(record) if record.starts_with(OWNER_MAGIC) => {}
        _ => return Acquire::Refused("owner_file_foreign"),
    }
    // Read access lets the owner inspect and migrate its own data.
    let mut options = OpenOptions::new();
    options.read(true).append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let Ok(file) = options.open(path) else {
        return Acquire::Refused("open_failed");
    };
    let Ok(metadata) = file.metadata() else {
        return Acquire::Refused("metadata_failed");
    };
    if !metadata.is_file() {
        return Acquire::Refused("not_regular_file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // OpenOptions::mode only applies on creation. The owner tightens an
        // existing regular log before its first event.
        if file
            .set_permissions(std::fs::Permissions::from_mode(0o600))
            .is_err()
        {
            return Acquire::Refused("open_failed");
        }
    }
    let mut owned = OwnedLog {
        rotatable: names_same_regular_file(path, &metadata),
        file,
        lock,
    };
    let len = metadata.len();
    let torn = len > 0 && !ends_with_newline(&mut owned.file, len);
    if len > max || (torn && len + 1 > max) {
        // Pre-existing data beyond the bound, or a torn record that cannot
        // be closed within it: retire keeps only the newest whole records
        // in a bounded predecessor (a torn tail never displaces them), or
        // the sink refuses honestly.
        if !owned.rotatable {
            return Acquire::Refused("oversized_unrotatable");
        }
        if let Err(reason) = owned.retire(path, max) {
            return Acquire::Refused(reason);
        }
    } else if torn {
        // Terminate a torn earlier record so the first own record stays
        // a separate line.
        if write_record(&mut owned.file, b"\n").is_err() {
            return Acquire::Refused("write_failed");
        }
    }
    Acquire::Owned(owned)
}

fn ends_with_newline(file: &mut File, len: u64) -> bool {
    use std::io::{Read, Seek, SeekFrom};
    if len == 0 {
        return true;
    }
    let mut last = [0u8; 1];
    // Appends ignore the shared offset; a failed read counts as torn.
    file.seek(SeekFrom::Start(len - 1))
        .and_then(|_| file.read_exact(&mut last))
        .is_ok_and(|()| last[0] == b'\n')
}

// End offset of the last whole record (just after its newline) among the
// first `len` bytes, or 0. Scans backwards in bounded chunks.
fn last_record_end(source: &mut File, len: u64) -> io::Result<u64> {
    use std::io::{Read, Seek, SeekFrom};
    const CHUNK: u64 = 64 * 1024;
    let mut buffer = vec![0u8; CHUNK as usize];
    let mut end = len;
    while end > 0 {
        let begin = end.saturating_sub(CHUNK);
        let chunk = &mut buffer[..(end - begin) as usize];
        source.seek(SeekFrom::Start(begin))?;
        source.read_exact(chunk)?;
        if let Some(at) = chunk.iter().rposition(|byte| *byte == b'\n') {
            return Ok(begin + at as u64 + 1);
        }
        end = begin;
    }
    Ok(0)
}

#[cfg(test)]
thread_local! {
    // Test-only pause point between the rotation rename and the creation
    // of the successor, on the owner's own thread.
    static AFTER_ROTATE_RENAME: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn set_after_rotate_rename_hook(hook: Box<dyn FnOnce()>) {
    AFTER_ROTATE_RENAME.with(|cell| *cell.borrow_mut() = Some(hook));
}

#[cfg(test)]
fn run_after_rotate_rename_hook() {
    let hook = AFTER_ROTATE_RENAME.with(|cell| cell.borrow_mut().take());
    if let Some(hook) = hook {
        hook();
    }
}

// Copies the newest whole records that fit in `max` into a fresh private
// file, then renames it to `rotated`. A record is whole when it ends in a
// newline; a torn tail after the last newline is not copied and so never
// displaces whole records.
fn copy_newest_records(
    source: &File,
    len: u64,
    max: u64,
    path: &Path,
    rotated: &Path,
) -> Result<(), &'static str> {
    use std::io::{Read, Seek, SeekFrom};
    let mut source = source.try_clone().map_err(|_| "migration_failed")?;
    let complete = last_record_end(&mut source, len).map_err(|_| "migration_failed")?;
    let window_start = complete.saturating_sub(max);
    let mut start = window_start;
    if window_start > 0 {
        let mut previous = [0u8; 1];
        source
            .seek(SeekFrom::Start(window_start - 1))
            .and_then(|_| source.read_exact(&mut previous))
            .map_err(|_| "migration_failed")?;
        if previous[0] != b'\n' {
            // Skip the partial first record of the window.
            let mut window = Vec::new();
            (&mut source)
                .take(complete - window_start)
                .read_to_end(&mut window)
                .map_err(|_| "migration_failed")?;
            start = window
                .iter()
                .position(|byte| *byte == b'\n')
                .map_or(complete, |at| window_start + at as u64 + 1);
        }
    }
    let mut temporary = path.as_os_str().to_os_string();
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    temporary.push(format!(".1.tmp-{}-{unique}", std::process::id()));
    let temporary = PathBuf::from(temporary);
    let mut fresh = OpenOptions::new();
    fresh.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        fresh.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut out = fresh.open(&temporary).map_err(|_| "migration_failed")?;
    let copied = source
        .seek(SeekFrom::Start(start))
        .and_then(|_| io::copy(&mut (&mut source).take(complete - start), &mut out))
        .and_then(|_| out.sync_all());
    if copied.is_err() || std::fs::rename(&temporary, rotated).is_err() {
        let _ = std::fs::remove_file(&temporary);
        return Err("migration_failed");
    }
    Ok(())
}

#[cfg_attr(forensic_safe, allow(dead_code))]
fn rotated_event_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".1");
    PathBuf::from(name)
}

// Err carries the number of bytes of this record that reached the file.
fn write_record(file: &mut File, line: &[u8]) -> Result<(), usize> {
    let mut written = 0;
    while written < line.len() {
        match file.write(&line[written..]) {
            Ok(0) => return Err(written),
            Ok(n) => written += n,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return Err(written),
        }
    }
    Ok(())
}

#[cfg(unix)]
#[cfg_attr(forensic_safe, allow(dead_code))]
fn names_same_regular_file(path: &Path, opened: &std::fs::Metadata) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|named| named.file_type().is_file() && same_inode(&named, opened))
}

// Without a portable inode identity the sink is bounded but never rotated.
#[cfg(not(unix))]
#[cfg_attr(forensic_safe, allow(dead_code))]
fn names_same_regular_file(_path: &Path, _opened: &std::fs::Metadata) -> bool {
    false
}

#[cfg(unix)]
fn same_inode(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
}

#[cfg(not(unix))]
fn same_inode(_a: &std::fs::Metadata, _b: &std::fs::Metadata) -> bool {
    false
}

#[cfg(unix)]
fn file_identity(metadata: &std::fs::Metadata) -> (u64, u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (metadata.dev(), metadata.ino(), metadata.len())
}

#[cfg(not(unix))]
fn file_identity(_metadata: &std::fs::Metadata) -> (u64, u64, u64) {
    (u64::MAX, u64::MAX, u64::MAX)
}

#[cfg(unix)]
fn owned_by_this_process(metadata: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid has no preconditions and cannot fail.
    metadata.uid() == unsafe { libc::geteuid() } && metadata.nlink() == 1
}

#[cfg(not(unix))]
fn owned_by_this_process(_metadata: &std::fs::Metadata) -> bool {
    true
}

// A new active file is created exclusively, private, without following a
// link. An existing successor is never adopted.
fn open_fresh_event_file(path: &Path) -> io::Result<File> {
    let mut fresh = OpenOptions::new();
    fresh.create_new(true).read(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        fresh.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    fresh.open(path)
}

pub fn init(path: Option<PathBuf>) -> io::Result<()> {
    // Forensic-safe build profile: this initialization path ignores the
    // requested path and leaves the global stream None, so global emit() is a
    // no-op. The cfg does not remove all sink implementation from the binary
    // or erase previous files, OS logs, or other persisted application state.
    // The --no-runtime-events flag is the separate runtime opt-out.
    #[cfg(forensic_safe)]
    let stream: Option<RuntimeEventStream> = {
        let _ = path;
        None
    };
    #[cfg(not(forensic_safe))]
    let stream = if forensic_redact_enabled() {
        None
    } else {
        path.map(|path| RuntimeEventStream::new(&path))
            .transpose()?
    };
    let _ = GLOBAL_STREAM.set(stream);
    Ok(())
}

pub fn emit(level: &'static str, code: RuntimeEventCode, message: &'static str, mut fields: Value) {
    crate::connection::observe(code, &fields);
    if forensic_redact_enabled() {
        return;
    }
    let private = private_logs_enabled();
    if private {
        fields = privacy::private_fields(&fields);
    }
    if let Some(stream) = GLOBAL_STREAM.get().and_then(Option::as_ref) {
        // Best-effort JSONL sink for machine-readable runtime automation.
        let message = if private { code.as_str() } else { message };
        stream.emit(level, code, message, fields);
    }
}

#[allow(dead_code)]
pub fn emit_external_calibration_applied(snapshot: &ExternalCalibrationSnapshot) {
    if private_logs_enabled() {
        return;
    }
    if let Some(stream) = GLOBAL_STREAM.get().and_then(Option::as_ref) {
        stream.emit_external_calibration_applied(snapshot);
    }
}

#[allow(dead_code)]
pub fn emit_knowledge_prior_applied(prior: &ExternalKnowledgePrior) {
    if private_logs_enabled() {
        return;
    }
    if let Some(stream) = GLOBAL_STREAM.get().and_then(Option::as_ref) {
        stream.emit_knowledge_prior_applied(prior);
    }
}

// Shared API: binary test cfg does not propagate into its library dependency.
// The existing forensic/private filters below apply on every target.
pub fn emit_raw(
    level: &'static str,
    event_code: &'static str,
    message: &'static str,
    fields: Value,
) {
    if forensic_redact_enabled() {
        return;
    }
    if let Some(stream) = GLOBAL_STREAM.get().and_then(Option::as_ref) {
        if private_logs_enabled() {
            // Windows-only event strings are not all members of the typed
            // registry yet. Keep the event coarse until they are registered.
            let event_code = privacy::known_event_code(event_code).unwrap_or("runtime_event");
            stream.emit_raw(
                level,
                event_code,
                event_code,
                privacy::private_fields(&fields),
            );
        } else {
            stream.emit_raw(level, event_code, message, fields);
        }
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod sink_policy_tests;

#[cfg(all(test, forensic_safe))]
mod forensic_build_tests;

#[cfg(test)]
#[path = "runtime_event_stream/explain_tests.rs"]
mod explain_tests;
