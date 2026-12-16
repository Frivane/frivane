//! The Windows service's own log file (coordinator decision, 13 Dec 2026).
//!
//! A service has no console, so the tracing output on stderr was lost and a
//! fault in the installed client left nothing to read: three test windows
//! stalled after a service restart with no client-side record. The service
//! now always writes its private diagnostics to rotating files beside its
//! configuration:
//!
//! - `<config dir>\logs\client.log`, then `client.log.1` … `client.log.3`;
//!   a file is rotated when the next line would pass [`MAX_BYTES`], so the
//!   log never holds more than `KEEP * MAX_BYTES` (32 MiB);
//! - the private event format only (`runtime_jsonl::PrivateEventFormat`):
//!   closed event codes, error kinds and the `aegis::explain` codes and
//!   bounded counters — no destinations, addresses or error prose;
//! - level `warn` for everything plus `aegis::explain=info`, which records the
//!   family chosen for each flow, carrier connections opening and ending,
//!   rejected attempts and send stalls (`RUST_LOG` still overrides);
//! - nothing at all in forensic-safe mode, which promises zero files;
//! - every line carries `ts_unix_ms`, the wall-clock time it was written: the
//!   private format stamps only `aegis::explain` events, and a relay session
//!   event without a time could not be placed against a network change (i10,
//!   fi7).
//!
//! The directory inherits the configuration directory's access rules, which
//! the installer limits to SYSTEM and administrators.
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Bytes one file may hold before the next line starts a new file. Under
/// load one MiB held about a minute of events (ARM64 stand, fi7), too
/// little to find a network change in; eight MiB per file keeps tens of
/// minutes of a busy session and many hours of an idle one.
pub(crate) const MAX_BYTES: u64 = 8 * 1024 * 1024;
/// Files kept: the current one and three rotated ones.
pub(crate) const KEEP: usize = 4;
/// The service's default filter when `RUST_LOG` is not set: warnings, the
/// explain channel, and relay session events (transport selected, session
/// succeeded or completed), which mark each carrier attempt opening and ending.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) const DEFAULT_FILTER: &str = "warn,aegis::explain=info,aegis_client::relay::events=info";

/// The log file of a service started with `--config <config>`.
pub(crate) fn path_for(config: &Path) -> PathBuf {
    config
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("logs")
        .join("client.log")
}

/// Size-rotated log file shared by every tracing writer of the process.
pub(crate) struct RotatingFile {
    path: PathBuf,
    max_bytes: u64,
    keep: usize,
    file: Option<File>,
    written: u64,
}

impl RotatingFile {
    pub(crate) fn open(path: PathBuf, max_bytes: u64, keep: usize) -> io::Result<Self> {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        let written = file.metadata()?.len();
        Ok(Self {
            path,
            max_bytes,
            keep: keep.max(1),
            file: Some(file),
            written,
        })
    }

    fn rotated(&self, index: usize) -> PathBuf {
        let mut name = self.path.as_os_str().to_owned();
        name.push(format!(".{index}"));
        PathBuf::from(name)
    }

    /// Start a fresh live file. Older files move one place up; a file that
    /// cannot move (another program holds it without delete sharing, say)
    /// costs history, never the log: the live file is cut to empty instead,
    /// or, if even that fails, the log goes on in `<name>.next` (review r3,
    /// N5). Each way the size stays within the limit.
    fn rotate(&mut self) -> io::Result<()> {
        self.file = None;
        self.written = 0;
        // The oldest file goes; every other moves one place up.
        let _ = fs::remove_file(self.rotated(self.keep - 1));
        for index in (1..self.keep - 1).rev() {
            let from = self.rotated(index);
            if from.exists() {
                let _ = fs::rename(&from, self.rotated(index + 1));
            }
        }
        let moved = if self.keep > 1 {
            fs::rename(&self.path, self.rotated(1)).is_ok()
        } else {
            fs::remove_file(&self.path).is_ok()
        };
        let fresh = |path: &PathBuf, cut: bool| {
            OpenOptions::new()
                .create(true)
                .write(true)
                .append(!cut)
                .truncate(cut)
                .open(path)
        };
        let file = if moved {
            fresh(&self.path, false)
        } else {
            fresh(&self.path, true).or_else(|_| fresh(&self.next(), true))
        }?;
        self.file = Some(file);
        Ok(())
    }

    /// Where the log goes on when the live file cannot be opened.
    fn next(&self) -> PathBuf {
        let mut next = self.path.as_os_str().to_owned();
        next.push(".next");
        PathBuf::from(next)
    }

    /// Open the live file again, or `<name>.next` if it still refuses, after
    /// a rotation that opened none. Review 0354: such a rotation left `file`
    /// empty and the log silent until the service restarted.
    fn reopen(&mut self) -> io::Result<()> {
        if let Some(dir) = self.path.parent() {
            fs::create_dir_all(dir)?;
        }
        let append = |path: &Path| OpenOptions::new().create(true).append(true).open(path);
        let file = append(&self.path).or_else(|_| append(&self.next()))?;
        self.written = file.metadata()?.len();
        self.file = Some(file);
        Ok(())
    }
}

impl Write for RotatingFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.file.is_none() {
            self.reopen()?;
        }
        if self.written > 0 && self.written + buf.len() as u64 > self.max_bytes {
            self.rotate()?;
        }
        let file = match self.file.as_mut() {
            Some(file) => file,
            None => return Err(io::Error::other("service log closed")),
        };
        file.write_all(buf)?;
        self.written += buf.len() as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.file.as_mut() {
            Some(file) => file.flush(),
            None => Ok(()),
        }
    }
}

/// A [`RotatingFile`] handed to tracing; each event is one `write` call, so
/// a line is never split across two files.
#[derive(Clone)]
pub(crate) struct SharedLog(Arc<Mutex<RotatingFile>>);

impl SharedLog {
    pub(crate) fn new(file: RotatingFile) -> Self {
        Self(Arc::new(Mutex::new(file)))
    }
}

pub(crate) struct LogLine(Arc<Mutex<RotatingFile>>);

/// `line` with `"ts_unix_ms":<now>` as its first field when it is a JSON
/// object without one; any other line is kept as it is.
fn with_time(line: &[u8], now_ms: u64) -> Option<Vec<u8>> {
    if line.first() != Some(&b'{') || contains(line, b"\"ts_unix_ms\"") {
        return None;
    }
    let stamp = format!("\"ts_unix_ms\":{now_ms}");
    let mut out = Vec::with_capacity(line.len() + stamp.len() + 1);
    out.push(b'{');
    out.extend_from_slice(stamp.as_bytes());
    if line.get(1) != Some(&b'}') {
        out.push(b',');
    }
    out.extend_from_slice(&line[1..]);
    Some(out)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|now| now.as_millis() as u64)
        .unwrap_or_default()
}

impl Write for LogLine {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut file = self.0.lock().unwrap_or_else(|poison| poison.into_inner());
        match with_time(buf, now_ms()) {
            Some(line) => file.write_all(&line).map(|()| buf.len()),
            None => file.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut file = self.0.lock().unwrap_or_else(|poison| poison.into_inner());
        file.flush()
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SharedLog {
    type Writer = LogLine;

    fn make_writer(&'a self) -> Self::Writer {
        LogLine(self.0.clone())
    }
}

/// Open the service log for `config`, or `None` when the file cannot be
/// opened (the service then runs without it, as before).
pub(crate) fn open_for(config: &Path) -> Option<SharedLog> {
    RotatingFile::open(path_for(config), MAX_BYTES, KEEP)
        .ok()
        .map(SharedLog::new)
}

#[cfg(test)]
#[path = "service_log_tests.rs"]
mod tests;
