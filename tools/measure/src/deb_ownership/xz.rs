//! xz-utils уже обслуживает DEB; словарь и поток ограничены отдельно.
use super::{error, Result};
use std::io::{self, Read};
use std::path::Path;
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Instant;

#[cfg(target_os = "linux")]
const XZ: &str = "/usr/bin/xz";
#[cfg(target_os = "macos")]
const XZ: &str = "/opt/homebrew/bin/xz";
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
const XZ: &str = "xz";

struct Process {
    child: Arc<Mutex<Child>>,
    cancel: mpsc::Sender<()>,
    watchdog: Option<JoinHandle<bool>>,
}

impl Process {
    fn start(args: &[&str], path: &Path, deadline: Instant) -> Result<(Self, ChildStdout)> {
        let mut child = Command::new(XZ)
            .args(args)
            .arg("--")
            .arg(path)
            .env_clear()
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(error)?;
        let stdout = child.stdout.take().ok_or("missing xz stdout")?;
        let child = Arc::new(Mutex::new(child));
        let timer_child = Arc::clone(&child);
        let (cancel, receive) = mpsc::channel();
        let watchdog = std::thread::spawn(move || {
            if receive
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .is_ok()
            {
                return false;
            }
            // До завершения сторожа процесс не переиспользуется: wait ещё не вызван.
            if let Ok(mut child) = timer_child.lock() {
                let _ = child.kill();
            }
            true
        });
        Ok((
            Self {
                child,
                cancel,
                watchdog: Some(watchdog),
            },
            stdout,
        ))
    }

    fn finish(&mut self) -> Result<()> {
        let _ = self.cancel.send(());
        let expired = self
            .watchdog
            .take()
            .is_some_and(|timer| timer.join().unwrap_or(true));
        let mut child = self.child.lock().map_err(error)?;
        let status = child.wait().map_err(error)?;
        let mut diagnostic = String::new();
        if let Some(stderr) = child.stderr.take() {
            stderr
                .take(4096)
                .read_to_string(&mut diagnostic)
                .map_err(error)?;
        }
        if expired {
            return Err("verification deadline exceeded".into());
        }
        if !status.success() {
            let message = if diagnostic.contains("Unexpected end of input") {
                "truncated xz stream"
            } else if diagnostic.contains("Memory usage limit exceeded") {
                "Memory usage limit exceeded"
            } else if diagnostic.contains("File format not recognized") {
                "Input format not supported by decoder"
            } else {
                "Corrupt input data"
            };
            return Err(message.into());
        }
        Ok(())
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        if self.watchdog.is_some() {
            if let Ok(mut child) = self.child.lock() {
                let _ = child.kill();
            }
            let _ = self.finish();
        }
    }
}

pub(super) struct Decoder {
    process: Process,
    stdout: ChildStdout,
    invalid_listing: bool,
}

impl Decoder {
    pub(super) fn new(path: &Path, deadline: Instant) -> Result<Self> {
        // Список XZ ограничивает число потоков и padding. Один xz -dc принимает
        // склеенные потоки, которые прежний LZMADecompressor отвергал.
        let (mut listing, stdout) = Process::start(&["--robot", "--list"], path, deadline)?;
        let mut output = String::new();
        stdout
            .take(65537)
            .read_to_string(&mut output)
            .map_err(error)?;
        if output.len() > 65536 {
            return Err("Corrupt input data".into());
        }
        let listed = listing.finish().is_ok();
        let fields: Vec<_> = output
            .lines()
            .find(|line| line.starts_with("file\t"))
            .unwrap_or("")
            .split('\t')
            .collect();
        if listed && (fields.get(1) != Some(&"1") || fields.get(7) != Some(&"0")) {
            return Err("trailing or concatenated xz stream".into());
        }
        let (process, stdout) = Process::start(
            &[
                "--decompress",
                "--stdout",
                "--single-stream",
                "--memlimit-decompress=64MiB",
            ],
            path,
            deadline,
        )?;
        Ok(Self {
            process,
            stdout,
            invalid_listing: !listed,
        })
    }

    pub(super) fn finish(mut self) -> Result<()> {
        self.process.finish()
    }
}

impl Read for Decoder {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.stdout.read(buffer)?;
        if count == 0 && !buffer.is_empty() {
            self.process.finish().map_err(io::Error::other)?;
            if self.invalid_listing {
                return Err(io::Error::other("trailing or concatenated xz stream"));
            }
        }
        Ok(count)
    }
}
