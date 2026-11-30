//! Fixed system tools with a bounded run time and a clean environment.

use super::refused;
use std::io::{self, Read};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub(crate) const LIMIT: u64 = 1 << 20;

pub(crate) struct Finished {
    pub(crate) code: i32,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
}

impl Finished {
    pub(crate) fn success(self) -> io::Result<()> {
        if self.code == 0 {
            return Ok(());
        }
        Err(io::Error::other(format!(
            "removal barrier step failed: {}",
            String::from_utf8_lossy(&self.stderr).trim()
        )))
    }
}

pub(crate) trait Host {
    fn run(&mut self, program: &str, arguments: &[&str]) -> io::Result<Finished>;
    fn exists(&self, program: &str) -> bool;
}

pub(crate) struct System {
    patience: Duration,
}

impl System {
    pub(crate) fn new() -> Self {
        Self {
            patience: Duration::from_secs(90),
        }
    }
}

impl Host for System {
    fn exists(&self, program: &str) -> bool {
        std::path::Path::new(program).exists()
    }

    fn run(&mut self, program: &str, arguments: &[&str]) -> io::Result<Finished> {
        let mut child = Command::new(program)
            .args(arguments)
            .current_dir("/")
            .env_clear()
            .env("LC_ALL", "C")
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let output = reader(child.stdout.take().ok_or_else(refused)?);
        let errors = reader(child.stderr.take().ok_or_else(refused)?);
        let until = Instant::now() + self.patience;
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if Instant::now() >= until {
                child.kill()?;
                child.wait()?;
                return Err(io::ErrorKind::TimedOut.into());
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        Ok(Finished {
            code: status.code().unwrap_or(-1),
            stdout: output.join().map_err(|_| refused())??,
            stderr: errors.join().map_err(|_| refused())??,
        })
    }
}

fn reader(pipe: impl Read + Send + 'static) -> std::thread::JoinHandle<io::Result<Vec<u8>>> {
    std::thread::spawn(move || {
        let mut raw = Vec::new();
        pipe.take(LIMIT).read_to_end(&mut raw)?;
        Ok(raw)
    })
}
