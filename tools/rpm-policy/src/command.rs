//! Только фиксированные системные инструменты; stderr не попадает в квитанции.
use crate::{Error, Result};
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub fn protected_tool(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if !path.is_absolute() {
            return Err(Error::Tool);
        }
        for part in path.ancestors() {
            let meta = part.symlink_metadata()?;
            if meta.uid() != 0 || (!meta.file_type().is_symlink() && meta.mode() & 0o6022 != 0) {
                return Err(Error::Tool);
            }
        }
        let real = path.canonicalize()?;
        for part in real.ancestors() {
            let meta = part.symlink_metadata()?;
            if meta.uid() != 0 || meta.mode() & 0o6022 != 0 {
                return Err(Error::Tool);
            }
        }
        if !real.is_file() {
            return Err(Error::Tool);
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Err(Error::Tool)
    }
}

#[cfg(target_os = "linux")]
fn process_identity(pid: u32) -> Result<(u64, std::path::PathBuf)> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let end = stat.rfind(") ").ok_or(Error::Changed)?;
    let started = stat[end + 2..]
        .split_whitespace()
        .nth(19)
        .and_then(|n| n.parse().ok())
        .ok_or(Error::Changed)?;
    Ok((started, std::fs::read_link(format!("/proc/{pid}/cwd"))?))
}

pub fn run(command: &mut Command, limit: usize, timeout: Duration) -> Result<Vec<u8>> {
    let program = Path::new(command.get_program());
    protected_tool(program)?;
    let mut child = command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let pid = child.id();
    #[cfg(target_os = "linux")]
    let identity = process_identity(pid).ok();
    let output = child.stdout.take().ok_or(Error::Tool)?;
    let reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        output
            .take(limit as u64 + 1)
            .read_to_end(&mut bytes)
            .map(|_| bytes)
    });
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if start.elapsed() >= timeout {
            // Child ещё не собран: его PID не может быть повторно выдан ОС.
            #[cfg(target_os = "linux")]
            if identity.is_none() || process_identity(pid).ok() != identity {
                return Err(Error::Changed);
            }
            if child.id() != pid {
                return Err(Error::Changed);
            }
            child.kill()?;
            child.wait()?;
            let _ = reader.join();
            return Err(Error::Limit);
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let bytes = reader.join().map_err(|_| Error::Io)??;
    if bytes.len() > limit {
        return Err(Error::Limit);
    }
    if !status.success() {
        return Err(Error::Tool);
    }
    Ok(bytes)
}
