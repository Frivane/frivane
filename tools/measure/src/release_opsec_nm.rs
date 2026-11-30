//! Bounded symbol inspection. Failure is never an empty successful symbol set.
use std::path::Path;

pub(super) fn applicable(prefix: &[u8], path: &Path) -> bool {
    matches!(
        prefix,
        b"\x7fELF"
            | b"!<ar"
            | b"\xfe\xed\xfa\xce"
            | b"\xce\xfa\xed\xfe"
            | b"\xfe\xed\xfa\xcf"
            | b"\xcf\xfa\xed\xfe"
            | b"\xca\xfe\xba\xbe"
            | b"\xbe\xba\xfe\xca"
            | b"\xca\xfe\xba\xbf"
            | b"\xbf\xba\xfe\xca"
            | b"BC\xc0\xde"
            | b"\xde\xc0\x17\x0b"
    ) || prefix.starts_with(b"MZ")
        // COFF object headers (no MZ wrapper), including anonymous/bigobj.
        || prefix.starts_with(b"\x64\x86")
        || prefix.starts_with(b"\x4c\x01")
        || prefix.starts_with(b"\x64\xaa")
        || prefix == b"\0\0\xff\xff"
        || path.extension().is_some_and(|extension| {
            matches!(
                extension.to_str().map(str::to_ascii_lowercase).as_deref(),
                Some("exe" | "dll" | "so" | "dylib" | "a" | "o" | "obj" | "lib" | "bc")
            )
        })
}

#[cfg(unix)]
pub(super) fn read(path: &Path) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    use std::io::Read;
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    const MAX_OUTPUT: usize = 8 * 1024 * 1024;
    const TIMEOUT: Duration = Duration::from_secs(10);

    struct Reap(Child);
    impl Drop for Reap {
        fn drop(&mut self) {
            // Descendants cannot keep a pipe open past the deadline. The child
            // remains unreaped until here, so its process-group ID is not reused.
            // SAFETY: kill targets only the dedicated child process group.
            unsafe { libc::kill(-(self.0.id() as libc::pid_t), libc::SIGKILL) };
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn nonblocking(fd: std::os::fd::RawFd) -> std::io::Result<()> {
        // SAFETY: fd is a live owned child pipe; flags do not transfer ownership.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    let start = Instant::now();
    let mut child = Reap(
        Command::new("nm")
            .arg(path)
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .spawn()
            .map_err(|_| "opsec required nm is unavailable")?,
    );
    let mut stdout = child.0.stdout.take().ok_or("opsec missing nm stdout")?;
    let mut stderr = child.0.stderr.take().ok_or("opsec missing nm stderr")?;
    nonblocking(stdout.as_raw_fd())?;
    nonblocking(stderr.as_raw_fd())?;
    let mut output = Vec::new();
    let mut errors = Vec::new();
    let mut eof = [false; 2];
    loop {
        if start.elapsed() >= TIMEOUT {
            return Err("opsec required nm timed out".into());
        }
        for (index, (pipe, target)) in [
            (&mut stdout as &mut dyn Read, &mut output),
            (&mut stderr as &mut dyn Read, &mut errors),
        ]
        .into_iter()
        .enumerate()
        {
            if eof[index] {
                continue;
            }
            let mut bytes = [0_u8; 8192];
            match pipe.read(&mut bytes) {
                Ok(0) => eof[index] = true,
                Ok(size) => target.extend_from_slice(&bytes[..size]),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return Err("opsec required nm pipe failed".into()),
            }
        }
        if output.len() + errors.len() > MAX_OUTPUT {
            return Err("opsec required nm output budget exceeded".into());
        }
        // Do not reap early: keep the process-group identity held until cleanup.
        if eof.iter().all(|closed| *closed) {
            // Both pipes can close before a hostile tool exits; bounded wait
            // below uses waitid WNOWAIT rather than a blocking Child::wait.
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            // SAFETY: initialized siginfo storage and a live owned child PID.
            let result = unsafe {
                libc::waitid(
                    libc::P_PID,
                    child.0.id() as libc::id_t,
                    &mut info,
                    libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                )
            };
            if result != 0 {
                return Err("opsec required nm status unavailable".into());
            }
            #[cfg(any(target_os = "linux", target_os = "android"))]
            // SAFETY: waitid succeeded; these are the child-event union fields.
            let (pid, status) = unsafe { (info.si_pid(), info.si_status()) };
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            let (pid, status) = (info.si_pid, info.si_status);
            if pid != 0 {
                return admit_nm_output(
                    path,
                    output,
                    &errors,
                    info.si_code == libc::CLD_EXITED,
                    status,
                )
                .map_err(Into::into);
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// A release binary is stripped. GNU nm prints `nm: <file>: no symbols` and
/// LLVM nm prints `<file>: no symbols`, both with an empty table and exit 0.
/// Any other diagnostic, a nonzero status, or extra stdout is still a refusal.
#[cfg(unix)]
fn no_symbol_diagnostic(path: &Path, stdout: &[u8], stderr: &[u8]) -> bool {
    if !stdout.is_empty() || stderr.is_empty() {
        return false;
    }
    let file = std::os::unix::ffi::OsStrExt::as_bytes(path.as_os_str());
    let mut llvm = Vec::with_capacity(file.len() + 13);
    llvm.extend_from_slice(file);
    llvm.extend_from_slice(b": no symbols\n");
    let mut gnu = Vec::with_capacity(4 + llvm.len());
    gnu.extend_from_slice(b"nm: ");
    gnu.extend_from_slice(&llvm);
    stderr == llvm.as_slice() || stderr == gnu.as_slice()
}

#[cfg(unix)]
fn admit_nm_output(
    path: &Path,
    stdout: Vec<u8>,
    stderr: &[u8],
    exited: bool,
    status: i32,
) -> Result<Vec<u8>, &'static str> {
    if !exited || status != 0 {
        return Err("opsec required nm returned failure");
    }
    if no_symbol_diagnostic(path, &stdout, stderr) {
        return Ok(Vec::new());
    }
    if !stderr.is_empty() {
        return Err("opsec required nm emitted diagnostics");
    }
    Ok(stdout)
}

#[cfg(all(test, unix))]
#[path = "release_opsec_nm_tests.rs"]
mod tests;

#[cfg(not(unix))]
pub(super) fn read(_path: &Path) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    // Never silently substitute a best-effort unbounded process runner.
    Err("opsec bounded nm inspection requires a Unix release runner".into())
}
