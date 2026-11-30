use super::{copy, elf, hash};
use crate::{need, refused};
use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};

pub(super) struct Prepared(File);

impl Prepared {
    pub(super) fn seal(source: &File, expected: &str) -> io::Result<Self> {
        let fd = unsafe {
            libc::memfd_create(
                c"aegis-removal-runtime".as_ptr(),
                libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut file = unsafe { File::from_raw_fd(fd) };
        copy(source, &mut file)?;
        need(unsafe { libc::fchmod(fd, 0o500) } == 0)?;
        let seals =
            libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
        need(
            unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, seals) } == 0
                && unsafe { libc::fcntl(fd, libc::F_GET_SEALS) } == seals,
        )?;
        need(hash(&file)? == expected && elf::inspect(&file)? == elf::Abi::host()?)?;
        Ok(Self(file))
    }

    pub(super) fn exec_admission(&self, channel: RawFd) -> io::Result<()> {
        let args = [
            "aegis-client".to_owned(),
            "profile".to_owned(),
            "boot-policy-removal".to_owned(),
            "admit-bound".to_owned(),
            "--channel-fd".to_owned(),
            channel.to_string(),
        ];
        let flags = unsafe { libc::fcntl(channel, libc::F_GETFD) };
        need(
            flags >= 0
                && unsafe { libc::fcntl(channel, libc::F_SETFD, flags & !libc::FD_CLOEXEC) } == 0,
        )?;
        let result = self.exec(&args, &["LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"]);
        // On an exec failure the channel must not leak into a later child.
        unsafe { libc::fcntl(channel, libc::F_SETFD, flags) };
        result
    }

    pub(super) fn probe(&self) -> io::Result<()> {
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};
        let executable = self.0.as_raw_fd();
        let mut command = Command::new(format!("/proc/self/fd/{executable}"));
        command
            .env_clear()
            .env("LC_ALL", "C")
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        // Only async-signal-safe syscalls and stack/static data after fork.
        unsafe {
            command.pre_exec(move || {
                let arguments = [
                    c"aegis-client".as_ptr(),
                    c"profile".as_ptr(),
                    c"boot-policy-removal".as_ptr(),
                    c"runtime-version".as_ptr(),
                    std::ptr::null(),
                ];
                let environment = [
                    c"LC_ALL=C".as_ptr(),
                    c"PATH=/usr/sbin:/usr/bin:/sbin:/bin".as_ptr(),
                    std::ptr::null(),
                ];
                libc::syscall(
                    libc::SYS_execveat,
                    executable,
                    c"".as_ptr(),
                    arguments.as_ptr(),
                    environment.as_ptr(),
                    libc::AT_EMPTY_PATH,
                );
                Err(io::Error::last_os_error())
            });
        }
        let mut child = command.spawn()?;
        let result = version_output(&mut child);
        if result.is_err() {
            let _ = child.kill();
        }
        let _ = child.wait();
        result
    }

    fn exec(&self, args: &[String], environment: &[&str]) -> io::Result<()> {
        let argv = args
            .iter()
            .map(|s| CString::new(s.as_str()).map_err(|_| refused()))
            .collect::<io::Result<Vec<_>>>()?;
        let env = environment
            .iter()
            .map(|s| CString::new(*s).map_err(|_| refused()))
            .collect::<io::Result<Vec<_>>>()?;
        let mut argv_ptr = argv.iter().map(|v| v.as_ptr()).collect::<Vec<_>>();
        let mut env_ptr = env.iter().map(|v| v.as_ptr()).collect::<Vec<_>>();
        argv_ptr.push(std::ptr::null());
        env_ptr.push(std::ptr::null());
        unsafe {
            libc::syscall(
                libc::SYS_execveat,
                self.0.as_raw_fd(),
                c"".as_ptr(),
                argv_ptr.as_ptr(),
                env_ptr.as_ptr(),
                libc::AT_EMPTY_PATH,
            )
        };
        Err(io::Error::last_os_error())
    }
}

fn version_output(child: &mut std::process::Child) -> io::Result<()> {
    use std::io::Read;
    use std::time::{Duration, Instant};
    let mut output = child.stdout.take().ok_or_else(refused)?;
    let fd = output.as_raw_fd();
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    need(flags >= 0 && unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } == 0)?;
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut bytes = Vec::new();
    let mut status = None;
    loop {
        let mut buffer = [0; 128];
        match output.read(&mut buffer) {
            Ok(0) if status.is_some() => break,
            Ok(count) => bytes.extend_from_slice(&buffer[..count]),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(error),
        }
        need(bytes.len() <= 128 && Instant::now() < deadline)?;
        if status.is_none() {
            status = child.try_wait()?;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    need(
        status.is_some_and(|status| status.success())
            && bytes == format!("{}\n", crate::RUNTIME_PROTOCOL).as_bytes(),
    )
}

#[cfg(test)]
#[path = "tests/execute_tests.rs"]
mod tests;
