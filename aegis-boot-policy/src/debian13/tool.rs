//! Только два издательски закреплённых инструмента. Без shell, PATH и сетевых сокетов.
use super::error::{need, refuse, Result};
use super::host::Host;
use std::fs::File;
use std::io::{Read, Seek, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn input(bytes: &[u8]) -> Result<File> {
    let fd = unsafe {
        libc::memfd_create(
            c"debian13-decode".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    need(fd >= 0, "decoder_io")?;
    let mut file = unsafe { File::from_raw_fd(fd) };
    file.write_all(bytes).map_err(|_| refuse("decoder_io"))?;
    file.rewind().map_err(|_| refuse("decoder_io"))?;
    need(
        unsafe {
            libc::fcntl(
                fd,
                libc::F_ADD_SEALS,
                libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL,
            )
        } == 0,
        "decoder_io",
    )?;
    Ok(file)
}

pub(crate) fn run(
    host: &mut Host,
    name: &str,
    args: &[&str],
    bytes: &[u8],
    maximum: usize,
) -> Result<Vec<u8>> {
    need(invocation(name, args), "decoder_arguments")?;
    let (loader, executable) = host.tool(name)?;
    let result = execute(loader, executable, name, args, bytes, maximum);
    host.reader.revalidate()?;
    result
}

fn invocation(name: &str, args: &[&str]) -> bool {
    match name {
        "zstd" => args == ["-d", "-q", "-c", "--no-progress", "-M64MB"],
        "systemctl" => {
            args.len() == 6
                && matches!(args[0], "list-units" | "list-unit-files")
                && args[1..]
                    == [
                        "--all",
                        "--no-legend",
                        "--plain",
                        "--no-pager",
                        "--no-ask-password",
                    ]
        }
        _ => false,
    }
}

fn execute(
    loader: File,
    executable: File,
    name: &str,
    args: &[&str],
    bytes: &[u8],
    maximum: usize,
) -> Result<Vec<u8>> {
    let loader_fd = loader.as_raw_fd();
    let executable_fd = executable.as_raw_fd();
    let mut command = Command::new(format!("/proc/self/fd/{loader_fd}"));
    command
        .args([
            "--inhibit-cache",
            "--glibc-hwcaps-mask",
            "",
            "--inhibit-rpath",
            "",
            "--library-path",
            "/usr/lib/x86_64-linux-gnu:/usr/lib/x86_64-linux-gnu/systemd:/usr/lib",
            "--argv0",
            name,
        ])
        .arg(format!("/proc/self/fd/{executable_fd}"))
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .current_dir("/")
        .stdin(Stdio::from(input(bytes)?))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let parent = unsafe { libc::getpid() };
    unsafe {
        command.pre_exec(move || sandbox(loader_fd, executable_fd, parent));
    }
    let mut child = command.spawn().map_err(|_| refuse("decoder_start"))?;
    // Child и pidfd принадлежат только этому запуску; шаблоны PID не используются.
    let pid = child.id();
    let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) as i32 };
    let pidfd = if pidfd >= 0 {
        Some(unsafe { File::from_raw_fd(pidfd) })
    } else {
        None
    };
    let result = output(&mut child, maximum);
    if result.is_err() && child.try_wait().ok().flatten().is_none() {
        if let Some(pidfd) = pidfd {
            unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    pidfd.as_raw_fd(),
                    libc::SIGKILL,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                );
            }
        } else {
            let _ = child.kill();
        }
    }
    let status = child.wait().map_err(|_| refuse("decoder_wait"))?;
    let output = result?;
    need(status.success(), "decoder_refused")?;
    Ok(output)
}

fn output(child: &mut Child, maximum: usize) -> Result<Vec<u8>> {
    bounded_output(child, maximum, Duration::from_secs(15))
}

fn bounded_output(child: &mut Child, maximum: usize, duration: Duration) -> Result<Vec<u8>> {
    let mut stdout = child.stdout.take().ok_or_else(|| refuse("decoder_io"))?;
    let mut stderr = child.stderr.take().ok_or_else(|| refuse("decoder_io"))?;
    for fd in [stdout.as_raw_fd(), stderr.as_raw_fd()] {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        need(
            flags >= 0 && unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } == 0,
            "decoder_io",
        )?;
    }
    let mut result = Vec::new();
    let mut errors = Vec::new();
    let mut done = [false, false];
    let deadline = Instant::now() + duration;
    loop {
        if done.iter().all(|value| *value)
            && child
                .try_wait()
                .map_err(|_| refuse("decoder_wait"))?
                .is_some()
        {
            break;
        }
        need(Instant::now() < deadline, "decoder_timeout")?;
        let mut polls = [
            libc::pollfd {
                fd: if done[0] { -1 } else { stdout.as_raw_fd() },
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: if done[1] { -1 } else { stderr.as_raw_fd() },
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let rc = unsafe { libc::poll(polls.as_mut_ptr(), 2, 100) };
        need(rc >= 0, "decoder_io")?;
        for (index, complete) in done.iter_mut().enumerate() {
            if *complete {
                continue;
            }
            let stream: &mut dyn Read = if index == 0 { &mut stdout } else { &mut stderr };
            let destination = if index == 0 { &mut result } else { &mut errors };
            let bound = if index == 0 { maximum } else { 65536 };
            let mut buffer = [0; 65536];
            match stream.read(&mut buffer) {
                Ok(0) => *complete = true,
                Ok(size) => {
                    need(
                        destination
                            .len()
                            .checked_add(size)
                            .is_some_and(|size| size <= bound),
                        "decoder_output_bound",
                    )?;
                    destination.extend_from_slice(&buffer[..size]);
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return Err(refuse("decoder_io")),
            }
        }
    }
    need(Instant::now() < deadline, "decoder_timeout")?;
    need(errors.is_empty(), "decoder_diagnostics")?;
    Ok(result)
}

unsafe fn sandbox(loader: i32, executable: i32, parent: libc::pid_t) -> std::io::Result<()> {
    let check = |result: i32| {
        if result == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    };
    check(unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) })?;
    if unsafe { libc::getppid() } != parent {
        return Err(std::io::Error::other("parent changed"));
    }
    for fd in [loader, executable] {
        check(unsafe { libc::fcntl(fd, libc::F_SETFD, 0) })?;
    }
    for (resource, soft, hard) in [
        (libc::RLIMIT_CPU, 5, 6),
        (libc::RLIMIT_AS, 512 << 20, 512 << 20),
        (libc::RLIMIT_CORE, 0, 0),
        (libc::RLIMIT_FSIZE, 0, 0),
    ] {
        check(unsafe {
            libc::setrlimit(
                resource,
                &libc::rlimit {
                    rlim_cur: soft,
                    rlim_max: hard,
                },
            )
        })?;
    }
    if unsafe { libc::geteuid() } == 0 {
        check(unsafe { libc::setgroups(0, std::ptr::null()) })?;
        check(unsafe { libc::setgid(65534) })?;
        check(unsafe { libc::setuid(65534) })?;
    }
    check(unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) })?;
    unsafe { unix_sockets_only() }
}

unsafe fn unix_sockets_only() -> std::io::Result<()> {
    let arch = if cfg!(target_arch = "x86_64") {
        0xc000003e
    } else {
        0xc00000b7
    };
    let statement = |code, k| libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    };
    let jump = |k, jt, jf| libc::sock_filter {
        code: 0x15,
        jt,
        jf,
        k,
    };
    let mut filters = [
        statement(0x20, 4),
        jump(arch, 1, 0),
        statement(0x06, 0x80000000),
        statement(0x20, 0),
        jump(libc::SYS_socket as u32, 0, 3),
        statement(0x20, 16),
        jump(libc::AF_UNIX as u32, 1, 0),
        statement(0x06, 0x00050000 | libc::EPERM as u32),
        statement(0x06, 0x7fff0000),
    ];
    let program = libc::sock_fprog {
        len: filters.len() as u16,
        filter: filters.as_mut_ptr(),
    };
    if unsafe { libc::prctl(libc::PR_SET_SECCOMP, 2, &program) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(test)]
#[path = "tests/tool_tests.rs"]
mod tests;
