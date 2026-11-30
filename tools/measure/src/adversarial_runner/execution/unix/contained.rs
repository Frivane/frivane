//! Linux containment for one live command.
//!
//! The owned `sh -c` sits in its own process group, under a dedicated
//! subreaper. A descendant that calls `setsid` leaves that group; when its
//! parent exits, the subreaper adopts it. Cleanup then signals only processes
//! that are still direct children of the subreaper, and only through a pidfd
//! whose start time and parent still match. The kill budget is 250 ms.
//!
//! The shell's PID is also its group ID. The supervisor observes the shell's
//! exit with `WNOWAIT` and reaps it only after the group signal, so the
//! zombie keeps that number allocated and the signal cannot reach a foreign
//! group. On Linux 6.9 and later the group signal goes through the shell's
//! pidfd (`PIDFD_SIGNAL_PROCESS_GROUP`), which names the original group even
//! after a reap. Before 6.9, or without pidfds, it falls back to
//! `kill(-pgid)`, and only while the shell is still unreaped.

use super::super::LiveCommandResult;
use super::{error_result, remember_error, Pipe, CAPTURE_LIMIT, CLEANUP_LIMIT};
use std::{
    fs::File,
    io::{self, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::process::CommandExt,
    },
    path::Path,
    process::{Command, Stdio},
    sync::atomic::{AtomicI32, Ordering},
    thread,
    time::{Duration, Instant},
};

const COMMAND_LIMIT: usize = 64 * 1024 - 1;
/// `pidfd_send_signal` flag, Linux 6.9: signal the process group the pidfd's
/// process leads.
const PIDFD_SIGNAL_PROCESS_GROUP: libc::c_uint = 1 << 2;
// A static, not a const: the SIGTERM handler and the wait loop must share
// one atomic. A const would give each use its own temporary.
static STOP_FLAG: AtomicI32 = AtomicI32::new(0);

struct Observed {
    failed: bool,
    code: Option<i32>,
}

struct Supervised {
    child: std::process::Child,
    status: File,
    control: Option<File>,
    buf: [u8; 5],
    filled: usize,
    observed: Option<Observed>,
}

impl Supervised {
    fn request_stop(&mut self) {
        self.control.take();
    }

    fn refresh(&mut self) -> io::Result<()> {
        if self.observed.is_some() {
            return Ok(());
        }
        loop {
            if self.filled == 5 {
                let kind = self.buf[0];
                let mut raw = [0u8; 4];
                raw.copy_from_slice(&self.buf[1..5]);
                let code = i32::from_le_bytes(raw);
                self.filled = 0;
                self.observed = Some(if kind == 0 {
                    Observed {
                        failed: false,
                        code: Some(code),
                    }
                } else if kind == 1 {
                    Observed {
                        failed: false,
                        code: None,
                    }
                } else {
                    Observed {
                        failed: true,
                        code: None,
                    }
                });
                return Ok(());
            }
            // SAFETY: status is the read end of the supervisor pipe and is
            // nonblocking. The buffer is owned by this struct.
            let n = unsafe {
                libc::read(
                    self.status.as_raw_fd(),
                    self.buf[self.filled..].as_mut_ptr().cast(),
                    5 - self.filled,
                )
            };
            if n == 0 {
                self.observed = Some(Observed {
                    failed: true,
                    code: None,
                });
                return Ok(());
            }
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock {
                    return Ok(());
                }
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            self.filled += n as usize;
        }
    }

    fn shell_finished(&self) -> bool {
        self.observed.is_some()
    }

    fn command_code(&self) -> Option<i32> {
        self.observed.as_ref().and_then(|observed| observed.code)
    }

    fn spawn_failed(&self) -> bool {
        self.observed
            .as_ref()
            .is_some_and(|observed| observed.failed)
    }
}

impl Drop for Supervised {
    fn drop(&mut self) {
        self.request_stop();
        let _ = self.child.try_wait();
    }
}

fn keep_high(fd: OwnedFd) -> io::Result<OwnedFd> {
    if fd.as_raw_fd() > 2 {
        return Ok(fd);
    }
    // SAFETY: dup stays open; the original is closed by dropping fd.
    let dup = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
    if dup < 0 {
        return Err(io::Error::last_os_error());
    }
    drop(fd);
    Ok(unsafe { OwnedFd::from_raw_fd(dup) })
}

fn set_nonblock(fd: i32) -> io::Result<()> {
    // SAFETY: fd is owned by the caller and remains open.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn spawn(root: &Path, command: &str) -> io::Result<Supervised> {
    if command.len() > COMMAND_LIMIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "subprocess command exceeds 64KiB",
        ));
    }
    // SAFETY: the name is a literal; the descriptor is wrapped before use.
    let mem_raw = unsafe { libc::memfd_create(c"aegis-live-cmd".as_ptr(), libc::MFD_CLOEXEC) };
    if mem_raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut mem = File::from(keep_high(unsafe { OwnedFd::from_raw_fd(mem_raw) })?);
    mem.write_all(command.as_bytes())?;
    let mut ends = [0; 2];
    // SAFETY: both arrays are real two-fd outputs. Each end is wrapped and,
    // if it landed on 0, 1, or 2, moved above them so later stdio dup2 cannot
    // close it.
    if unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let status_read = keep_high(unsafe { OwnedFd::from_raw_fd(ends[0]) })?;
    let status_write = keep_high(unsafe { OwnedFd::from_raw_fd(ends[1]) })?;
    if unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let control_read = keep_high(unsafe { OwnedFd::from_raw_fd(ends[0]) })?;
    let control_write = keep_high(unsafe { OwnedFd::from_raw_fd(ends[1]) })?;
    let mem_fd = mem.as_raw_fd();
    let status_write_fd = status_write.as_raw_fd();
    let status_read_fd = status_read.as_raw_fd();
    let control_read_fd = control_read.as_raw_fd();
    let control_write_fd = control_write.as_raw_fd();
    let mut command_builder = Command::new("/bin/sh");
    command_builder
        .arg("-c")
        .arg(command)
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: supervise runs in the forked child before any allocation. It is
    // async-signal-safe and does not return. pre_exec forces fork rather than
    // posix_spawn.
    let child = unsafe {
        command_builder
            .pre_exec(move || -> io::Result<()> {
                supervise(
                    mem_fd,
                    status_write_fd,
                    status_read_fd,
                    control_read_fd,
                    control_write_fd,
                )
            })
            .spawn()
    }?;
    drop(mem);
    drop(status_write);
    drop(control_read);
    let status = File::from(status_read);
    set_nonblock(status.as_raw_fd())?;
    Ok(Supervised {
        child,
        status,
        control: Some(File::from(control_write)),
        buf: [0; 5],
        filled: 0,
        observed: None,
    })
}

pub(super) fn run(root: &Path, command: &str, timeout_seconds: f64) -> LiveCommandResult {
    if !timeout_seconds.is_finite() {
        return error_result("subprocess timeout must be finite".into());
    }
    let Ok(timeout) = Duration::try_from_secs_f64(timeout_seconds.max(0.001)) else {
        return error_result("subprocess timeout is out of range".into());
    };
    let Some(deadline) = Instant::now().checked_add(timeout) else {
        return error_result("subprocess deadline is out of range".into());
    };
    let mut owner = match spawn(root, command) {
        Ok(owner) => owner,
        Err(err) => return error_result(format!("subprocess spawn: {err}")),
    };
    let stdout = Pipe::new(owner.child.stdout.take().expect("piped stdout"));
    let stderr = Pipe::new(owner.child.stderr.take().expect("piped stderr"));
    let (mut stdout, mut stderr) = match (stdout, stderr) {
        (Ok(stdout), Ok(stderr)) => (stdout, stderr),
        (stdout, stderr) => {
            let err = stdout
                .err()
                .or_else(|| stderr.err())
                .expect("pipe setup error");
            owner.request_stop();
            let until = Instant::now() + CLEANUP_LIMIT;
            while Instant::now() < until {
                if !matches!(owner.child.try_wait(), Ok(None)) {
                    break;
                }
                thread::sleep(Duration::from_millis(1));
            }
            return error_result(format!("subprocess pipe setup: {err}"));
        }
    };
    let mut timed_out = false;
    let mut error = None;
    loop {
        if Instant::now() >= deadline {
            timed_out = true;
            break;
        }
        if let Err(err) = stdout.drain() {
            remember_error(&mut error, "stdout drain", err);
            break;
        }
        if let Err(err) = stderr.drain() {
            remember_error(&mut error, "stderr drain", err);
            break;
        }
        if let Err(err) = owner.refresh() {
            remember_error(&mut error, "exit observation", err);
            break;
        }
        if owner.spawn_failed() {
            remember_error(
                &mut error,
                "spawn",
                io::Error::other("supervisor could not start the command"),
            );
            break;
        }
        if Instant::now() >= deadline {
            timed_out = true;
            break;
        }
        if owner.shell_finished() && stdout.closed() && stderr.closed() {
            break;
        }
        thread::sleep(Duration::from_millis(1));
    }
    let code = finish(&mut owner, &mut stdout, &mut stderr, &mut error);
    let stdout = stdout.finish();
    let mut stderr = stderr.finish();
    if let Some(error) = &error {
        let diagnostic = format!("\n[{error}]\n");
        stderr.truncate(CAPTURE_LIMIT.saturating_sub(diagnostic.len()));
        stderr.splice(0..0, diagnostic.bytes());
    }
    LiveCommandResult {
        timed_out,
        returncode: if timed_out {
            None
        } else if error.is_some() {
            Some(127)
        } else {
            code
        },
        stdout,
        stderr,
    }
}

fn finish<R: std::io::Read + AsRawFd, S: std::io::Read + AsRawFd>(
    owner: &mut Supervised,
    stdout: &mut Pipe<R>,
    stderr: &mut Pipe<S>,
    error: &mut Option<String>,
) -> Option<i32> {
    owner.request_stop();
    let deadline = Instant::now() + CLEANUP_LIMIT;
    let mut supervisor_done = false;
    loop {
        if let Err(err) = stdout.drain() {
            remember_error(error, "stdout drain", err);
        }
        if let Err(err) = stderr.drain() {
            remember_error(error, "stderr drain", err);
        }
        if let Err(err) = owner.refresh() {
            remember_error(error, "exit observation", err);
        }
        if !supervisor_done {
            match owner.child.try_wait() {
                Ok(Some(_)) => supervisor_done = true,
                Ok(None) => {}
                Err(err) => {
                    remember_error(error, "exit observation", err);
                    break;
                }
            }
        }
        if supervisor_done && stdout.closed() && stderr.closed() {
            break;
        }
        if Instant::now() >= deadline {
            if !supervisor_done && error.is_none() {
                *error = Some("subprocess cleanup: child exit not observed within 250 ms".into());
            }
            break;
        }
        thread::sleep(Duration::from_millis(1));
    }
    owner.command_code()
}

extern "C" fn on_stop(_signal: libc::c_int) {
    STOP_FLAG.store(1, Ordering::Relaxed);
}

/// # Safety
/// Call only in the forked child, before any allocation or lock. `mem_fd`
/// holds the command text. The status and control pipes are inherited at both
/// ends; this function keeps only the status write end and the control read
/// end. It does not return.
fn supervise(
    mem_fd: i32,
    status_write: i32,
    status_read: i32,
    control_read: i32,
    control_write: i32,
) -> ! {
    // SAFETY: the caller is the single-threaded fork child. Every libc call
    // below is async-signal-safe, and none of these helpers allocate.
    unsafe {
        libc::close(status_read);
        libc::close(control_write);
        // Command::spawn blocks until this child execs or closes the
        // exec-error pipe. The supervisor never execs, so close-on-exec never
        // applies here: every inherited descriptor except the command memfd,
        // the status write end, the control read end, and stdio has to go
        // before the parent can return. That also drops other tests' pipes
        // and the build lock. If that cannot be done completely, the command
        // does not start.
        if !close_inherited([mem_fd, status_write, control_read]) {
            write_kind(status_write, 2, 0);
            libc::_exit(127);
        }
        if libc::setpgid(0, 0) != 0 {
            write_kind(status_write, 2, 0);
            libc::_exit(127);
        }
        if !install_stop_handler() || libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0 {
            write_kind(status_write, 2, 0);
            libc::_exit(127);
        }
        if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) != 0 || libc::getppid() <= 1 {
            write_kind(status_write, 2, 0);
            libc::_exit(127);
        }
        let mut command = [0u8; COMMAND_LIMIT + 1];
        let Some(length) = read_command(mem_fd, &mut command) else {
            write_kind(status_write, 2, 0);
            libc::_exit(127);
        };
        libc::close(mem_fd);
        let shell = libc::fork();
        if shell < 0 {
            write_kind(status_write, 2, 0);
            libc::_exit(127);
        }
        if shell == 0 {
            libc::setpgid(0, 0);
            // The supervisor ignores SIGPIPE, and an ignored signal stays
            // ignored across exec. The command gets the default action back.
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
            libc::close(status_write);
            libc::close(control_read);
            exec_shell(command.as_ptr(), length);
        }
        libc::setpgid(shell, shell);
        libc::close(0);
        libc::close(1);
        libc::close(2);
        let mut host = Host {
            status: status_write,
            control: control_read,
        };
        contain(&mut host, shell);
        libc::close(status_write);
        libc::close(control_read);
        libc::_exit(0);
    }
}

/// Closes every descriptor above stdio except `keep`. `close_range` covers
/// the whole table, whatever RLIMIT_NOFILE says now. Without it (Linux before
/// 5.9, or a filter that refuses it) the open descriptors are read from
/// /proc/self/fd. Returns false if neither works. A scan up to the current
/// limit is not a fallback: a descriptor opened before that limit was lowered
/// would stay open.
fn close_inherited(keep: [i32; 3]) -> bool {
    let mut sorted = keep;
    sorted.sort_unstable();
    let mut first: libc::c_uint = 3;
    for fd in sorted {
        let Ok(fd) = libc::c_uint::try_from(fd) else {
            continue;
        };
        if fd < first {
            continue;
        }
        if fd > first && !close_range(first, fd - 1) {
            return close_listed(keep);
        }
        first = fd + 1;
    }
    close_range(first, libc::c_uint::MAX) || close_listed(keep)
}

fn close_range(first: libc::c_uint, last: libc::c_uint) -> bool {
    let flags: libc::c_uint = 0;
    // SAFETY: close_range takes no pointers and closes only this range.
    unsafe { libc::syscall(libc::SYS_close_range, first, last, flags) == 0 }
}

fn close_listed(keep: [i32; 3]) -> bool {
    // SAFETY: the path is a literal; the descriptor is closed below.
    let dir = unsafe {
        libc::open(
            c"/proc/self/fd".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if dir < 0 {
        return false;
    }
    // Entries are positioned by descriptor number, so closing ones already
    // listed does not skip later ones.
    let listed = scan_numbers(dir, |fd| {
        if fd > 2 && fd != dir && !keep.contains(&fd) {
            // SAFETY: fd is open in this single-threaded child and is not
            // one this supervisor keeps.
            unsafe {
                libc::close(fd);
            }
        }
    });
    // SAFETY: dir was opened above.
    unsafe {
        libc::close(dir);
    }
    listed
}

/// Calls `each` for every numeric entry of an open directory. Returns false
/// if reading the directory failed.
fn scan_numbers(dir: i32, mut each: impl FnMut(i32)) -> bool {
    let mut bytes = [0u8; 4096];
    loop {
        // SAFETY: bytes is a real buffer of the length passed.
        let n =
            unsafe { libc::syscall(libc::SYS_getdents64, dir, bytes.as_mut_ptr(), bytes.len()) };
        if n == 0 {
            return true;
        }
        if n < 0 {
            return false;
        }
        let mut offset = 0usize;
        let end = n as usize;
        while offset + 19 < end {
            let reclen = u16::from_ne_bytes([bytes[offset + 16], bytes[offset + 17]]) as usize;
            if reclen < 20 || offset + reclen > end {
                break;
            }
            let name_at = offset + 19;
            let mut name_end = name_at;
            while name_end < offset + reclen && bytes[name_end] != 0 {
                name_end += 1;
            }
            if let Some(number) = parse_pid(&bytes[name_at..name_end]) {
                each(number);
            }
            offset += reclen;
        }
    }
}

fn install_stop_handler() -> bool {
    unsafe {
        let mut ignored: libc::sigaction = std::mem::zeroed();
        ignored.sa_sigaction = libc::SIG_IGN;
        libc::sigemptyset(&mut ignored.sa_mask);
        if libc::sigaction(libc::SIGPIPE, &ignored, std::ptr::null_mut()) != 0 {
            return false;
        }
        let mut children: libc::sigaction = std::mem::zeroed();
        children.sa_sigaction = libc::SIG_DFL;
        libc::sigemptyset(&mut children.sa_mask);
        if libc::sigaction(libc::SIGCHLD, &children, std::ptr::null_mut()) != 0 {
            return false;
        }
        let mut stop: libc::sigaction = std::mem::zeroed();
        stop.sa_sigaction = on_stop as *const () as usize;
        libc::sigemptyset(&mut stop.sa_mask);
        libc::sigaction(libc::SIGTERM, &stop, std::ptr::null_mut()) == 0
    }
}

fn read_command(mem_fd: i32, buf: &mut [u8]) -> Option<usize> {
    unsafe {
        if libc::lseek(mem_fd, 0, libc::SEEK_SET) < 0 {
            return None;
        }
        let mut filled = 0usize;
        let limit = buf.len() - 1;
        while filled < limit {
            let n = libc::read(
                mem_fd,
                buf[filled..limit].as_mut_ptr().cast(),
                limit - filled,
            );
            if n == 0 {
                break;
            }
            if n < 0 {
                if io_errno() == libc::EINTR {
                    continue;
                }
                return None;
            }
            filled += n as usize;
        }
        let mut extra = [0u8; 1];
        loop {
            let n = libc::read(mem_fd, extra.as_mut_ptr().cast(), 1);
            if n == 0 {
                break;
            }
            if n < 0 && io_errno() == libc::EINTR {
                continue;
            }
            return None;
        }
        buf[filled] = 0;
        Some(filled)
    }
}

fn exec_shell(command: *const u8, _length: usize) -> ! {
    unsafe {
        let program = b"/bin/sh\0";
        let flag = b"-c\0";
        let argv = [
            program.as_ptr().cast::<libc::c_char>(),
            flag.as_ptr().cast::<libc::c_char>(),
            command.cast::<libc::c_char>(),
            std::ptr::null(),
        ];
        libc::execve(
            program.as_ptr().cast(),
            argv.as_ptr(),
            libc::environ as *const *const libc::c_char,
        );
        libc::_exit(127);
    }
}

/// How a child ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Exit {
    Code(i32),
    Signal(i32),
    Other,
}

/// One wait result for a child of the supervisor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wait {
    /// This child has exited.
    Exited(libc::pid_t, Exit),
    /// No child has exited yet.
    Running,
    /// The call failed with this errno.
    Failed(i32),
}

/// The process calls the supervisor makes once the shell is forked. `Host`
/// issues them; the tests run the same cleanup on a model of the kernel that
/// records every group signal.
trait Ops {
    /// SIGTERM arrived or the parent closed the control pipe.
    fn stop_requested(&mut self) -> bool;
    /// `pidfd_open(pid, 0)`: a descriptor that keeps naming this process and
    /// the group it leads after the PID is reused, or -1.
    fn open_pidfd(&mut self, pid: libc::pid_t) -> i32;
    /// `waitid(P_PID, pid, WEXITED | WNOHANG | WNOWAIT)`: the child's exit,
    /// leaving it unreaped.
    fn peek_exit(&mut self, pid: libc::pid_t) -> Wait;
    /// `waitpid(-1, WNOHANG)`: reaps one child.
    fn reap_child(&mut self) -> Wait;
    /// `pidfd_send_signal(pidfd, SIGKILL, NULL, PIDFD_SIGNAL_PROCESS_GROUP)`:
    /// 0, or the errno.
    fn kill_group_by_pidfd(&mut self, pidfd: i32) -> i32;
    /// `kill(-pgid, SIGKILL)`.
    fn kill_group(&mut self, pgid: libc::pid_t);
    /// SIGKILL through a pidfd to each direct child that is still the same
    /// process. Returns how many direct children are left, zombies included.
    fn kill_direct_children(&mut self) -> usize;
    /// One status record to the parent.
    fn report(&mut self, kind: u8, code: i32);
    /// The pause between cleanup passes.
    fn pause(&mut self);
    /// Monotonic milliseconds.
    fn now_ms(&mut self) -> u64;
}

struct Host {
    status: i32,
    control: i32,
}

impl Ops for Host {
    fn stop_requested(&mut self) -> bool {
        STOP_FLAG.load(Ordering::Relaxed) != 0 || control_closed(self.control)
    }

    fn open_pidfd(&mut self, pid: libc::pid_t) -> i32 {
        // SAFETY: pidfd_open takes no pointers. The result is a new
        // close-on-exec descriptor or -1; _exit closes it.
        unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) as i32 }
    }

    fn peek_exit(&mut self, pid: libc::pid_t) -> Wait {
        // SAFETY: zero is a valid siginfo_t, and waitid writes only into it.
        // With WNOHANG and no exited child it leaves si_pid at zero.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if rc < 0 {
            return Wait::Failed(io_errno());
        }
        // SAFETY: waitid filled the SIGCHLD fields of info.
        let (child, status) = unsafe { (info.si_pid(), info.si_status()) };
        if child == 0 {
            return Wait::Running;
        }
        let exit = match info.si_code {
            libc::CLD_EXITED => Exit::Code(status),
            libc::CLD_KILLED | libc::CLD_DUMPED => Exit::Signal(status),
            _ => Exit::Other,
        };
        Wait::Exited(child, exit)
    }

    fn reap_child(&mut self) -> Wait {
        let mut status = 0;
        // SAFETY: status is a real int for waitpid to fill.
        let waited = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
        if waited > 0 {
            Wait::Exited(waited, exit_of(status))
        } else if waited == 0 {
            Wait::Running
        } else {
            Wait::Failed(io_errno())
        }
    }

    fn kill_group_by_pidfd(&mut self, pidfd: i32) -> i32 {
        // SAFETY: pidfd is open and the siginfo pointer is null.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                pidfd,
                libc::SIGKILL,
                std::ptr::null::<libc::siginfo_t>(),
                PIDFD_SIGNAL_PROCESS_GROUP,
            )
        };
        if rc == 0 {
            0
        } else {
            io_errno()
        }
    }

    fn kill_group(&mut self, pgid: libc::pid_t) {
        // SAFETY: kill takes no pointers.
        unsafe {
            libc::kill(-pgid, libc::SIGKILL);
        }
    }

    fn kill_direct_children(&mut self) -> usize {
        kill_direct_children()
    }

    fn report(&mut self, kind: u8, code: i32) {
        write_kind(self.status, kind, code);
    }

    fn pause(&mut self) {
        let pause = libc::timespec {
            tv_sec: 0,
            tv_nsec: 2_000_000,
        };
        // SAFETY: pause is a real timespec; the remainder is not needed.
        unsafe {
            libc::nanosleep(&pause, std::ptr::null_mut());
        }
    }

    fn now_ms(&mut self) -> u64 {
        mono_ms()
    }
}

/// The shell, which leads the owned process group. Its PID is the group ID.
struct Leader {
    pid: libc::pid_t,
    /// Opened while the shell was an unreaped child, so it names this shell;
    /// -1 without pidfd support.
    pidfd: i32,
    /// Set once this supervisor reaps the shell or can no longer wait for it.
    /// Until then the shell, alive or a zombie, keeps its PID, and so the
    /// group ID, allocated: no other process group can carry that number.
    reaped: bool,
    reported: bool,
}

/// Waits for a stop request, reporting the shell's exit as soon as it is
/// seen without reaping it, then stops and reaps the tree.
fn contain<O: Ops>(ops: &mut O, shell: libc::pid_t) {
    let mut leader = Leader {
        pid: shell,
        pidfd: ops.open_pidfd(shell),
        reaped: false,
        reported: false,
    };
    while !ops.stop_requested() {
        if !leader.reported {
            observe_exit(ops, &mut leader);
        }
    }
    reap_tree(ops, &mut leader);
}

fn observe_exit<O: Ops>(ops: &mut O, leader: &mut Leader) {
    match ops.peek_exit(leader.pid) {
        Wait::Exited(_, exit) => {
            report_exit(ops, exit);
            leader.reported = true;
        }
        Wait::Failed(libc::ECHILD) => {
            // Not waitable any more: nothing proves the group is still ours.
            leader.reaped = true;
            ops.report(2, 0);
            leader.reported = true;
        }
        Wait::Running | Wait::Failed(_) => {}
    }
}

/// Sends the one group signal. Only the shell's own group can receive it.
fn stop_group<O: Ops>(ops: &mut O, leader: &Leader) {
    // The pidfd names the shell's own group even after a reap. 0 means sent,
    // ESRCH that this group is already empty. EINVAL means Linux before 6.9,
    // which has no PIDFD_SIGNAL_PROCESS_GROUP.
    if leader.pidfd >= 0 && matches!(ops.kill_group_by_pidfd(leader.pidfd), 0 | libc::ESRCH) {
        return;
    }
    if !leader.reaped {
        ops.kill_group(leader.pid);
    }
}

fn control_closed(control_fd: i32) -> bool {
    unsafe {
        let mut poll_fd = libc::pollfd {
            fd: control_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let ready = libc::poll(&mut poll_fd, 1, 20);
        if ready < 0 {
            return io_errno() != libc::EINTR;
        }
        if ready == 0 {
            return false;
        }
        let events = poll_fd.revents;
        events & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL | libc::POLLIN) != 0
    }
}

fn reap_tree<O: Ops>(ops: &mut O, leader: &mut Leader) {
    // Nothing has reaped the shell before this point, so its group ID still
    // names the owned group.
    stop_group(ops, leader);
    let deadline = ops.now_ms().saturating_add(250);
    let mut empty_passes = 0u8;
    while empty_passes < 3 && ops.now_ms() < deadline {
        if !leader.reported {
            observe_exit(ops, leader);
        }
        let live = ops.kill_direct_children();
        reap_children(ops, leader);
        if live == 0 {
            empty_passes = empty_passes.saturating_add(1);
        } else {
            empty_passes = 0;
        }
        ops.pause();
    }
    if !leader.reported {
        observe_exit(ops, leader);
    }
    reap_children(ops, leader);
}

fn kill_direct_children() -> usize {
    unsafe {
        let mut path = [0u8; 64];
        if !children_path(libc::getpid(), &mut path) {
            return 0;
        }
        let fd = libc::open(path.as_ptr().cast(), libc::O_RDONLY | libc::O_CLOEXEC);
        if fd < 0 {
            return kill_by_scan();
        }
        let mut bytes = [0u8; 4096];
        let mut filled = 0usize;
        loop {
            if filled == bytes.len() {
                break;
            }
            let n = libc::read(
                fd,
                bytes[filled..].as_mut_ptr().cast(),
                bytes.len() - filled,
            );
            if n == 0 {
                break;
            }
            if n < 0 {
                if io_errno() == libc::EINTR {
                    continue;
                }
                libc::close(fd);
                return kill_by_scan();
            }
            filled += n as usize;
        }
        libc::close(fd);
        if filled == bytes.len() {
            while filled > 0 && bytes[filled - 1].is_ascii_digit() {
                filled -= 1;
            }
        }
        let mut pids = [0 as libc::pid_t; 128];
        let count = parse_pids(&bytes[..filled], &mut pids);
        let root = libc::getpid();
        let mut live = 0usize;
        let mut index = 0usize;
        while index < count {
            if kill_if_direct_child(pids[index], root) {
                live += 1;
            }
            index += 1;
        }
        live
    }
}

fn kill_by_scan() -> usize {
    unsafe {
        let root = libc::getpid();
        let dir = libc::open(
            c"/proc".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        );
        if dir < 0 {
            return 0;
        }
        let mut live = 0usize;
        scan_numbers(dir, |pid| {
            if kill_if_direct_child(pid, root) {
                live += 1;
            }
        });
        libc::close(dir);
        live
    }
}

fn kill_if_direct_child(pid: libc::pid_t, root: libc::pid_t) -> bool {
    unsafe {
        let Some(before) = process_identity(pid) else {
            return false;
        };
        if before.ppid != root {
            return false;
        }
        // A zombie is still our child. Counting it keeps cleanup going until
        // it is reaped, without signalling a process that has already exited.
        if before.state == b'Z' {
            return true;
        }
        let fd = libc::syscall(libc::SYS_pidfd_open, pid, 0) as i32;
        if fd < 0 {
            return true;
        }
        let same = process_identity(pid)
            .is_some_and(|seen| seen.ppid == root && seen.start == before.start);
        if !same {
            libc::close(fd);
            return false;
        }
        libc::syscall(libc::SYS_pidfd_send_signal, fd, libc::SIGKILL, 0, 0);
        libc::close(fd);
        true
    }
}

struct Identity {
    ppid: libc::pid_t,
    start: u64,
    state: u8,
}

fn process_identity(pid: libc::pid_t) -> Option<Identity> {
    unsafe {
        let mut path = [0u8; 32];
        if !stat_path(pid, &mut path) {
            return None;
        }
        let fd = libc::open(path.as_ptr().cast(), libc::O_RDONLY | libc::O_CLOEXEC);
        if fd < 0 {
            return None;
        }
        let mut bytes = [0u8; 512];
        let mut filled = 0usize;
        loop {
            if filled == bytes.len() {
                libc::close(fd);
                return None;
            }
            let n = libc::read(
                fd,
                bytes[filled..].as_mut_ptr().cast(),
                bytes.len() - filled,
            );
            if n == 0 {
                break;
            }
            if n < 0 {
                if io_errno() == libc::EINTR {
                    continue;
                }
                libc::close(fd);
                return None;
            }
            filled += n as usize;
        }
        libc::close(fd);
        stat_identity(&bytes[..filled])
    }
}

fn stat_identity(bytes: &[u8]) -> Option<Identity> {
    let end = bytes.iter().rposition(|byte| *byte == b')')?;
    let rest = bytes.get(end + 1..)?;
    let state = token(rest, 0)?;
    let ppid = token(rest, 1)?;
    let start = token(rest, 19)?;
    if state.len() != 1 {
        return None;
    }
    Some(Identity {
        ppid: parse_pid(ppid)?,
        start: parse_u64(start)?,
        state: state[0],
    })
}

fn token(bytes: &[u8], index: usize) -> Option<&[u8]> {
    let mut cursor = 0usize;
    let mut seen = 0usize;
    while cursor < bytes.len() {
        while cursor < bytes.len() && bytes[cursor] == b' ' {
            cursor += 1;
        }
        if cursor >= bytes.len() || bytes[cursor] == b'\n' {
            break;
        }
        let start = cursor;
        while cursor < bytes.len() && bytes[cursor] != b' ' && bytes[cursor] != b'\n' {
            cursor += 1;
        }
        if seen == index {
            return Some(&bytes[start..cursor]);
        }
        seen += 1;
    }
    None
}

fn parse_pid(bytes: &[u8]) -> Option<libc::pid_t> {
    if bytes.is_empty() || bytes.len() > 10 {
        return None;
    }
    let mut value: i64 = 0;
    for &byte in bytes {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add((byte - b'0') as i64)?;
    }
    libc::pid_t::try_from(value).ok()
}

fn parse_u64(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    let mut value: u64 = 0;
    for &byte in bytes {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add((byte - b'0') as u64)?;
    }
    Some(value)
}

fn parse_pids(bytes: &[u8], out: &mut [libc::pid_t]) -> usize {
    let mut count = 0usize;
    let mut cursor = 0usize;
    while cursor < bytes.len() && count < out.len() {
        while cursor < bytes.len() && (bytes[cursor] == b' ' || bytes[cursor] == b'\n') {
            cursor += 1;
        }
        let start = cursor;
        while cursor < bytes.len() && bytes[cursor].is_ascii_digit() {
            cursor += 1;
        }
        if start == cursor {
            break;
        }
        if let Some(pid) = parse_pid(&bytes[start..cursor]) {
            out[count] = pid;
            count += 1;
        }
    }
    count
}

fn reap_children<O: Ops>(ops: &mut O, leader: &mut Leader) {
    while let Wait::Exited(pid, exit) = ops.reap_child() {
        if pid == leader.pid {
            leader.reaped = true;
            if !leader.reported {
                report_exit(ops, exit);
                leader.reported = true;
            }
        }
    }
}

fn children_path(pid: libc::pid_t, dest: &mut [u8; 64]) -> bool {
    write_path(dest, b"/proc/", pid, b"/task/", pid, b"/children")
}

fn stat_path(pid: libc::pid_t, dest: &mut [u8; 32]) -> bool {
    let mut wide = [0u8; 64];
    if !write_path(&mut wide, b"/proc/", pid, b"/stat", 0, b"") {
        return false;
    }
    let end = wide
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(wide.len());
    if end + 1 > dest.len() {
        return false;
    }
    dest[..end + 1].copy_from_slice(&wide[..end + 1]);
    true
}

fn write_path(
    dest: &mut [u8],
    prefix: &[u8],
    first: libc::pid_t,
    middle: &[u8],
    second: libc::pid_t,
    suffix: &[u8],
) -> bool {
    let mut cursor = 0usize;
    if !copy_bytes(dest, &mut cursor, prefix) {
        return false;
    }
    if !copy_pid(dest, &mut cursor, first) {
        return false;
    }
    if !copy_bytes(dest, &mut cursor, middle) {
        return false;
    }
    if second != 0 && !copy_pid(dest, &mut cursor, second) {
        return false;
    }
    if !copy_bytes(dest, &mut cursor, suffix) || cursor >= dest.len() {
        return false;
    }
    dest[cursor] = 0;
    true
}

fn copy_bytes(dest: &mut [u8], cursor: &mut usize, bytes: &[u8]) -> bool {
    let end = cursor.saturating_add(bytes.len());
    if end > dest.len() {
        return false;
    }
    dest[*cursor..end].copy_from_slice(bytes);
    *cursor = end;
    true
}

fn copy_pid(dest: &mut [u8], cursor: &mut usize, pid: libc::pid_t) -> bool {
    if pid <= 0 {
        return false;
    }
    let mut digits = [0u8; 16];
    let mut value = pid as u32;
    let mut count = 0usize;
    while value > 0 && count < digits.len() {
        digits[count] = b'0' + (value % 10) as u8;
        value /= 10;
        count += 1;
    }
    if count == 0 || cursor.saturating_add(count) > dest.len() {
        return false;
    }
    while count > 0 {
        count -= 1;
        dest[*cursor] = digits[count];
        *cursor += 1;
    }
    true
}

fn exit_of(status: i32) -> Exit {
    if libc::WIFEXITED(status) {
        Exit::Code(libc::WEXITSTATUS(status))
    } else if libc::WIFSIGNALED(status) {
        Exit::Signal(libc::WTERMSIG(status))
    } else {
        Exit::Other
    }
}

fn report_exit<O: Ops>(ops: &mut O, exit: Exit) {
    match exit {
        Exit::Code(code) => ops.report(0, code),
        Exit::Signal(signal) => ops.report(1, signal),
        Exit::Other => ops.report(2, 0),
    }
}

fn write_kind(fd: i32, kind: u8, code: i32) {
    unsafe {
        let mut buf = [0u8; 5];
        buf[0] = kind;
        buf[1..5].copy_from_slice(&code.to_le_bytes());
        let mut offset = 0usize;
        while offset < buf.len() {
            let n = libc::write(fd, buf[offset..].as_ptr().cast(), buf.len() - offset);
            if n < 0 {
                if io_errno() == libc::EINTR {
                    continue;
                }
                break;
            }
            if n == 0 {
                break;
            }
            offset += n as usize;
        }
    }
}

fn io_errno() -> i32 {
    // SAFETY: errno location is thread-local and does not allocate. This is
    // the child path, where constructing an io::Error is not allowed.
    unsafe { *libc::__errno_location() }
}

fn mono_ms() -> u64 {
    let mut now: libc::timespec = unsafe { std::mem::zeroed() };
    // SAFETY: now is a real timespec. A failed clock still ends the budget.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) } != 0 {
        return u64::MAX;
    }
    (now.tv_sec as u64).saturating_mul(1000) + (now.tv_nsec as u64) / 1_000_000
}

#[cfg(test)]
mod tests {
    use super::{contain, stat_identity, Exit, Ops, Wait};

    const SHELL: libc::pid_t = 4242;
    const MEMBER: libc::pid_t = 4243;
    const PIDFD: i32 = 7;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum ShellState {
        Running,
        Exited(Exit),
        Reaped,
    }

    /// What the kernel offers for pidfds.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Pidfds {
        /// Before Linux 5.3: no pidfd_open.
        Absent,
        /// Linux 5.3 to 6.8: pidfd_send_signal refuses PIDFD_SIGNAL_PROCESS_GROUP.
        ProcessOnly,
        /// Linux 6.9 and later.
        GroupSignal,
        /// pidfd_open works, but pidfd_send_signal fails with this errno, for
        /// example EPERM or ENOSYS from a seccomp filter.
        GroupRefused(i32),
    }

    const KERNELS: [Pidfds; 5] = [
        Pidfds::Absent,
        Pidfds::ProcessOnly,
        Pidfds::GroupSignal,
        Pidfds::GroupRefused(libc::EPERM),
        Pidfds::GroupRefused(libc::ENOSYS),
    ];

    /// The kernel state the supervisor touches after it forks the shell. The
    /// shell leads its own group. Other members of that group become direct
    /// children of the supervisor once the shell has exited. Linux frees the
    /// group number once the leader is reaped and no member, live or zombie,
    /// is left; here a foreign process group takes the number at that moment.
    /// A pidfd keeps naming the original group, so it never reaches that
    /// foreign group.
    struct Kernel {
        pidfds: Pidfds,
        /// Something else reaps the shell right after its pidfd is opened, so
        /// waiting for it fails with ECHILD.
        lost_after_open: bool,
        shell: ShellState,
        members: usize,
        zombies: usize,
        stop_after: usize,
        stop_checks: usize,
        clock: u64,
        number_reused: bool,
        own_group_kills: usize,
        pidfd_group_kills: usize,
        foreign_group_kills: usize,
        kills_after_leader_reaped: usize,
        reports: Vec<(u8, i32)>,
    }

    impl Kernel {
        fn new(pidfds: Pidfds, shell: ShellState, members: usize, stop_after: usize) -> Self {
            Self {
                pidfds,
                lost_after_open: false,
                shell,
                members,
                zombies: 0,
                stop_after,
                stop_checks: 0,
                clock: 0,
                number_reused: false,
                own_group_kills: 0,
                pidfd_group_kills: 0,
                foreign_group_kills: 0,
                kills_after_leader_reaped: 0,
                reports: Vec::new(),
            }
        }

        fn group_in_use(&self) -> bool {
            self.shell != ShellState::Reaped || self.members + self.zombies > 0
        }

        fn release_number(&mut self) {
            if !self.group_in_use() {
                self.number_reused = true;
            }
        }

        fn reap_leader(&mut self) -> Option<Exit> {
            let ShellState::Exited(exit) = self.shell else {
                return None;
            };
            self.shell = ShellState::Reaped;
            self.release_number();
            Some(exit)
        }

        fn kill_own_group(&mut self) {
            self.own_group_kills += 1;
            if self.shell == ShellState::Running {
                self.shell = ShellState::Exited(Exit::Signal(libc::SIGKILL));
            }
            self.zombies += self.members;
            self.members = 0;
        }
    }

    impl Ops for Kernel {
        fn stop_requested(&mut self) -> bool {
            self.stop_checks += 1;
            self.stop_checks > self.stop_after
        }

        fn open_pidfd(&mut self, pid: libc::pid_t) -> i32 {
            assert_eq!(pid, SHELL);
            assert_ne!(
                self.shell,
                ShellState::Reaped,
                "a pidfd opened after the reap could name another process"
            );
            if self.lost_after_open {
                self.shell = ShellState::Reaped;
                self.release_number();
            }
            if self.pidfds == Pidfds::Absent {
                -1
            } else {
                PIDFD
            }
        }

        fn peek_exit(&mut self, pid: libc::pid_t) -> Wait {
            assert_eq!(pid, SHELL);
            match self.shell {
                ShellState::Running => Wait::Running,
                ShellState::Exited(exit) => Wait::Exited(SHELL, exit),
                ShellState::Reaped => Wait::Failed(libc::ECHILD),
            }
        }

        fn reap_child(&mut self) -> Wait {
            if let Some(exit) = self.reap_leader() {
                return Wait::Exited(SHELL, exit);
            }
            // Members are the supervisor's children only after the shell exits.
            if self.shell != ShellState::Running && self.zombies > 0 {
                self.zombies -= 1;
                self.release_number();
                return Wait::Exited(MEMBER, Exit::Signal(libc::SIGKILL));
            }
            if self.group_in_use() {
                Wait::Running
            } else {
                Wait::Failed(libc::ECHILD)
            }
        }

        fn kill_group_by_pidfd(&mut self, pidfd: i32) -> i32 {
            assert_eq!(pidfd, PIDFD);
            match self.pidfds {
                Pidfds::GroupSignal => {}
                Pidfds::GroupRefused(errno) => return errno,
                Pidfds::Absent | Pidfds::ProcessOnly => return libc::EINVAL,
            }
            if !self.group_in_use() {
                return libc::ESRCH;
            }
            self.pidfd_group_kills += 1;
            self.kill_own_group();
            0
        }

        fn kill_group(&mut self, pgid: libc::pid_t) {
            assert_eq!(pgid, SHELL);
            if self.shell == ShellState::Reaped {
                self.kills_after_leader_reaped += 1;
            }
            if self.number_reused {
                self.foreign_group_kills += 1;
            } else if self.group_in_use() {
                self.kill_own_group();
            }
        }

        fn kill_direct_children(&mut self) -> usize {
            match self.shell {
                // Other members are still the running shell's children.
                ShellState::Running => {
                    self.shell = ShellState::Exited(Exit::Signal(libc::SIGKILL));
                    1
                }
                ShellState::Exited(_) | ShellState::Reaped => {
                    self.zombies += self.members;
                    self.members = 0;
                    usize::from(self.shell != ShellState::Reaped) + self.zombies
                }
            }
        }

        fn report(&mut self, kind: u8, code: i32) {
            self.reports.push((kind, code));
        }

        fn pause(&mut self) {
            self.clock += 2;
        }

        fn now_ms(&mut self) -> u64 {
            self.clock
        }
    }

    fn contain_and_check(kernel: &mut Kernel) {
        let pidfds = kernel.pidfds;
        contain(kernel, SHELL);
        assert_eq!(
            kernel.foreign_group_kills, 0,
            "{pidfds:?}: kill(-{SHELL}) reached a foreign group that took the shell's freed PGID"
        );
        assert_eq!(
            kernel.kills_after_leader_reaped, 0,
            "{pidfds:?}: kill(-{SHELL}) was sent after the shell was reaped, when nothing proves the group is still ours"
        );
        assert_eq!(
            kernel.shell,
            ShellState::Reaped,
            "{pidfds:?}: cleanup must reap the shell"
        );
        assert_eq!(
            kernel.members + kernel.zombies,
            0,
            "{pidfds:?}: cleanup must stop and reap every member"
        );
        // From Linux 6.9 every group signal goes through the pidfd; before
        // that none can.
        let by_pidfd = if pidfds == Pidfds::GroupSignal {
            kernel.own_group_kills
        } else {
            0
        };
        assert_eq!(kernel.pidfd_group_kills, by_pidfd, "{pidfds:?}");
    }

    // The shell has exited and its group is otherwise empty. Reaping it frees
    // the group number, so no group signal may follow by number.
    #[test]
    fn exited_shell_alone_in_its_group_gets_no_group_signal_once_reaped() {
        for pidfds in KERNELS {
            let mut kernel = Kernel::new(pidfds, ShellState::Exited(Exit::Code(0)), 0, 3);
            contain_and_check(&mut kernel);
            assert_eq!(kernel.reports, [(0, 0)], "{pidfds:?}");
        }
    }

    // A background member keeps the group alive after the shell exits. It
    // must still be stopped without a group signal sent after the reap.
    #[test]
    fn exited_shell_with_a_live_member_is_signalled_only_while_unreaped() {
        for pidfds in KERNELS {
            let mut kernel = Kernel::new(pidfds, ShellState::Exited(Exit::Code(3)), 1, 3);
            contain_and_check(&mut kernel);
            assert_eq!(kernel.own_group_kills, 1, "{pidfds:?}");
            assert_eq!(kernel.reports, [(0, 3)], "{pidfds:?}");
        }
    }

    #[test]
    fn running_shell_group_is_signalled_once() {
        for pidfds in KERNELS {
            let mut kernel = Kernel::new(pidfds, ShellState::Running, 1, 3);
            contain_and_check(&mut kernel);
            assert_eq!(kernel.own_group_kills, 1, "{pidfds:?}");
            assert_eq!(kernel.reports, [(1, libc::SIGKILL)], "{pidfds:?}");
        }
    }

    // If waiting for the shell fails with ECHILD, nothing proves its group is
    // still ours: no kill(-pgid) may follow, and a pidfd finds the group empty.
    #[test]
    fn shell_lost_to_another_reaper_gets_no_group_signal() {
        for pidfds in KERNELS {
            let mut kernel = Kernel::new(pidfds, ShellState::Running, 0, 3);
            kernel.lost_after_open = true;
            contain_and_check(&mut kernel);
            assert_eq!(kernel.own_group_kills, 0, "{pidfds:?}");
            assert_eq!(kernel.reports, [(2, 0)], "{pidfds:?}");
        }
    }

    #[test]
    fn stat_line_exposes_ppid_and_starttime() {
        let line = b"3798828 (cat) R 3798825 3798825 3798825 0 -1 4194304 110 0 0 0 0 0 0 0 20 0 1 0 32551399 1";
        let identity = stat_identity(line).expect("stat");
        assert_eq!(identity.ppid, 3798825);
        assert_eq!(identity.start, 32551399);
        assert_eq!(identity.state, b'R');
        let nested = b"9 (a) b) S 8 9 9 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 42 1";
        let identity = stat_identity(nested).expect("nested comm");
        assert_eq!(identity.ppid, 8);
        assert_eq!(identity.start, 42);
        assert_eq!(identity.state, b'S');
    }
}
