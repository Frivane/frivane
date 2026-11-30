use super::run_live_command;
use std::{
    io::Write,
    path::Path,
    thread,
    time::{Duration, Instant},
};

const FIXTURE_TEST: &str = "adversarial_runner::execution::tests::subprocess_fixture";

fn quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn fixture_command(mode: &str) -> String {
    let executable = std::env::current_exe().expect("test executable");
    format!(
        "AEGIS_PIPE_FIXTURE={} {} --exact {} --ignored --nocapture",
        quote(mode),
        quote(executable.to_str().expect("UTF-8 test executable")),
        quote(FIXTURE_TEST),
    )
}

// This is a real harmless subprocess of this test binary. Descendants terminate
// naturally after 1.4 s even when the baseline runner does not own their group.
#[test]
#[ignore = "invoked only as an isolated subprocess fixture"]
fn subprocess_fixture() {
    match std::env::var("AEGIS_PIPE_FIXTURE").as_deref() {
        Ok("bulk") => {
            let block = [b'O'; 8192];
            let mut stdout = std::io::stdout().lock();
            for _ in 0..1024 {
                stdout.write_all(&block).unwrap();
            }
            stdout.flush().unwrap();
            let block = [b'E'; 8192];
            let mut stderr = std::io::stderr().lock();
            for _ in 0..1024 {
                stderr.write_all(&block).unwrap();
            }
            stderr.flush().unwrap();
        }
        Ok("hold") => {
            std::fs::write("descendant-started", b"started").unwrap();
            thread::sleep(Duration::from_millis(450));
            std::fs::write("descendant-survived", b"survived").unwrap();
            thread::sleep(Duration::from_millis(950));
        }
        Ok("continuous") => {
            let until = Instant::now() + Duration::from_millis(1400);
            let block = [b'C'; 8192];
            let mut stdout = std::io::stdout().lock();
            while Instant::now() < until {
                if stdout.write_all(&block).is_err() {
                    break;
                }
            }
        }
        Ok("chain") => chain_fixture(),
        Ok("member") => {
            std::fs::write("member.pid", std::process::id().to_string()).unwrap();
            let until = Instant::now() + Duration::from_secs(30);
            while Instant::now() < until {
                thread::sleep(Duration::from_millis(50));
            }
        }
        _ => panic!("fixture requires an explicit harmless mode"),
    }
}

// One link of a chain of fixture processes, each in its own process group.
// The last link (depth 0) writes chain.pid and starts a member that joins the
// group named by AEGIS_CHAIN_GROUP again. Every link waits for its child, so
// the chain ends by itself once the member's 30 s sleep is over.
fn chain_fixture() {
    use std::os::unix::process::CommandExt;
    let depth: u32 = std::env::var("AEGIS_CHAIN_DEPTH")
        .expect("chain depth")
        .parse()
        .expect("chain depth");
    let group: i32 = std::env::var("AEGIS_CHAIN_GROUP")
        .expect("chain group")
        .parse()
        .expect("chain group");
    let mut next = std::process::Command::new(std::env::current_exe().expect("fixture executable"));
    next.args(["--exact", FIXTURE_TEST, "--ignored", "--nocapture"])
        .stdin(std::process::Stdio::null());
    if depth == 0 {
        // This parent stays alive and does not wait. With SIGCHLD ignored the
        // member does not linger as its zombie once it is stopped.
        // SAFETY: SIG_IGN for SIGCHLD changes only this fixture process.
        unsafe {
            libc::signal(libc::SIGCHLD, libc::SIG_IGN);
        }
        std::fs::write("chain.pid", std::process::id().to_string()).unwrap();
        let mut member = next
            .env("AEGIS_PIPE_FIXTURE", "member")
            .env("AEGIS_FIXTURE_ROLE", "member")
            .process_group(group)
            .spawn()
            .expect("group member");
        let until = Instant::now() + Duration::from_secs(30);
        while Instant::now() < until {
            thread::sleep(Duration::from_millis(50));
        }
        // Normally already reaped by the kernel because SIGCHLD is ignored.
        let _ = member.wait();
        return;
    }
    next.env("AEGIS_CHAIN_DEPTH", (depth - 1).to_string())
        .process_group(0);
    let mut child = next.spawn().expect("next chain link");
    let _ = child.wait();
}

#[test]
fn output_larger_than_pipe_capacity_completes_and_capture_is_bounded() {
    let root = tempfile::tempdir().unwrap();
    let result = run_live_command(root.path(), &fixture_command("bulk"), 2.0);
    assert!(
        !result.timed_out,
        "finite output must be drained before the deadline"
    );
    assert_eq!(result.returncode, Some(0));
    assert_eq!(result.stdout.len(), 64 * 1024);
    assert_eq!(result.stderr.len(), 64 * 1024);
    assert!(result.stdout.windows(8).any(|bytes| bytes == b"OOOOOOOO"));
    assert!(result.stderr.windows(8).any(|bytes| bytes == b"EEEEEEEE"));
    assert!(String::from_utf8_lossy(&result.stdout).contains("diagnostic output truncated"));
    assert!(String::from_utf8_lossy(&result.stderr).contains("diagnostic output truncated"));
}

fn check_descendant_lifetime(root: &Path, command: String) {
    let started = Instant::now();
    let result = run_live_command(root, &command, 0.15);
    assert!(
        result.timed_out,
        "the original deadline includes descendant-held pipes"
    );
    assert_eq!(result.returncode, None);
    assert!(
        started.elapsed() < Duration::from_millis(750),
        "cleanup must not wait for descendant EOF indefinitely"
    );
    assert!(
        root.join("descendant-started").is_file(),
        "the real descendant must have started"
    );
    thread::sleep(Duration::from_millis(500));
    assert!(
        !root.join("descendant-survived").exists(),
        "owned descendants must stop at the deadline"
    );
}

#[test]
fn exited_shell_with_descendant_pipe_is_timed_out_and_descendant_stops() {
    let root = tempfile::tempdir().unwrap();
    check_descendant_lifetime(root.path(), format!("{} & exit 0", fixture_command("hold")));
}

#[test]
fn running_shell_timeout_stops_owned_descendant() {
    let root = tempfile::tempdir().unwrap();
    check_descendant_lifetime(root.path(), format!("{} & wait", fixture_command("hold")));
}

#[test]
fn continuously_ready_pipe_cannot_extend_original_deadline() {
    let root = tempfile::tempdir().unwrap();
    let started = Instant::now();
    let result = run_live_command(root.path(), &fixture_command("continuous"), 0.15);
    assert!(result.timed_out);
    assert_eq!(result.returncode, None);
    assert!(started.elapsed() < Duration::from_millis(750));
    assert!(result.stdout.len() <= 64 * 1024);
}

#[test]
fn ordinary_success_and_failure_preserve_outputs_and_exit_codes() {
    let root = tempfile::tempdir().unwrap();
    for code in [0, 7] {
        let command = format!("printf 'ordinary out'; printf 'ordinary err' >&2; exit {code}");
        let result = run_live_command(root.path(), &command, 1.0);
        assert!(!result.timed_out);
        assert_eq!(result.returncode, Some(code));
        assert_eq!(result.stdout, b"ordinary out");
        assert_eq!(result.stderr, b"ordinary err");
    }
}

// A fixture process is recognised by its working directory, which is the
// test's own temporary directory, and by AEGIS_FIXTURE_ROLE=<role> in its
// initial environment. Both survive exec. A marker in the command line does
// not: dash and bash exec the last command of `sh -c 'a; b'`.
#[cfg(target_os = "linux")]
fn fixture_named(pid: i32, root: &Path, role: &str) -> bool {
    let Ok(root) = root.canonicalize() else {
        return false;
    };
    if std::fs::read_link(format!("/proc/{pid}/cwd")).ok() != Some(root) {
        return false;
    }
    let entry = format!("AEGIS_FIXTURE_ROLE={role}");
    std::fs::read(format!("/proc/{pid}/environ")).is_ok_and(|environ| {
        environ
            .split(|byte| *byte == 0)
            .any(|item| item == entry.as_bytes())
    })
}

// A zombie has no working directory link, so it never counts as live.
#[cfg(target_os = "linux")]
fn fixture_is_live(pid: i32, root: &Path, role: &str) -> bool {
    fixture_named(pid, root, role)
        && proc_state_and_parent(pid).is_some_and(|(state, _)| state != "Z")
}

// Stops a fixture process at the end of a test. The PID may already have been
// stopped and reaped, and then reused, so the signal goes through a pidfd and
// only while that pidfd still names this test's fixture.
#[cfg(target_os = "linux")]
struct KillOnDrop(i32, std::path::PathBuf, &'static str);

#[cfg(target_os = "linux")]
impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let (pid, root, role) = (self.0, &self.1, self.2);
        signal_checked(pid, libc::SIGKILL, || fixture_named(pid, root, role));
    }
}

#[cfg(target_os = "linux")]
fn kill_on_drop(pid: i32, root: &Path, role: &'static str) -> KillOnDrop {
    KillOnDrop(pid, root.to_path_buf(), role)
}

// Signals `pid` only if `named` holds while a pidfd for it is open and the
// process is still alive afterwards. A live process keeps its PID, so the
// /proc read inside `named` described that same process.
#[cfg(target_os = "linux")]
fn signal_checked(pid: i32, signal: i32, named: impl FnOnce() -> bool) -> bool {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    // SAFETY: pidfd_open takes no pointers; a new descriptor is wrapped at once.
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) } as i32;
    if raw < 0 {
        return false;
    }
    let pidfd = unsafe { OwnedFd::from_raw_fd(raw) };
    let send = |signal: i32| {
        // SAFETY: pidfd is open and the siginfo pointer is null.
        unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                pidfd.as_raw_fd(),
                signal,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            ) == 0
        }
    };
    named() && send(0) && send(signal)
}

#[cfg(target_os = "linux")]
fn proc_state_and_parent(pid: i32) -> Option<(String, i32)> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, after) = stat.rsplit_once(')')?;
    let mut fields = after.split_whitespace();
    let state = fields.next()?.to_string();
    let parent = fields.next()?.parse().ok()?;
    Some((state, parent))
}

#[cfg(target_os = "linux")]
fn try_read_pid(root: &Path, name: &str) -> Option<i32> {
    std::fs::read_to_string(root.join(name))
        .ok()?
        .trim()
        .parse()
        .ok()
}

// A descendant that calls setsid leaves the owned process group. Cleanup must
// still return inside the 250 ms bound and must stop that descendant. The
// guard below stops the 30 s sleeper if a red run leaves it behind.
#[cfg(target_os = "linux")]
#[test]
fn setsid_descendant_is_stopped_within_the_cleanup_bound() {
    let root = tempfile::tempdir().unwrap();
    // -f forks first: the owned `sh -c` is already a process-group leader, and
    // setsid(2) fails for a group leader. -w keeps that leader in the owned
    // group while the child session leaves it.
    let command = "AEGIS_FIXTURE_ROLE=escaped /usr/bin/setsid -f -w /bin/sh -c 'echo $$ > escaped.pid; echo started > escaped-started; sleep 0.45; echo survived > escaped-survived; sleep 30'";
    let started = Instant::now();
    let result = run_live_command(root.path(), command, 0.15);
    let elapsed = started.elapsed();
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(
        result.timed_out,
        "a setsid descendant holding the pipe must hit the original deadline; stderr={stderr}"
    );
    assert!(
        elapsed < Duration::from_millis(750),
        "cleanup waited {elapsed:?}; the 250 ms bound must not follow the escaped descendant"
    );
    assert!(
        root.path().join("escaped-started").is_file(),
        "the setsid descendant must have started; stderr={stderr}"
    );
    let pid_text = std::fs::read_to_string(root.path().join("escaped.pid"))
        .unwrap_or_else(|err| panic!("escaped pid missing ({err}); stderr={stderr}"));
    let pid: i32 = pid_text.trim().parse().expect("escaped pid");
    let _reap = kill_on_drop(pid, root.path(), "escaped");
    let live = fixture_is_live(pid, root.path(), "escaped");
    assert!(
        !live,
        "setsid descendant pid {pid} was still alive after cleanup; elapsed={elapsed:?}"
    );
    thread::sleep(Duration::from_millis(600));
    assert!(
        !root.path().join("escaped-survived").exists(),
        "a setsid descendant kept running after cleanup; elapsed={elapsed:?}"
    );
    eprintln!("setsid_cleanup_elapsed_ms {}", elapsed.as_millis());
}

// The stop covers only descendants of the live command. A process the test
// itself started must still be able to finish its own sleep.
#[cfg(target_os = "linux")]
#[test]
fn setsid_cleanup_does_not_signal_a_foreign_process() {
    let root = tempfile::tempdir().unwrap();
    let mut foreign = std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg("echo $$ > foreign.pid; echo started > foreign-started; sleep 1.2; echo lived > foreign-lived; sleep 30")
        .env("AEGIS_FIXTURE_ROLE", "foreign")
        .current_dir(root.path())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("foreign process");
    let command = "AEGIS_FIXTURE_ROLE=escaped /usr/bin/setsid -f -w /bin/sh -c 'echo $$ > escaped.pid; echo started > escaped-started; sleep 30'";
    let result = run_live_command(root.path(), command, 0.15);
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(
        result.timed_out,
        "the owned command must still hit its deadline; stderr={stderr}"
    );
    let foreign_pid = read_pid(root.path(), "foreign.pid");
    let escaped_pid = read_pid(root.path(), "escaped.pid");
    let _foreign = kill_on_drop(foreign_pid, root.path(), "foreign");
    let _escaped = kill_on_drop(escaped_pid, root.path(), "escaped");
    assert!(
        fixture_is_live(foreign_pid, root.path(), "foreign"),
        "foreign pid {foreign_pid} was signalled by live-command cleanup"
    );
    assert!(
        !fixture_is_live(escaped_pid, root.path(), "escaped"),
        "escaped pid {escaped_pid} was still alive"
    );
    let lived = root.path().join("foreign-lived");
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && !lived.is_file() {
        thread::sleep(Duration::from_millis(50));
    }
    assert!(
        lived.is_file(),
        "foreign process did not finish its own sleep"
    );
    unsafe {
        libc::kill(foreign_pid, libc::SIGKILL);
    }
    let _ = foreign.wait();
}

#[cfg(target_os = "linux")]
fn read_pid(root: &Path, name: &str) -> i32 {
    let text = std::fs::read_to_string(root.join(name))
        .unwrap_or_else(|err| panic!("{name} missing ({err})"));
    text.trim().parse().expect(name)
}

#[cfg(target_os = "linux")]
enum LeaderSeen {
    // The exited shell stayed a zombie child of the supervisor this long.
    Reserved(Duration),
    // At this time after the start its PID no longer named that child.
    Released(Duration),
    Unclear(String),
}

// Watches the shell from its exit until shortly before cleanup can start.
// Returns once the zombie has held its PID for 300 ms, or as soon as that PID
// stops naming a child of the supervisor.
#[cfg(target_os = "linux")]
fn watch_exited_leader(root: &Path, started: Instant, cleanup_at: Duration) -> LeaderSeen {
    let hold = Duration::from_millis(300);
    let mut ids = None;
    let mut exited_at = None;
    loop {
        let now = started.elapsed();
        if now + Duration::from_millis(100) >= cleanup_at {
            return LeaderSeen::Unclear(format!(
                "no verdict {now:?} after start; ids={ids:?} exited_at={exited_at:?}"
            ));
        }
        if ids.is_none() {
            ids = try_read_pid(root, "supervisor.pid").zip(try_read_pid(root, "leader.pid"));
        }
        if let Some((supervisor, leader)) = ids {
            match proc_state_and_parent(leader) {
                Some((state, parent)) if parent == supervisor => {
                    if state == "Z" {
                        let at = *exited_at.get_or_insert(now);
                        if now - at >= hold {
                            return LeaderSeen::Reserved(now - at);
                        }
                    }
                }
                _ => return LeaderSeen::Released(now),
            }
        }
        thread::sleep(Duration::from_millis(2));
    }
}

// The shell leads its own process group, so its PID is also the group ID that
// cleanup signals. Once the shell is reaped and no member is left, Linux may
// give that number to an unrelated process group. So the exited shell has to
// stay an unreaped child of the supervisor until the group has been signalled.
#[cfg(target_os = "linux")]
#[test]
fn exited_shell_stays_unreaped_until_group_cleanup() {
    let root = tempfile::tempdir().unwrap();
    // Without -w, setsid forks a session leader that keeps the output pipes
    // open while the shell exits at once and leaves its own group empty.
    let command = "echo $PPID > supervisor.pid; echo $$ > leader.pid; AEGIS_FIXTURE_ROLE=escaped /usr/bin/setsid -f /bin/sh -c 'echo $$ > escaped.pid; sleep 30'; exit 0";
    let timeout = Duration::from_millis(1200);
    let dir = root.path().to_path_buf();
    let started = Instant::now();
    let watcher = thread::spawn(move || watch_exited_leader(&dir, started, timeout));
    let result = run_live_command(root.path(), command, timeout.as_secs_f64());
    let elapsed = started.elapsed();
    let seen = watcher.join().expect("watcher thread");
    let _escaped = try_read_pid(root.path(), "escaped.pid")
        .map(|pid| kill_on_drop(pid, root.path(), "escaped"));
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(
        result.timed_out,
        "the setsid descendant must hold the pipes until the deadline; stderr={stderr}"
    );
    match seen {
        LeaderSeen::Reserved(held) => {
            eprintln!("exited_leader_reserved_ms {}", held.as_millis());
        }
        LeaderSeen::Released(at) => panic!(
            "the exited shell stopped being an unreaped child of the supervisor {at:?} after the start, before cleanup signalled its group; elapsed {elapsed:?}"
        ),
        LeaderSeen::Unclear(why) => panic!("no verdict on the exited shell: {why}"),
    }
    assert!(
        elapsed < timeout + Duration::from_millis(750),
        "cleanup took {elapsed:?}"
    );
    let escaped = read_pid(root.path(), "escaped.pid");
    assert!(
        !fixture_is_live(escaped, root.path(), "escaped"),
        "escaped pid {escaped} was still alive"
    );
    let leader = read_pid(root.path(), "leader.pid");
    let supervisor = read_pid(root.path(), "supervisor.pid");
    let reaped_by = Instant::now() + Duration::from_millis(500);
    while proc_state_and_parent(leader).is_some_and(|(_, parent)| parent == supervisor) {
        assert!(
            Instant::now() < reaped_by,
            "cleanup left the shell {leader} unreaped"
        );
        thread::sleep(Duration::from_millis(5));
    }
}

// Puts the soft RLIMIT_NOFILE back when the test ends, panics included.
#[cfg(target_os = "linux")]
struct RestoreSoftNofile(libc::rlimit);

#[cfg(target_os = "linux")]
impl Drop for RestoreSoftNofile {
    fn drop(&mut self) {
        // SAFETY: the saved rlimit was read from this process.
        unsafe {
            libc::setrlimit(libc::RLIMIT_NOFILE, &self.0);
        }
    }
}

// The supervisor never execs, so close-on-exec does not apply to it. A
// descriptor this process holds above 8192 must be closed there before the
// shell starts, whatever RLIMIT_NOFILE allows.
#[cfg(target_os = "linux")]
#[test]
fn supervisor_closes_an_inherited_descriptor_above_8192() {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let root = tempfile::tempdir().unwrap();
    let wanted: libc::rlim_t = 16_384;
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: limit is a real rlimit.
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
        0
    );
    if limit.rlim_max < wanted {
        // Not a pass: without a descriptor above 8192 nothing is checked.
        eprintln!(
            "SKIPPED supervisor_closes_an_inherited_descriptor_above_8192: hard RLIMIT_NOFILE {} is below {wanted}",
            limit.rlim_max
        );
        return;
    }
    let _restore = RestoreSoftNofile(limit);
    if limit.rlim_cur < wanted {
        let raised = libc::rlimit {
            rlim_cur: wanted,
            rlim_max: limit.rlim_max,
        };
        // SAFETY: raised is a real rlimit within the hard limit.
        assert_eq!(
            unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raised) },
            0,
            "raise the soft RLIMIT_NOFILE to {wanted}"
        );
    }
    let marker = root.path().join("high-fd-marker");
    std::fs::write(&marker, b"held").unwrap();
    let file = std::fs::File::open(&marker).unwrap();
    // SAFETY: F_DUPFD_CLOEXEC returns a new descriptor or -1; it is wrapped at once.
    let raw = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 9000) };
    assert!(
        raw >= 9000,
        "F_DUPFD_CLOEXEC above 9000: {}",
        std::io::Error::last_os_error()
    );
    let high = unsafe { OwnedFd::from_raw_fd(raw) };
    drop(file);
    let command = format!(
        "ls /proc/$PPID/fd > /dev/null && echo visible; \
         printf 'supervisor=%s\\n' \"$(readlink /proc/$PPID/fd/{raw})\"; \
         printf 'shell=%s\\n' \"$(readlink /proc/$$/fd/{raw})\"; \
         printf 'supervisor-fds=%s\\n' \"$(ls /proc/$PPID/fd | tr '\\n' ' ')\""
    );
    let result = run_live_command(root.path(), &command, 2.0);
    drop(high);
    let stdout = String::from_utf8_lossy(&result.stdout);
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(!result.timed_out, "stdout={stdout} stderr={stderr}");
    assert_eq!(
        result.returncode,
        Some(0),
        "stdout={stdout} stderr={stderr}"
    );
    assert!(
        stdout.contains("visible"),
        "the shell must be able to list the supervisor's descriptors; stdout={stdout} stderr={stderr}"
    );
    assert!(
        !stdout.contains("high-fd-marker"),
        "descriptor {raw} stayed open across the containment; stdout={stdout}"
    );
}

// PR_SET_PDEATHSIG sends SIGTERM to the supervisor when the runner dies. That
// signal by itself has to start cleanup, without waiting for the deadline.
#[cfg(target_os = "linux")]
#[test]
fn sigterm_to_the_supervisor_starts_cleanup() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().to_path_buf();
    let signaller = thread::spawn(move || {
        let until = Instant::now() + Duration::from_secs(2);
        loop {
            if let Some(pid) = try_read_pid(&dir, "supervisor.pid") {
                // The supervisor is a child of this test process.
                let own = std::process::id() as i32;
                return signal_checked(pid, libc::SIGTERM, || {
                    proc_state_and_parent(pid).is_some_and(|(_, parent)| parent == own)
                });
            }
            if Instant::now() >= until {
                return false;
            }
            thread::sleep(Duration::from_millis(5));
        }
    });
    let started = Instant::now();
    let result = run_live_command(root.path(), "echo $PPID > supervisor.pid; sleep 30", 5.0);
    let elapsed = started.elapsed();
    let delivered = signaller.join().expect("signaller thread");
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(delivered, "SIGTERM was not delivered to the supervisor");
    assert!(
        !result.timed_out,
        "the supervisor ignored SIGTERM until the 5 s deadline; elapsed {elapsed:?}; stderr={stderr}"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "cleanup after SIGTERM took {elapsed:?}"
    );
}

// The supervisor ignores SIGPIPE for itself. An ignored signal stays ignored
// across exec, so the shell has to get the default action back first;
// otherwise a command writing into a closed pipe gets EPIPE and goes on.
#[cfg(target_os = "linux")]
#[test]
fn command_starts_with_default_sigpipe() {
    let root = tempfile::tempdir().unwrap();
    let result = run_live_command(
        root.path(),
        "sed -n 's/^SigIgn:[[:space:]]*//p' /proc/$$/status",
        2.0,
    );
    let stdout = String::from_utf8_lossy(&result.stdout);
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert_eq!(
        result.returncode,
        Some(0),
        "stdout={stdout} stderr={stderr}"
    );
    let ignored = u64::from_str_radix(stdout.trim(), 16)
        .unwrap_or_else(|err| panic!("SigIgn mask {stdout:?}: {err}"));
    let sigpipe = 1u64 << (libc::SIGPIPE - 1);
    assert_eq!(
        ignored & sigpipe,
        0,
        "the command started with SIGPIPE ignored; SigIgn={ignored:#x}"
    );
}

// Which group-signal path the supervisor takes on this kernel. Signal 0 with
// PIDFD_SIGNAL_PROCESS_GROUP only checks the group this test process would
// lead; nothing is delivered.
#[cfg(target_os = "linux")]
fn group_signal_path() -> String {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    // SAFETY: pidfd_open takes no pointers; a new descriptor is wrapped at once.
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, libc::getpid(), 0) } as i32;
    if raw < 0 {
        return format!(
            "kill(-pgid) while the shell is unreaped; no pidfd: {}",
            std::io::Error::last_os_error()
        );
    }
    let pidfd = unsafe { OwnedFd::from_raw_fd(raw) };
    let flags: libc::c_uint = 1 << 2;
    // SAFETY: pidfd is open, the siginfo pointer is null and signal 0 sends nothing.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd(),
            0,
            std::ptr::null::<libc::siginfo_t>(),
            flags,
        )
    };
    let err = std::io::Error::last_os_error();
    if rc == 0 || err.raw_os_error() == Some(libc::ESRCH) {
        "pidfd with PIDFD_SIGNAL_PROCESS_GROUP".into()
    } else {
        format!(
            "kill(-pgid) while the shell is unreaped; PIDFD_SIGNAL_PROCESS_GROUP refused: {err}"
        )
    }
}

#[cfg(target_os = "linux")]
enum ExitOrder {
    MemberFirst(Duration),
    ChainFirst(Duration),
    Unclear(String),
}

// Opens a pidfd for a fixture and keeps it only if the fixture is still the
// process that PID names after the pidfd exists.
#[cfg(target_os = "linux")]
fn fixture_pidfd(pid: i32, root: &Path, role: &str) -> Option<std::os::fd::OwnedFd> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    // SAFETY: pidfd_open takes no pointers; a new descriptor is wrapped at once.
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) } as i32;
    if raw < 0 {
        return None;
    }
    let pidfd = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: pidfd is open; signal 0 only checks that the process is alive.
    let alive = |fd: &OwnedFd| unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            fd.as_raw_fd(),
            0,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        ) == 0
    };
    (fixture_named(pid, root, role) && alive(&pidfd)).then_some(pidfd)
}

// Records when the group member and the deepest chain link exit, by polling
// their pidfds from before cleanup until both are gone.
#[cfg(target_os = "linux")]
fn watch_member_and_chain(root: &Path, cleanup_at: Instant) -> ExitOrder {
    use std::os::fd::AsRawFd;
    let ready_by = cleanup_at - Duration::from_millis(300);
    let (member, chain) = loop {
        let member =
            try_read_pid(root, "member.pid").and_then(|pid| fixture_pidfd(pid, root, "member"));
        let chain =
            try_read_pid(root, "chain.pid").and_then(|pid| fixture_pidfd(pid, root, "chain"));
        if let (Some(member), Some(chain)) = (member, chain) {
            break (member, chain);
        }
        if Instant::now() >= ready_by {
            return ExitOrder::Unclear("member or chain fixture not running before cleanup".into());
        }
        thread::sleep(Duration::from_millis(5));
    };
    let give_up = cleanup_at + Duration::from_secs(3);
    let mut exits: [Option<Instant>; 2] = [None, None];
    while exits.iter().any(Option::is_none) && Instant::now() < give_up {
        let mut fds = [
            libc::pollfd {
                fd: member.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: chain.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: fds is a real array of two pollfd entries.
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), 2, 50) };
        let now = Instant::now();
        if ready > 0 {
            for (slot, fd) in exits.iter_mut().zip(fds.iter()) {
                if slot.is_none() && fd.revents & libc::POLLIN != 0 {
                    *slot = Some(now);
                }
            }
        }
    }
    match exits {
        [Some(member), Some(chain)] if member < chain => ExitOrder::MemberFirst(chain - member),
        [Some(member), Some(chain)] if chain < member => ExitOrder::ChainFirst(member - chain),
        [Some(_), Some(_)] => {
            ExitOrder::Unclear("member and chain exits seen in the same poll".into())
        }
        _ => ExitOrder::Unclear("member or chain still running 3 s after the deadline".into()),
    }
}

// The member is in the owned group, but its parent is alive in a group of its
// own at the end of a chain of such groups. Staged cleanup reaches the member
// only after every link above it is gone, one link per pass, so only the
// group signal can stop the member while its parent still runs.
#[cfg(target_os = "linux")]
#[test]
fn group_signal_stops_a_member_while_its_parent_chain_runs() {
    let root = tempfile::tempdir().unwrap();
    let executable = std::env::current_exe().expect("test executable");
    let command = format!(
        "AEGIS_PIPE_FIXTURE=chain AEGIS_FIXTURE_ROLE=chain AEGIS_CHAIN_DEPTH=6 AEGIS_CHAIN_GROUP=$$ {} --exact {} --ignored --nocapture",
        quote(executable.to_str().expect("UTF-8 test executable")),
        quote(FIXTURE_TEST),
    );
    let timeout = Duration::from_millis(2500);
    let dir = root.path().to_path_buf();
    let cleanup_at = Instant::now() + timeout;
    let watcher = thread::spawn(move || watch_member_and_chain(&dir, cleanup_at));
    let result = run_live_command(root.path(), &command, timeout.as_secs_f64());
    let order = watcher.join().expect("watcher thread");
    let _member =
        try_read_pid(root.path(), "member.pid").map(|pid| kill_on_drop(pid, root.path(), "member"));
    let _chain =
        try_read_pid(root.path(), "chain.pid").map(|pid| kill_on_drop(pid, root.path(), "chain"));
    let stderr = String::from_utf8_lossy(&result.stderr);
    eprintln!("group_signal_path {}", group_signal_path());
    assert!(
        result.timed_out,
        "the chain must hold the pipes until the deadline; stderr={stderr}"
    );
    match order {
        ExitOrder::MemberFirst(gap) => {
            eprintln!(
                "member_exited_before_parent_chain_ms {:.3}",
                gap.as_secs_f64() * 1000.0
            );
        }
        ExitOrder::ChainFirst(gap) => {
            panic!("the member outlived its parent chain by {gap:?}: no group signal stopped it")
        }
        ExitOrder::Unclear(why) => panic!("no verdict on the group member: {why}"),
    }
}
