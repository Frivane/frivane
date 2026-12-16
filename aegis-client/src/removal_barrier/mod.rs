//! Independent removal barrier. It is armed inside the guard recovery, before
//! the durable disarm, and it outlives the package payload. It opens only when
//! the client package is gone, when the guard itself protects again, or when
//! the administrator explicitly asks for the ordinary network.

mod commit;
mod host;
mod rules;
mod store;
mod units;

use aegis_boot_policy::custody::Root;
use aegis_client::flock_fork::Owned;
use commit::Decision;
use host::{Host, System};
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

pub(crate) const TABLE: &str = "aegis_removal_barrier";
pub(crate) const DIRECTORY: &str = "/var/lib/aegis-removal-barrier";
pub(crate) const RULES: &str = "/var/lib/aegis-removal-barrier/barrier.nft";
pub(crate) const TOOL: &str = "/usr/local/sbin/aegis-removal-barrier";
pub(crate) const GUARD_STATE: &str = "/var/lib/aegis-install/client/device-guard.conf";
pub(crate) const GUARD_LOCK: &str = "/var/lib/aegis-install/client/device-guard.conf.lock";
const POLL: Duration = Duration::from_millis(500);

fn need(value: bool) -> io::Result<()> {
    if value {
        Ok(())
    } else {
        Err(refused())
    }
}

fn refused() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "an unexpected owner, mode or state was found",
    )
}

/// Close the network independently of the guard. The caller holds the guard
/// lock and has not disarmed the guard yet.
pub fn arm() -> io::Result<()> {
    need(unsafe { libc::geteuid() } == 0)?;
    let source = File::open("/proc/self/exe")?;
    arm_with(&Root::system()?, &mut System::new(), &source)
}

/// Finish a decided removal now. An undecided removal keeps the barrier.
pub fn settle() -> io::Result<()> {
    need(unsafe { libc::geteuid() } == 0)?;
    settle_with(&Root::system()?, &mut System::new())
}

/// Explicit administrative rescue; the caller accepts an unprotected network.
pub fn release() -> io::Result<()> {
    need(unsafe { libc::geteuid() } == 0)?;
    let root = Root::system()?;
    let _lock = lock(&root, Duration::from_secs(30))?;
    release_with(&root, &mut System::new())
}

/// Keep the barrier until the removal is decided.
pub fn watch() -> io::Result<()> {
    need(unsafe { libc::geteuid() } == 0)?;
    let root = Root::system()?;
    let mut host = System::new();
    let mut expected = None;
    loop {
        if step(&root, &mut host, &mut expected)? {
            return Ok(());
        }
        std::thread::sleep(POLL);
    }
}

fn arm_with(root: &Root, host: &mut impl Host, source: &File) -> io::Result<()> {
    store::directory(root, DIRECTORY, 0o700)?;
    let _lock = lock(root, Duration::from_secs(30))?;
    let state = root.read(GUARD_STATE, 16384)?;
    let text = rules::render(&state);
    store::write(root, RULES, text.as_bytes(), 0o600)?;
    store::copy(root, TOOL, source, 0o700)?;
    for file in units::files(!rules::dhcp(&state)) {
        store::directory(root, file.directory, 0o755)?;
        store::write(root, &file.path(), file.text.as_bytes(), 0o644)?;
    }
    host.run("/usr/bin/systemctl", &["daemon-reload"])?
        .success()?;
    host.run(
        "/usr/bin/systemctl",
        &["enable", units::BARRIER, units::WATCH],
    )?
    .success()?;
    store::sync(root)?;
    load(root, host)?;
    host.run("/usr/bin/systemctl", &["start", units::BARRIER])?
        .success()?;
    need(closed(host)?.is_some())?;
    host.run("/usr/bin/systemctl", &["start", units::WATCH])?
        .success()
}

fn settle_with(root: &Root, host: &mut impl Host) -> io::Result<()> {
    let _lock = lock(root, Duration::from_secs(30))?;
    match commit::decide(root, host)? {
        Decision::Hold => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the client removal is unfinished, so its barrier keeps this network closed, also after a restart. Fix the cause above and run the purge again. To give up the block without protection: sudo /usr/local/sbin/aegis-removal-barrier profile removal-barrier release --restore-native-network",
        )),
        Decision::Open(_guard) => release_with(root, host),
    }
}

/// One supervision step; true means that nothing is left to keep.
fn step(root: &Root, host: &mut impl Host, expected: &mut Option<Vec<u8>>) -> io::Result<bool> {
    let _lock = match lock(root, Duration::from_secs(1)) {
        Ok(lock) => lock,
        // Arm or settle works now.
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(false),
        Err(error) => return Err(error),
    };
    // An unreadable package or guard state never opens the network.
    if let Ok(Decision::Open(_guard)) = commit::decide(root, host) {
        release_with(root, host)?;
        return Ok(true);
    }
    let current = closed(host)?;
    if current.is_none() || current != *expected {
        load(root, host)?;
        let loaded = closed(host)?;
        need(loaded.is_some())?;
        *expected = loaded;
    }
    Ok(false)
}

/// The live table text, only when all its chains drop by default.
fn closed(host: &mut impl Host) -> io::Result<Option<Vec<u8>>> {
    Ok(listing(host)?.filter(|raw| rules::dropping(&String::from_utf8_lossy(raw))))
}

/// The whole live table text; nothing when nft does not list the table.
fn listing(host: &mut impl Host) -> io::Result<Option<Vec<u8>>> {
    let answer = host.run("/usr/sbin/nft", &["list", "table", "inet", TABLE])?;
    Ok((answer.code == 0).then_some(answer.stdout))
}

/// The rules redefine the table in place, so its hooks never leave. Only a
/// table whose own chains all stopped filtering, and which nft refuses to
/// redefine, is replaced, in one transaction.
fn load(root: &Root, host: &mut impl Host) -> io::Result<()> {
    let loaded = host.run("/usr/sbin/nft", &["-f", RULES])?;
    if loaded.code != 0 && listing(host)?.is_some_and(|raw| open(&raw)) {
        let text = root.read(RULES, 16384)?;
        let text = rules::replacing(&String::from_utf8_lossy(&text));
        return host.run("/usr/sbin/nft", &[&text])?.success();
    }
    loaded.success()
}

/// A truncated listing proves nothing.
fn open(raw: &[u8]) -> bool {
    raw.len() < host::LIMIT as usize && rules::open(&String::from_utf8_lossy(raw))
}

/// Every step is idempotent. The table opens first, the private tool that can
/// continue an interrupted release goes last.
fn release_with(root: &Root, host: &mut impl Host) -> io::Result<()> {
    // One transaction that also succeeds without the table, so a failed
    // listing is never taken for an absent block.
    let opened = format!("add table inet {TABLE}; delete table inet {TABLE}");
    host.run("/usr/sbin/nft", &[&opened])?.success()?;
    for file in units::dropins() {
        store::remove(root, &file.path())?;
        store::remove_empty(root, file.directory)?;
    }
    store::remove(root, units::BARRIER_LINK)?;
    store::remove(root, units::BARRIER_PATH)?;
    host.run("/usr/bin/systemctl", &["daemon-reload"])?
        .success()?;
    // Its requirement drop-ins are gone, so this stops no network manager.
    // An interrupted release may have unloaded the unit already.
    host.run("/usr/bin/systemctl", &["stop", units::BARRIER])?;
    let state = host.run("/usr/bin/systemctl", &["is-active", units::BARRIER])?;
    need(state.stdout != b"active\n")?;
    // This boot gets its early default back before a manager starts.
    if host.exists(units::EARLY_HELD) {
        let _ = host.run(
            "/usr/bin/mv",
            &["-n", "--", units::EARLY_HELD, units::EARLY],
        );
        let _ = host.run("/usr/bin/networkctl", &["reload"]);
    }
    // A manager that a closed boot left down would keep the device offline.
    for manager in units::MANAGERS {
        if left_down(host, manager)? {
            host.run("/usr/bin/systemctl", &["reset-failed", manager])?;
            host.run("/usr/bin/systemctl", &["start", "--no-block", manager])?;
        }
    }
    store::remove(root, RULES)?;
    store::remove_empty(root, DIRECTORY)?;
    store::remove(root, units::WATCH_LINK)?;
    store::remove(root, units::WATCH_PATH)?;
    store::remove(root, TOOL)?;
    host.run("/usr/bin/systemctl", &["daemon-reload"])?
        .success()
}

/// Failed, or enabled for the boot that could not start it.
fn left_down(host: &mut impl Host, manager: &str) -> io::Result<bool> {
    let mut answer = |question| {
        host.run("/usr/bin/systemctl", &[question, manager])
            .map(|answer| answer.stdout)
    };
    let active = answer("is-active")?;
    Ok(active == b"failed\n" || (active == b"inactive\n" && answer("is-enabled")? == b"enabled\n"))
}

/// The private directory is the lock. After its removal there is nothing to
/// serialize except the last idempotent unlinks.
///
/// The descriptor is tracked by `flock_fork` before it is locked: a child
/// that another thread forks while the lock is held must not keep it after
/// the barrier drops it (the next `LOCK_NB` would defer the release).
fn lock(root: &Root, patience: Duration) -> io::Result<Option<Owned<File>>> {
    let directory = match root.parent(RULES) {
        Ok((directory, _)) => aegis_client::flock_fork::track(directory),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let until = Instant::now() + patience;
    while unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::WouldBlock || Instant::now() >= until {
            return Err(error);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(Some(directory))
}

#[cfg(test)]
mod tests;
