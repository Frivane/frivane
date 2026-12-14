//! `flock` stays with the open file description, so `fork` copies that
//! description into a child which has not `exec`'d yet. After the parent
//! closes its descriptor the child can still hold the lock, and the next
//! `LOCK_NB` fails closed.
//!
//! On Linux the child `pthread_atfork` handler closes only tracked descriptors.
//! The parent does not return from a successful `fork` until that close has
//! happened, so another thread cannot take the same lock and observe the
//! inherited descriptor. The parent keeps its own descriptor, so the lock
//! stays with the parent until the parent closes it. `LOCK_NB` is unchanged.
//!
//! Each `fork` gets its own handshake pipe, created in the prepare handler.
//! The parent closes its copy of the write end before reading. EOF then means
//! every writer is gone, including a child that died before the byte. The
//! parent handler itself cannot tell a failed `fork` from a dead child: on
//! failure POSIX does not run it, and a libc that does run it sees the same
//! EOF. The wrapper around `fork` is the next step and sees the result.
//! Linux links `--wrap=fork`. `pid < 0` releases the gate and returns. `pid > 0`
//! with no success byte kills that child, releases the gate, and aborts. A timeout
//! that released the gate and treated the fork as successful would leave the
//! inherited lock in place.
//!
//! macOS never rewrites image pointers or installs fork handlers. `track`
//! only publishes descriptors; the CLI worker explicitly closes them first in
//! `pre_exec`. The fork-to-pre_exec window is an accepted residual risk for
//! that CLI: a paused child can still retain a lock and make `LOCK_NB` refuse.
//! Linux closes that window with `--wrap=fork` and the handshake. The macOS
//! Network Extension does not spawn children and needs no fork interception.
//!
//! The success byte is written only after every live slot is closed, or
//! `fstat` shows it is not our file. `close` returning `EINTR` is success on
//! Linux and must not be retried there: the descriptor number is already
//! free. On Darwin the state is unspecified, so `close` is retried. A failed
//! close does not write the byte; the child aborts and the parent takes the
//! EOF path.
//!
//! `open` / `dup` happen before `track`. On Linux, a `fork` whose prepare runs
//! in that gap copies an untracked descriptor, and the child handler will not close
//! it. `track` holds the gate across publish, so the gap is only the caller's
//! open, not the table update. Call `track` immediately after the open,
//! before any other fork point. The remaining gap fails closed: the next
//! `LOCK_NB` refuses while that child still runs.
//!
//! The table has 128 slots. This process holds a handful (the identity lock,
//! the stage mutation lock, and short-lived duplicates). Overflow aborts.
//! Skipping a slot would inherit that descriptor and turn a full table into
//! a stuck `LOCK_NB`, or drop the parent's lock while a child still held it.

use std::mem::ManuallyDrop;
use std::ops::Deref;
use std::os::fd::AsRawFd;
#[cfg(not(target_os = "macos"))]
use std::sync::atomic::AtomicU32;
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
#[cfg(not(target_os = "macos"))]
use std::sync::Once;

const SLOTS: usize = 128;
const EMPTY: i32 = -1;
const FILLING: i32 = -2;
#[cfg(not(target_os = "macos"))]
const HS_NONE: u32 = 0;
#[cfg(not(target_os = "macos"))]
const HS_OK: u32 = 1;
#[cfg(not(target_os = "macos"))]
const HS_EOF: u32 = 2;
#[cfg(not(target_os = "macos"))]
const HS_TIMEOUT: u32 = 3;
#[cfg(not(target_os = "macos"))]
const HS_BROKEN: u32 = 4;
/// The child handler stats and closes at most 128 descriptors, then writes
/// one byte. A live child finishes well inside this bound. Reaching it means
/// the child is stuck. Death is EOF and does not wait this long.
#[cfg(not(target_os = "macos"))]
const HANDSHAKE_LIMIT_NS: u128 = 30_000_000_000;

#[cfg(any(target_os = "linux", all(test, not(target_os = "macos"))))]
const CHILD_GONE: &[u8] =
    b"aegis flock_fork: child exited or failed before closing tracked locks\n";
#[cfg(any(target_os = "linux", all(test, not(target_os = "macos"))))]
const CHILD_TIMEOUT: &[u8] =
    b"aegis flock_fork: timed out waiting for the child to close tracked locks\n";
#[cfg(any(target_os = "linux", all(test, not(target_os = "macos"))))]
const CHILD_BROKEN: &[u8] = b"aegis flock_fork: fork handshake failed before the child replied\n";
#[cfg(any(target_os = "linux", all(test, not(target_os = "macos"))))]
const CHILD_MISSING: &[u8] =
    b"aegis flock_fork: fork succeeded without a handshake result from the parent handler\n";
#[cfg(not(target_os = "macos"))]
const NESTED_FORK: &[u8] =
    b"aegis flock_fork: nested fork while this thread already holds the gate\n";
#[cfg(not(target_os = "macos"))]
const PIPE_FAIL: &[u8] = b"aegis flock_fork: pipe for the fork handshake failed\n";
#[cfg(not(target_os = "macos"))]
const ATFORK_FAIL: &[u8] = b"aegis flock_fork: pthread_atfork failed\n";
#[cfg(not(target_os = "macos"))]
const CHILD_CLOSE: &[u8] = b"aegis flock_fork: child could not close every tracked lock\n";
#[cfg(not(target_os = "macos"))]
const CHILD_WRITE: &[u8] = b"aegis flock_fork: child could not report the lock close\n";
const SLOT_OVERFLOW: &[u8] =
    b"aegis flock_fork: tracked lock table is full (128); refusing to skip a descriptor\n";
const PUBLISH_STAT: &[u8] = b"aegis flock_fork: fstat failed while publishing a tracked lock\n";
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
const CLOEXEC_FAIL: &[u8] = b"aegis flock_fork: handshake pipe could not be made cloexec\n";
#[cfg(all(test, not(target_os = "macos")))]
const CHILD_SURVIVED: &[u8] =
    b"aegis flock_fork: child survived SIGKILL before the handshake byte\n";

struct Slot {
    fd: AtomicI32,
    dev: AtomicU64,
    ino: AtomicU64,
}

static SLOTS_TABLE: [Slot; SLOTS] = [const {
    Slot {
        fd: AtomicI32::new(EMPTY),
        dev: AtomicU64::new(0),
        ino: AtomicU64::new(0),
    }
}; SLOTS];

static GATE: AtomicU64 = AtomicU64::new(0);
#[cfg(not(target_os = "macos"))]
static PIPE_READ: AtomicI32 = AtomicI32::new(-1);
#[cfg(not(target_os = "macos"))]
static PIPE_WRITE: AtomicI32 = AtomicI32::new(-1);
#[cfg(not(target_os = "macos"))]
static HANDSHAKE: AtomicU32 = AtomicU32::new(HS_NONE);

#[cfg(all(test, not(target_os = "macos")))]
static KILL_CHILD_BEFORE_BYTE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
#[cfg(all(test, not(target_os = "macos")))]
static OBSERVER: AtomicU32 = AtomicU32::new(0);
/// The next `fork` on one thread sleeps in `prepare` before the gate.
/// Production stays at zero, so the load is one atomic check. The sleep does
/// not hold the gate and does not change `LOCK_NB`.
#[cfg(not(target_os = "macos"))]
static NEXT_FORK_DELAY_THREAD: AtomicU64 = AtomicU64::new(0);
#[cfg(not(target_os = "macos"))]
static NEXT_FORK_DELAY_MS: AtomicU64 = AtomicU64::new(0);

fn last_errno() -> i32 {
    #[cfg(target_os = "linux")]
    unsafe {
        *libc::__errno_location()
    }
    // Bionic publishes `__errno`, not the glibc name.
    #[cfg(target_os = "android")]
    unsafe {
        *libc::__errno()
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    unsafe {
        *libc::__error()
    }
}

fn file_id(info: &libc::stat) -> (u64, u64) {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        (info.st_dev, info.st_ino)
    }
    #[cfg(target_os = "macos")]
    {
        (info.st_dev as u64, info.st_ino)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    {
        (info.st_dev as u64, info.st_ino as u64)
    }
}

fn thread_token() -> u64 {
    #[cfg(target_os = "linux")]
    {
        unsafe { libc::syscall(libc::SYS_gettid) as u64 }
    }
    #[cfg(not(target_os = "linux"))]
    {
        unsafe { libc::pthread_self() as usize as u64 }
    }
}

fn fail_closed(msg: &[u8]) -> ! {
    unsafe {
        libc::write(libc::STDERR_FILENO, msg.as_ptr().cast(), msg.len());
        libc::abort();
    }
}

#[cfg(any(target_os = "linux", all(test, not(target_os = "macos"))))]
fn handshake_message(hs: u32) -> &'static [u8] {
    match hs {
        HS_EOF => CHILD_GONE,
        HS_TIMEOUT => CHILD_TIMEOUT,
        HS_BROKEN => CHILD_BROKEN,
        _ => CHILD_MISSING,
    }
}

#[cfg(not(target_os = "macos"))]
fn mono_ns() -> Option<u128> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } != 0 {
        return None;
    }
    Some((ts.tv_sec as u128).saturating_mul(1_000_000_000) + ts.tv_nsec.max(0) as u128)
}

fn pause_ms(ms: i64) {
    // Both fields are 32-bit on ARMv7; nanoseconds below one second fit them.
    let mut left = libc::timespec {
        tv_sec: (ms / 1000) as _,
        tv_nsec: ((ms % 1000) * 1_000_000) as _,
    };
    unsafe {
        libc::nanosleep(&left, &mut left);
    }
}

/// Linux releases the descriptor before returning `EINTR`; a retry can close
/// a reused number. Darwin leaves the descriptor unspecified, so retry.
/// `EBADF` after an interrupted Darwin `close` means the number is gone.
fn close_fd(fd: i32) -> bool {
    if fd < 0 {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        let rc = unsafe { libc::close(fd) };
        rc == 0 || last_errno() == libc::EINTR
    }
    #[cfg(not(target_os = "linux"))]
    {
        let mut interrupted = false;
        for _ in 0..128 {
            let rc = unsafe { libc::close(fd) };
            if rc == 0 {
                return true;
            }
            let err = last_errno();
            if err == libc::EINTR {
                interrupted = true;
                continue;
            }
            if interrupted && err == libc::EBADF {
                return true;
            }
            return false;
        }
        false
    }
}

#[cfg(not(target_os = "macos"))]
fn disarm_handshake() {
    let read_end = PIPE_READ.swap(-1, Ordering::AcqRel);
    let write_end = PIPE_WRITE.swap(-1, Ordering::AcqRel);
    if read_end >= 0 {
        let _ = close_fd(read_end);
    }
    if write_end >= 0 {
        let _ = close_fd(write_end);
    }
}

#[cfg(not(target_os = "macos"))]
fn arm_handshake() {
    disarm_handshake();
    let mut ends = [0; 2];
    #[cfg(target_os = "linux")]
    let rc = unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) };
    #[cfg(not(target_os = "linux"))]
    let rc = unsafe { libc::pipe(ends.as_mut_ptr()) };
    if rc != 0 {
        fail_closed(PIPE_FAIL);
    }
    #[cfg(not(target_os = "linux"))]
    {
        for end in ends {
            let flags = unsafe { libc::fcntl(end, libc::F_GETFD) };
            if flags < 0 || unsafe { libc::fcntl(end, libc::F_SETFD, flags | libc::O_CLOEXEC) } != 0
            {
                fail_closed(CLOEXEC_FAIL);
            }
        }
    }
    PIPE_READ.store(ends[0], Ordering::Release);
    PIPE_WRITE.store(ends[1], Ordering::Release);
}

/// `true` when this call took the gate from free. `false` when this thread
/// already owns it (a nested `track`/`Drop`, or a `fork` that failed before
/// the wrapper released it).
fn acquire_gate() -> bool {
    let me = thread_token();
    loop {
        match GATE.compare_exchange(0, me, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(owner) if owner == me => return false,
            Err(_) => pause_ms(1),
        }
    }
}

fn release_gate() {
    GATE.store(0, Ordering::Release);
}

#[cfg(not(target_os = "macos"))]
fn sleep_ms_fully(ms: u64) {
    let Some(start) = mono_ns() else {
        return;
    };
    let end = start.saturating_add((ms as u128).saturating_mul(1_000_000));
    while let Some(now) = mono_ns() {
        if now >= end {
            return;
        }
        let left_ms = ((end - now) / 1_000_000).clamp(1, i64::MAX as u128) as i64;
        pause_ms(left_ms);
    }
}

/// Delay the next `fork` on this thread only. The sleep runs in the atfork
/// prepare handler before the gate is taken, so it does not block another
/// thread's fork or a `LOCK_NB`. The admission regression uses this because
/// that test is compiled into the binary, which links this library without
/// `cfg(test)`.
#[cfg(not(target_os = "macos"))]
pub fn delay_next_fork_on_this_thread(delay: std::time::Duration) {
    install();
    NEXT_FORK_DELAY_MS.store(
        u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
        Ordering::Release,
    );
    NEXT_FORK_DELAY_THREAD.store(thread_token(), Ordering::Release);
}

#[cfg(not(target_os = "macos"))]
fn apply_test_fork_delay() {
    if NEXT_FORK_DELAY_THREAD.load(Ordering::Acquire) != thread_token() {
        return;
    }
    let ms = NEXT_FORK_DELAY_MS.swap(0, Ordering::AcqRel);
    NEXT_FORK_DELAY_THREAD.store(0, Ordering::Release);
    if ms > 0 {
        sleep_ms_fully(ms);
    }
}

#[cfg(not(target_os = "macos"))]
fn install() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let rc = unsafe { libc::pthread_atfork(Some(prepare), Some(parent), Some(child)) };
        if rc != 0 {
            fail_closed(ATFORK_FAIL);
        }
    });
}

#[cfg(any(target_os = "linux", all(test, not(target_os = "macos"))))]
fn on_fork_failed() {
    disarm_handshake();
    HANDSHAKE.store(HS_NONE, Ordering::Release);
    if GATE.load(Ordering::Acquire) == thread_token() {
        release_gate();
    }
}

#[cfg(any(target_os = "linux", all(test, not(target_os = "macos"))))]
fn reap_briefly(pid: libc::pid_t) {
    let Some(start) = mono_ns() else {
        return;
    };
    let mut status = 0;
    loop {
        let rc = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if rc == pid || rc < 0 {
            return;
        }
        let Some(now) = mono_ns() else {
            return;
        };
        if now.saturating_sub(start) >= 1_000_000_000 {
            return;
        }
        pause_ms(1);
    }
}

/// `fork` has returned in the parent or has failed. The parent handler
/// already ran only if the libc called it. A failed `fork` must not abort:
/// no child holds a copy. A successful `fork` without the byte must.
#[cfg(any(target_os = "linux", all(test, not(target_os = "macos"))))]
fn note_fork_result(pid: libc::pid_t) -> libc::pid_t {
    if pid == 0 {
        return 0;
    }
    if pid < 0 {
        on_fork_failed();
        return pid;
    }
    let hs = HANDSHAKE.swap(HS_NONE, Ordering::AcqRel);
    let mine = GATE.load(Ordering::Acquire) == thread_token();
    // `HS_NONE` with a free gate means prepare never ran (the handler is not
    // installed, or this `fork` did not take it). That is a normal spawn.
    // `HS_NONE` while this thread still holds the gate means prepare ran and
    // the parent handler did not report; fail closed.
    if hs == HS_OK || (hs == HS_NONE && !mine) {
        if mine {
            release_gate();
        }
        return pid;
    }
    unsafe {
        libc::kill(pid, libc::SIGKILL);
    }
    reap_briefly(pid);
    disarm_handshake();
    if GATE.load(Ordering::Acquire) == thread_token() {
        release_gate();
    }
    #[cfg(test)]
    {
        KILL_CHILD_BEFORE_BYTE.store(false, Ordering::Release);
        wait_for_test_observer();
    }
    fail_closed(handshake_message(hs));
}

#[cfg(target_os = "linux")]
extern "C" {
    fn __real_fork() -> libc::pid_t;
}

/// The parent atfork handler does not run when `fork` returns -1. This is
/// the next step that sees the result and releases the gate.
///
/// # Safety
///
/// The linker calls this in place of `fork`, on the thread that invoked
/// `fork`, with libc's contract for that function.
#[cfg(target_os = "linux")]
#[no_mangle]
pub unsafe extern "C" fn __wrap_fork() -> libc::pid_t {
    let pid = unsafe { __real_fork() };
    note_fork_result(pid)
}

#[cfg(not(target_os = "macos"))]
fn read_handshake(read_end: i32) -> u32 {
    let Some(start) = mono_ns() else {
        return HS_BROKEN;
    };
    let mut byte = [0u8; 1];
    loop {
        let Some(now) = mono_ns() else {
            return HS_BROKEN;
        };
        let elapsed = now.saturating_sub(start);
        if elapsed >= HANDSHAKE_LIMIT_NS {
            return HS_TIMEOUT;
        }
        let remain = (HANDSHAKE_LIMIT_NS - elapsed) / 1_000_000;
        if remain == 0 {
            return HS_TIMEOUT;
        }
        let remain_ms = i32::try_from(remain).unwrap_or(i32::MAX);
        let mut pfd = libc::pollfd {
            fd: read_end,
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, remain_ms) };
        if rc == 0 {
            return HS_TIMEOUT;
        }
        if rc < 0 {
            if last_errno() == libc::EINTR {
                continue;
            }
            return HS_BROKEN;
        }
        let n = unsafe { libc::read(read_end, byte.as_mut_ptr().cast(), 1) };
        if n == 1 {
            return HS_OK;
        }
        if n == 0 {
            return HS_EOF;
        }
        if n < 0 && last_errno() == libc::EINTR {
            continue;
        }
        return HS_BROKEN;
    }
}

#[cfg(not(target_os = "macos"))]
unsafe extern "C" fn prepare() {
    apply_test_fork_delay();
    if !acquire_gate() {
        fail_closed(NESTED_FORK);
    }
    HANDSHAKE.store(HS_NONE, Ordering::Release);
    arm_handshake();
}

#[cfg(not(target_os = "macos"))]
unsafe extern "C" fn parent() {
    let read_end = PIPE_READ.load(Ordering::Acquire);
    let write_end = PIPE_WRITE.load(Ordering::Acquire);
    if read_end < 0 || write_end < 0 || !close_fd(write_end) {
        HANDSHAKE.store(HS_BROKEN, Ordering::Release);
        return;
    }
    PIPE_WRITE.store(-1, Ordering::Release);
    let hs = read_handshake(read_end);
    if close_fd(read_end) {
        PIPE_READ.store(-1, Ordering::Release);
    }
    HANDSHAKE.store(hs, Ordering::Release);
    if hs == HS_OK {
        release_gate();
    }
}

#[cfg(not(target_os = "macos"))]
fn close_tracked() -> bool {
    let mut ok = true;
    for slot in &SLOTS_TABLE {
        let fd = slot.fd.load(Ordering::Acquire);
        if fd < 0 {
            continue;
        }
        let mut info = std::mem::MaybeUninit::<libc::stat>::uninit();
        if unsafe { libc::fstat(fd, info.as_mut_ptr()) } != 0 {
            ok = false;
            continue;
        }
        let info = unsafe { info.assume_init() };
        let (dev, ino) = file_id(&info);
        if dev != slot.dev.load(Ordering::Acquire) || ino != slot.ino.load(Ordering::Acquire) {
            continue;
        }
        if close_fd(fd) {
            slot.fd.store(EMPTY, Ordering::Release);
        } else {
            ok = false;
        }
    }
    ok
}

#[cfg(not(target_os = "macos"))]
fn write_handshake_byte() {
    let write_end = PIPE_WRITE.load(Ordering::Acquire);
    if write_end < 0 {
        fail_closed(CHILD_WRITE);
    }
    let byte = [0u8; 1];
    loop {
        let n = unsafe { libc::write(write_end, byte.as_ptr().cast(), 1) };
        if n == 1 {
            return;
        }
        if n < 0 && last_errno() == libc::EINTR {
            continue;
        }
        fail_closed(CHILD_WRITE);
    }
}

#[cfg(not(target_os = "macos"))]
unsafe extern "C" fn child() {
    #[cfg(test)]
    if KILL_CHILD_BEFORE_BYTE.load(Ordering::Acquire) {
        unsafe { libc::raise(libc::SIGKILL) };
        fail_closed(CHILD_SURVIVED);
    }
    if !close_tracked() {
        fail_closed(CHILD_CLOSE);
    }
    write_handshake_byte();
    GATE.store(0, Ordering::Release);
}

#[cfg(all(test, not(target_os = "macos")))]
fn wait_for_test_observer() {
    if OBSERVER.load(Ordering::Acquire) != 1 {
        return;
    }
    OBSERVER.store(2, Ordering::Release);
    let Some(start) = mono_ns() else {
        return;
    };
    while OBSERVER.load(Ordering::Acquire) != 3 {
        let Some(now) = mono_ns() else {
            return;
        };
        if now.saturating_sub(start) >= 10_000_000_000 {
            return;
        }
        pause_ms(1);
    }
}

fn publish(fd: i32) -> usize {
    let mut info = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe { libc::fstat(fd, info.as_mut_ptr()) } != 0 {
        fail_closed(PUBLISH_STAT);
    }
    let info = unsafe { info.assume_init() };
    let (dev, ino) = file_id(&info);
    for (slot, entry) in SLOTS_TABLE.iter().enumerate() {
        if entry
            .fd
            .compare_exchange(EMPTY, FILLING, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            continue;
        }
        entry.dev.store(dev, Ordering::Release);
        entry.ino.store(ino, Ordering::Release);
        // The number is published after dev/ino. The child skips `FILLING`
        // and any other negative value. The Linux child handler also checks
        // identity; macOS pre_exec closes by number only.
        entry.fd.store(fd, Ordering::Release);
        return slot;
    }
    // More than 128 tracked descriptors is a broken caller, not a lock to
    // skip. Aborting refuses the fork-inheritance hole a silent miss would
    // open.
    fail_closed(SLOT_OVERFLOW);
}

/// Owns `inner` and one tracked flock descriptor.
///
/// Drop takes the fork gate, closes the descriptor, then forgets the slot.
/// An in-flight child has already closed its copy before the gate can be
/// taken, and a new `fork` cannot copy the descriptor while it is closing.
/// This fork exclusion is Linux-only; macOS uses the explicit pre_exec close.
pub struct Owned<T> {
    inner: ManuallyDrop<T>,
    slot: usize,
}

/// Publish `inner`'s descriptor before the caller locks it. The child handler
/// closes only the child's copy.
///
/// The caller has already opened or duplicated `inner`. That gap is the
/// inheritance window: hold no fork across it, and do not add work between
/// the open and this call. The gate is taken before the handler is installed
/// and before the slot is published, so a `fork` that already has the handler
/// waits until the descriptor is visible to the child.
/// On macOS no handler is installed; the gate only serializes table writers.
pub fn track<T: AsRawFd>(inner: T) -> Owned<T> {
    acquire_gate();
    #[cfg(not(target_os = "macos"))]
    install();
    let slot = publish(inner.as_raw_fd());
    release_gate();
    Owned {
        inner: ManuallyDrop::new(inner),
        slot,
    }
}

impl<T> Deref for Owned<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.inner
    }
}

impl<T> Drop for Owned<T> {
    fn drop(&mut self) {
        acquire_gate();
        unsafe { ManuallyDrop::drop(&mut self.inner) };
        SLOTS_TABLE[self.slot].fd.store(EMPTY, Ordering::Release);
        release_gate();
    }
}

/// Close only the child's copies, without allocation, locks, fstat or symbol
/// lookup. Darwin close/EINTR handling is shared with the existing close path.
///
/// # Safety
/// Call only as the first operation in the fork child's pre_exec closure;
/// inherited owners must not subsequently be used or dropped in that child.
#[cfg(target_os = "macos")]
pub(crate) unsafe fn close_tracked_in_child() -> bool {
    let mut ok = true;
    for slot in &SLOTS_TABLE {
        let fd = slot.fd.swap(EMPTY, Ordering::AcqRel);
        if fd >= 0 && !close_fd(fd) {
            ok = false;
        }
    }
    ok
}

/// Cross-crate entry point for the CLI binary, which shares this library's
/// tracking table. No fork interception or image mutation is performed.
///
/// # Safety
/// Call first in a fork child's pre_exec closure; do not use or drop inherited
/// tracked owners afterwards. Return an error from pre_exec if this fails.
#[cfg(target_os = "macos")]
#[doc(hidden)]
pub unsafe fn macos_child_pre_exec() -> std::io::Result<()> {
    if unsafe { close_tracked_in_child() } {
        Ok(())
    } else {
        Err(std::io::Error::from_raw_os_error(libc::EIO))
    }
}

#[cfg(all(test, target_os = "macos"))]
mod macos_tests {
    use super::*;

    /// macOS tracking must not install a wrapper or an atfork child handler.
    /// Only an explicit pre_exec close is allowed to release inherited locks.
    #[test]
    fn track_does_not_interpose_fork() {
        let file = track(tempfile::tempfile().unwrap());
        let fd = file.as_raw_fd();
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            let present = unsafe { libc::fcntl(fd, libc::F_GETFD) } >= 0;
            unsafe { libc::_exit(if present { 0 } else { 1 }) };
        }
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert!(libc::WIFEXITED(status));
        assert_eq!(libc::WEXITSTATUS(status), 0, "track intercepted raw fork");
    }

    #[test]
    fn pre_exec_releases_tracked_flock_while_child_is_alive() {
        use std::os::fd::{FromRawFd, OwnedFd};
        use std::os::unix::process::CommandExt;
        use std::process::Command;

        const ISOLATED: &str = "AEGIS_TEST_MACOS_FLOCK_PRE_EXEC_ISOLATED";
        if std::env::var_os(ISOLATED).is_none() {
            // Other parallel tests deliberately raw-fork without closing tracked
            // descriptors. Such a child can independently inherit *this* lock
            // and invalidate attribution to the pre_exec child under test.
            // Keep every assertion and real live-child handshake below, but run
            // this one lock experiment in its own process, with no sibling tests.
            let status = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "flock_fork::macos_tests::pre_exec_releases_tracked_flock_while_child_is_alive",
                    "--nocapture",
                ])
                .env(ISOLATED, "1")
                .status()
                .unwrap();
            assert!(
                status.success(),
                "isolated live pre_exec flock experiment failed"
            );
            return;
        }

        fn pipe() -> [OwnedFd; 2] {
            let mut ends = [0; 2];
            assert_eq!(unsafe { libc::pipe(ends.as_mut_ptr()) }, 0);
            ends.map(|fd| unsafe { OwnedFd::from_raw_fd(fd) })
        }

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lock");
        let held = track(std::fs::File::create(&path).unwrap());
        let fd = held.as_raw_fd();
        assert_eq!(unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) }, 0);
        let contender = std::fs::File::open(path).unwrap();
        let ready = pipe();
        let resume = pipe();
        let ready_write = ready[1].as_raw_fd();
        let resume_read = resume[0].as_raw_fd();
        let child = std::thread::spawn(move || {
            let mut command = Command::new("/usr/bin/true");
            unsafe {
                command.pre_exec(move || {
                    macos_child_pre_exec()?;
                    if libc::fcntl(fd, libc::F_GETFD) != -1 || last_errno() != libc::EBADF {
                        return Err(std::io::Error::from_raw_os_error(libc::EIO));
                    }
                    let mut byte = [1u8];
                    if libc::write(ready_write, byte.as_ptr().cast(), 1) != 1 {
                        return Err(std::io::Error::last_os_error());
                    }
                    // Stay alive before exec until the parent has tried LOCK_NB.
                    let mut poll = libc::pollfd {
                        fd: resume_read,
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    if libc::poll(&mut poll, 1, 10_000) != 1
                        || libc::read(resume_read, byte.as_mut_ptr().cast(), 1) != 1
                    {
                        return Err(std::io::Error::from_raw_os_error(libc::ETIMEDOUT));
                    }
                    Ok(())
                });
            }
            command.status()
        });
        let mut poll = libc::pollfd {
            fd: ready[0].as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let mut byte = [0u8];
        let entered = unsafe { libc::poll(&mut poll, 1, 5_000) } == 1
            && unsafe { libc::read(ready[0].as_raw_fd(), byte.as_mut_ptr().cast(), 1) } == 1;
        let still_held =
            unsafe { libc::flock(contender.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        let held_errno = last_errno();
        drop(held);
        let released = unsafe { libc::flock(contender.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        // Always release/reap the child before asserting, including failure paths.
        let resumed = unsafe { libc::write(resume[1].as_raw_fd(), byte.as_ptr().cast(), 1) };
        let status = child.join().unwrap().unwrap();
        assert!(entered, "child did not report the pre_exec close");
        assert_eq!(still_held, -1, "child close released the parent's lock");
        assert_eq!(held_errno, libc::EWOULDBLOCK);
        assert_eq!(released, 0, "live pre_exec child retained the flock");
        assert_eq!(resumed, 1);
        assert!(status.success());
    }
}

#[cfg(all(test, not(target_os = "macos")))]
mod tests {
    use super::*;
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::process::{Command, Stdio};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    fn fork_reap_ok() -> bool {
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return false;
        }
        if pid == 0 {
            unsafe { libc::_exit(0) };
        }
        let mut status = 0;
        let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
        waited == pid && libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0
    }

    fn force_fork(program: &str) -> Command {
        let mut command = Command::new(program);
        unsafe {
            command.pre_exec(|| Ok(()));
        }
        command
    }

    fn proof_fd() -> i32 {
        std::env::var("AEGIS_FLOCK_FORK_PROOF")
            .unwrap()
            .parse()
            .unwrap()
    }

    fn write_proof(byte: u8) {
        let fd = proof_fd();
        let buf = [byte];
        assert_eq!(unsafe { libc::write(fd, buf.as_ptr().cast(), 1) }, 1);
    }

    fn probe_killed_child() -> ! {
        let dir = tempfile::tempdir().unwrap();
        let keep = track(std::fs::File::create(dir.path().join("keep")).unwrap());
        let drop_me = track(std::fs::File::create(dir.path().join("drop")).unwrap());
        let (ready_tx, ready_rx) = mpsc::channel();
        let observer = std::thread::spawn(move || {
            ready_tx.send(()).unwrap();
            let start = Instant::now();
            while OBSERVER.load(Ordering::Acquire) != 2 {
                if start.elapsed() > Duration::from_secs(15) {
                    write_proof(2);
                    OBSERVER.store(3, Ordering::Release);
                    return;
                }
                pause_ms(1);
            }
            drop(drop_me);
            let ok = fork_reap_ok();
            write_proof(if ok { 1 } else { 3 });
            OBSERVER.store(3, Ordering::Release);
        });
        ready_rx.recv().unwrap();
        OBSERVER.store(1, Ordering::Release);
        KILL_CHILD_BEFORE_BYTE.store(true, Ordering::Release);
        let spawned = force_fork("/usr/bin/true").spawn();
        let _ = observer.join();
        let _ = keep;
        panic!("fork returned after the child was killed before the handshake: {spawned:?}");
    }

    fn probe_failed_fork() {
        let dir = tempfile::tempdir().unwrap();
        let owned = track(std::fs::File::create(dir.path().join("lock")).unwrap());
        let (go_tx, go_rx) = mpsc::channel();
        let dropper = std::thread::spawn(move || {
            go_rx.recv().unwrap();
            drop(owned);
            fork_reap_ok()
        });
        let mut saved = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_NPROC, &mut saved) },
            0
        );
        let mut low = saved;
        low.rlim_cur = 1;
        assert!(low.rlim_cur <= low.rlim_max);
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NPROC, &low) }, 0);
        let spawned = force_fork("/usr/bin/true").spawn();
        // Darwin lowers `rlim_max` to the previous soft limit and then
        // rejects a restore that would raise that maximum (`EPERM`). Put the
        // soft limit back without asking for the old maximum.
        let mut now = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NPROC, &mut now) }, 0);
        now.rlim_cur = saved.rlim_cur.min(now.rlim_max);
        assert_eq!(
            unsafe { libc::setrlimit(libc::RLIMIT_NPROC, &now) },
            0,
            "restore RLIMIT_NPROC"
        );
        let err = spawned.expect_err("fork must fail under RLIMIT_NPROC");
        assert_eq!(
            err.raw_os_error(),
            Some(libc::EAGAIN),
            "fork failed with {err}"
        );
        go_tx.send(()).unwrap();
        assert!(
            dropper.join().unwrap(),
            "Drop and the next fork did not finish after a failed fork"
        );
    }

    fn reexec(kind: &str) -> (std::process::ExitStatus, Vec<u8>, u8) {
        let mut ends = [0; 2];
        assert_eq!(unsafe { libc::pipe(ends.as_mut_ptr()) }, 0);
        let name = match kind {
            "kill" => "flock_fork::tests::killed_child_releases_the_gate_before_abort",
            "eagain" => "flock_fork::tests::failed_fork_does_not_keep_the_gate",
            _ => unreachable!(),
        };
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.arg(name)
            .arg("--exact")
            .arg("--test-threads")
            .arg("1")
            .env("AEGIS_FLOCK_FORK_PROBE", kind)
            .env("AEGIS_FLOCK_FORK_PROOF", ends[1].to_string())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        unsafe { libc::close(ends[1]) };
        let flags = unsafe { libc::fcntl(ends[0], libc::F_GETFL) };
        assert!(flags >= 0);
        assert_eq!(
            unsafe { libc::fcntl(ends[0], libc::F_SETFL, flags | libc::O_NONBLOCK) },
            0
        );
        let start = Instant::now();
        let mut proof = 0u8;
        let mut saw = false;
        let status = loop {
            if !saw {
                let mut byte = [0u8; 1];
                let n = unsafe { libc::read(ends[0], byte.as_mut_ptr().cast(), 1) };
                if n == 1 {
                    proof = byte[0];
                    saw = true;
                }
            }
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if start.elapsed() > Duration::from_secs(20) {
                let _ = child.kill();
                let _ = child.wait();
                panic!("probe {kind} still running after 20s; proof={saw}:{proof}");
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        unsafe { libc::close(ends[0]) };
        let mut err = Vec::new();
        use std::io::Read;
        if let Some(mut stdout) = child.stdout.take() {
            let _ = stdout.read_to_end(&mut err);
        }
        if let Some(mut stderr) = child.stderr.take() {
            let _ = stderr.read_to_end(&mut err);
        }
        (status, err, if saw { proof } else { 0 })
    }

    #[test]
    fn killed_child_releases_the_gate_before_abort() {
        if std::env::var("AEGIS_FLOCK_FORK_PROBE").as_deref() == Ok("kill") {
            probe_killed_child();
        }
        let (status, err, proof) = reexec("kill");
        assert_eq!(
            proof,
            1,
            "observer did not drop and fork before abort; status={status:?} stderr={}",
            String::from_utf8_lossy(&err)
        );
        assert_eq!(
            status.signal(),
            Some(libc::SIGABRT),
            "parent did not abort after the killed child; status={status:?} stderr={}",
            String::from_utf8_lossy(&err)
        );
    }

    #[test]
    fn failed_fork_does_not_keep_the_gate() {
        if std::env::var("AEGIS_FLOCK_FORK_PROBE").as_deref() == Ok("eagain") {
            probe_failed_fork();
            return;
        }
        let (status, err, _) = reexec("eagain");
        assert!(
            status.success(),
            "failed fork held the gate; status={status:?} stderr={}",
            String::from_utf8_lossy(&err)
        );
    }
}
