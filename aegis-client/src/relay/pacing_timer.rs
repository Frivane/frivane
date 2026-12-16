//! Pauses of the relay pacing policy (`policy::maybe_delay` and
//! `policy::copy_with_policy`).
//!
//! The pauses belong to the traffic shape a surface profile declares: 0–5 ms
//! plus jitter after each 12–20 KiB chunk. Windows ends a tokio sleep at its
//! timer tick (15.6 ms), so a 2 ms pause took 15.6 ms. An upload through the
//! gRPC carrier then moved one chunk per tick, about 1 MB/s per flow on
//! x86_64 against 11 MB/s direct (x64-live-18 to -20), and its shape was no
//! longer the profile's. On Windows the pauses therefore run on a thread of
//! their own that waits on a high-resolution waitable timer
//! (`CREATE_WAITABLE_TIMER_HIGH_RESOLUTION`, Windows 10 1803 and later). That
//! timer is the process's own: the system timer resolution is not changed
//! (no `timeBeginPeriod`). Elsewhere tokio's timer keeps to the profile and is
//! used unchanged.
use std::time::Duration;

/// Wait `duration` as the pacing policy ordered it.
pub(super) async fn pause(duration: Duration) {
    if duration.is_zero() {
        return;
    }
    #[cfg(windows)]
    precise::pause(duration).await;
    #[cfg(not(windows))]
    tokio::time::sleep(duration).await;
}

#[cfg(all(windows, test))]
pub(super) use precise::high_resolution;

/// A pause on the system's ordinary timer that never ends before `duration`:
/// sleep until the due time, and again for what is left if a wake came early.
/// Where the timer ticks (Windows without the high-resolution timer: 15.6 ms),
/// a pause shorter than a tick therefore lasts to the next tick: longer than
/// ordered is allowed, shorter is not (review R3, 13 Dec 2026; the mode it
/// replaces slept 0 ms in most pauses to keep the mean).
#[cfg_attr(not(windows), allow(dead_code))]
pub(super) async fn coarse_pause(duration: Duration) {
    let due = tokio::time::Instant::now() + duration;
    loop {
        tokio::time::sleep_until(due).await;
        if tokio::time::Instant::now() >= due {
            return;
        }
    }
}

#[cfg(windows)]
mod precise {
    use std::cmp::Ordering;
    use std::collections::BinaryHeap;
    use std::sync::{mpsc, OnceLock};
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE};
    use windows_sys::Win32::System::Threading::{
        CreateEventW, CreateWaitableTimerExW, SetEvent, SetWaitableTimer, WaitForMultipleObjects,
        CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, INFINITE, TIMER_ALL_ACCESS,
    };

    #[derive(Clone, Copy)]
    struct Handle(HANDLE);
    // SAFETY: kernel object handles may be used from any thread.
    unsafe impl Send for Handle {}
    unsafe impl Sync for Handle {}

    struct Request {
        due: Instant,
        done: tokio::sync::oneshot::Sender<()>,
    }

    impl PartialEq for Request {
        fn eq(&self, other: &Self) -> bool {
            self.due == other.due
        }
    }
    impl Eq for Request {}
    impl PartialOrd for Request {
        fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
            Some(self.cmp(other))
        }
    }
    impl Ord for Request {
        // The earliest pause first in a max-heap.
        fn cmp(&self, other: &Self) -> Ordering {
            other.due.cmp(&self.due)
        }
    }

    enum Mode {
        Precise {
            requests: mpsc::Sender<Request>,
            wake: Handle,
        },
        /// No high-resolution timer: each pause runs on the ordinary timer,
        /// to the next tick at most (`super::coarse_pause`).
        Coarse,
    }

    static MODE: OnceLock<Mode> = OnceLock::new();

    /// Whether pauses run on the high-resolution timer.
    #[cfg(test)]
    pub(in crate::relay) fn high_resolution() -> bool {
        matches!(MODE.get_or_init(start), Mode::Precise { .. })
    }

    pub(super) async fn pause(duration: Duration) {
        match MODE.get_or_init(start) {
            Mode::Precise { requests, wake } => {
                let (done, finished) = tokio::sync::oneshot::channel();
                let request = Request {
                    due: Instant::now() + duration,
                    done,
                };
                if requests.send(request).is_ok() {
                    // SAFETY: a live auto-reset event owned by the timer thread.
                    unsafe { SetEvent(wake.0) };
                    if finished.await.is_ok() {
                        return;
                    }
                }
                super::coarse_pause(duration).await;
            }
            Mode::Coarse => super::coarse_pause(duration).await,
        }
    }

    fn start() -> Mode {
        // SAFETY: no attributes and no name; the handle is checked below.
        let timer = unsafe {
            CreateWaitableTimerExW(
                std::ptr::null(),
                std::ptr::null(),
                CREATE_WAITABLE_TIMER_HIGH_RESOLUTION,
                TIMER_ALL_ACCESS,
            )
        };
        if timer.is_null() {
            // SAFETY: reads the calling thread's last error.
            let error = unsafe { GetLastError() };
            return coarse(format_args!(
                "high-resolution timer unavailable (error {error})"
            ));
        }
        // SAFETY: an unnamed auto-reset event, initially unsignalled.
        let wake = unsafe { CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) };
        if wake.is_null() {
            // SAFETY: the timer handle created above.
            unsafe { CloseHandle(timer) };
            return coarse(format_args!("no wake event"));
        }
        let (requests, waiting) = mpsc::channel();
        let (timer, wake) = (Handle(timer), Handle(wake));
        let spawned = std::thread::Builder::new()
            .name("relay-pacing".into())
            .spawn(move || run(timer, wake, waiting));
        if spawned.is_err() {
            // SAFETY: both handles created above and not shared yet.
            unsafe {
                CloseHandle(timer.0);
                CloseHandle(wake.0);
            }
            return coarse(format_args!("no timer thread"));
        }
        Mode::Precise { requests, wake }
    }

    fn coarse(why: std::fmt::Arguments<'_>) -> Mode {
        tracing::warn!(
            "relay pacing: {why}; pauses run to the next 15.6 ms timer tick, never shorter than ordered"
        );
        Mode::Coarse
    }

    /// The timer thread: wakes each pause at its due time. It lives as long
    /// as the process; its handles close with it.
    fn run(timer: Handle, wake: Handle, waiting: mpsc::Receiver<Request>) {
        let mut due = BinaryHeap::new();
        loop {
            loop {
                match waiting.try_recv() {
                    Ok(request) => due.push(request),
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => return,
                }
            }
            let now = Instant::now();
            while due.peek().is_some_and(|next: &Request| next.due <= now) {
                if let Some(request) = due.pop() {
                    let _ = request.done.send(());
                }
            }
            let (count, timeout) = match due.peek() {
                None => (1, INFINITE),
                Some(next) => {
                    let left = next.due - now;
                    // Relative due time in 100 ns units is negative.
                    let relative =
                        -i64::try_from((left.as_nanos() / 100).max(1)).unwrap_or(i64::MAX);
                    // SAFETY: a live timer; no completion routine.
                    let armed = unsafe {
                        SetWaitableTimer(timer.0, &relative, 0, None, std::ptr::null(), 0)
                    } != 0;
                    if armed {
                        (2, INFINITE)
                    } else {
                        let millis = left.as_micros().div_ceil(1000).max(1);
                        (1, u32::try_from(millis).unwrap_or(INFINITE - 1))
                    }
                }
            };
            let handles = [wake.0, timer.0];
            // SAFETY: `count` live handles from the array above.
            unsafe { WaitForMultipleObjects(count, handles.as_ptr(), 0, timeout) };
        }
    }
}

#[cfg(test)]
#[path = "pacing_timer_tests.rs"]
mod tests;
