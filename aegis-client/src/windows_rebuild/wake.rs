//! Ends a rebuild's waits when the physical path changes.
//!
//! Review i10 (fi12, 13 Dec 2026): after an address change the tunnel came
//! back 1.3–2.3 s after the new address turned Preferred. The address became
//! usable in the middle of a wait: the rebuild loop's 250 ms–1 s pause or the
//! relay confirmation's 1 s and 2 s pauses, so the next attempt started on
//! average ~1.8 s later.
//!
//! While a rebuild is under way (`arm` … `disarm`), a wait ends early only
//! after Windows reports an address, route or interface change *and* the
//! relays' paths (interface, source address, next hop) then read differently
//! from the last reading. The paths are read once per reported change, never
//! on a timer. Every wait still lasts at least [`MIN_GAP`], so an address
//! that flaps yields at most one attempt per 100 ms. Outside a rebuild a wait
//! is exactly as long as asked.
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

/// The shortest wait between two attempts, early end or not.
pub(crate) const MIN_GAP: Duration = Duration::from_millis(100);

/// Reads the relays' paths, one entry per relay.
pub(crate) type Probe = Arc<dyn Fn() -> Vec<String> + Send + Sync>;

#[derive(Default)]
struct Armed {
    probe: Option<Probe>,
    /// The paths at the last reading.
    paths: Vec<String>,
    /// How many changes the last reading has accounted for.
    checked: u64,
}

pub(crate) struct PathWake {
    events: Mutex<u64>,
    signal: Condvar,
    notify: tokio::sync::watch::Sender<u64>,
    armed: Mutex<Armed>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|error| error.into_inner())
}

impl PathWake {
    pub(crate) fn new() -> Self {
        Self {
            events: Mutex::new(0),
            signal: Condvar::new(),
            notify: tokio::sync::watch::channel(0).0,
            armed: Mutex::new(Armed::default()),
        }
    }

    /// Windows reported an address, route or interface change.
    pub(crate) fn note(&self) {
        let count = {
            let mut events = lock(&self.events);
            *events += 1;
            *events
        };
        self.signal.notify_all();
        self.notify.send_replace(count);
    }

    /// A rebuild begins: waits now end on a changed relay path.
    pub(crate) fn arm(&self, probe: Probe) {
        let checked = *lock(&self.events);
        let paths = probe();
        *lock(&self.armed) = Armed {
            probe: Some(probe),
            paths,
            checked,
        };
    }

    /// The tunnel is up again: waits are plain timers.
    pub(crate) fn disarm(&self) {
        *lock(&self.armed) = Armed::default();
    }

    /// Whether a change reported since the last reading moved a relay path.
    /// Reads the paths only when such a change was reported.
    fn moved(&self) -> bool {
        let events = *lock(&self.events);
        let mut armed = lock(&self.armed);
        let Some(probe) = armed.probe.clone() else {
            return false;
        };
        if armed.checked == events {
            return false;
        }
        armed.checked = events;
        let paths = probe();
        if paths == armed.paths {
            return false;
        }
        armed.paths = paths;
        true
    }

    /// Waits `pause` on this thread, or less once a relay path moved; never
    /// less than [`MIN_GAP`]. Returns early on `stop`. True when it ended for
    /// a moved path.
    pub(crate) fn pause_blocking(&self, pause: Duration, stop: &AtomicBool) -> bool {
        let start = Instant::now();
        let end = start + pause;
        let gap = start + MIN_GAP.min(pause);
        let mut seen = None;
        loop {
            if stop.load(Ordering::Acquire) {
                return false;
            }
            let now = Instant::now();
            let current = *lock(&self.events);
            if now >= gap && seen != Some(current) {
                seen = Some(current);
                if self.moved() {
                    return true;
                }
            }
            if now >= end {
                return false;
            }
            // The stop flag has no signal of its own: look every 50 ms.
            let until = if now < gap { gap } else { end };
            let slice = until
                .saturating_duration_since(now)
                .min(Duration::from_millis(50));
            let events = lock(&self.events);
            if now < gap || Some(*events) == seen {
                drop(self.signal.wait_timeout(events, slice));
            }
        }
    }

    /// As [`Self::pause_blocking`], on the async runtime; a dropped future
    /// stops it.
    pub(crate) async fn pause(&self, pause: Duration) -> bool {
        let start = tokio::time::Instant::now();
        let end = start + pause;
        tokio::time::sleep(MIN_GAP.min(pause)).await;
        let mut changes = self.notify.subscribe();
        loop {
            changes.borrow_and_update();
            if self.moved() {
                return true;
            }
            tokio::select! {
                _ = tokio::time::sleep_until(end) => return false,
                changed = changes.changed() => {
                    if changed.is_err() {
                        tokio::time::sleep_until(end).await;
                        return false;
                    }
                }
            }
        }
    }
}

/// The process's one wake, fed by Windows change notifications.
pub(crate) fn global() -> &'static PathWake {
    static WAKE: OnceLock<PathWake> = OnceLock::new();
    WAKE.get_or_init(PathWake::new)
}

/// Asks Windows, once per process, to report address, route and interface
/// changes to [`global`]. A refusal leaves every wait a plain timer.
#[cfg(windows)]
pub(crate) fn watch_changes() {
    static WATCHED: OnceLock<()> = OnceLock::new();
    WATCHED.get_or_init(os::register);
}

#[cfg(windows)]
mod os {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::{HANDLE, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        NotifyIpInterfaceChange, NotifyRouteChange2, NotifyUnicastIpAddressChange,
        MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW,
    };
    use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

    unsafe extern "system" fn address(
        _: *const c_void,
        _: *const MIB_UNICASTIPADDRESS_ROW,
        _: MIB_NOTIFICATION_TYPE,
    ) {
        super::global().note();
    }

    unsafe extern "system" fn route(
        _: *const c_void,
        _: *const MIB_IPFORWARD_ROW2,
        _: MIB_NOTIFICATION_TYPE,
    ) {
        super::global().note();
    }

    unsafe extern "system" fn interface(
        _: *const c_void,
        _: *const MIB_IPINTERFACE_ROW,
        _: MIB_NOTIFICATION_TYPE,
    ) {
        super::global().note();
    }

    /// The registrations live as long as the process; the callbacks touch
    /// only the process-wide wake, so no context outlives its owner.
    pub(super) fn register() {
        let mut handles: [HANDLE; 3] = [std::ptr::null_mut(); 3];
        // SAFETY: valid callbacks without context and writable handle slots.
        let results = unsafe {
            [
                NotifyUnicastIpAddressChange(
                    AF_UNSPEC,
                    Some(address),
                    std::ptr::null(),
                    false,
                    &mut handles[0],
                ),
                NotifyRouteChange2(
                    AF_UNSPEC,
                    Some(route),
                    std::ptr::null(),
                    false,
                    &mut handles[1],
                ),
                NotifyIpInterfaceChange(
                    AF_UNSPEC,
                    Some(interface),
                    std::ptr::null(),
                    false,
                    &mut handles[2],
                ),
            ]
        };
        for (what, result) in ["address", "route", "interface"].iter().zip(results) {
            if result != NO_ERROR {
                tracing::warn!(what, code = result, "network change notification refused");
            }
        }
    }
}

#[cfg(test)]
#[path = "wake_tests.rs"]
mod tests;
