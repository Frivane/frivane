//! Capture the local civil time once, before the event enters the ring.
pub(super) fn local_seconds() -> Option<u32> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    let timestamp = libc::time_t::try_from(now.as_secs()).ok()?;
    let mut time = std::mem::MaybeUninit::<libc::tm>::uninit();
    // SAFETY: the input is live and the output has space for one tm.
    #[cfg(unix)]
    let success = unsafe { !libc::localtime_r(&timestamp, time.as_mut_ptr()).is_null() };
    // SAFETY: same contract, with the output first on Windows.
    #[cfg(windows)]
    let success = unsafe { libc::localtime_s(time.as_mut_ptr(), &timestamp) == 0 };
    if !success {
        return None;
    }
    // SAFETY: successful conversion initialized the entire tm.
    let time = unsafe { time.assume_init() };
    u32::try_from(time.tm_hour * 3600 + time.tm_min * 60 + time.tm_sec.min(59)).ok()
}
