#[cfg(unix)]
use std::io;

#[cfg(unix)]
pub(super) struct Sample {
    pub wall: u64,
    pub boot_secs: u64,
    pub boot_id: String,
}

pub(super) fn boot_id(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit() && !b.is_ascii_uppercase()
            }
        })
}

#[cfg(target_os = "linux")]
pub(super) fn sample() -> io::Result<Sample> {
    use std::io::Read;
    let mut text = String::new();
    std::fs::File::open("/proc/sys/kernel/random/boot_id")?
        .take(65)
        .read_to_string(&mut text)?;
    let id = text.trim().to_owned();
    if !boot_id(&id) {
        return Err(io::Error::other("boot identity unavailable"));
    }
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Sample {
        wall: aegis_core::secure_channel::registry::unix_now()?,
        boot_secs: u64::try_from(ts.tv_sec).map_err(|_| io::Error::other("invalid boot clock"))?,
        boot_id: id,
    })
}

#[cfg(all(unix, not(target_os = "linux")))]
pub(super) fn sample() -> io::Result<Sample> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "route grace continuity requires Linux BOOTTIME and boot ID",
    ))
}
