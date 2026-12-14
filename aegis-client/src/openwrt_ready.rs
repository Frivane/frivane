//! Локальная готовность OpenWrt. Маркер не доказывает доступность сервера.
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

/// Клиент запущен службой шлюза OpenWrt (procd задаёт AEGIS_OPENWRT_READY=1).
pub(crate) fn gateway() -> bool {
    std::env::var_os("AEGIS_OPENWRT_READY").as_deref() == Some(std::ffi::OsStr::new("1"))
}

pub(crate) fn notify() -> io::Result<()> {
    if !gateway() {
        return Ok(());
    }
    let stat = fs::read_to_string("/proc/self/stat")?;
    let start_time = stat
        .rsplit_once(") ")
        .and_then(|(_, tail)| tail.split_whitespace().nth(19))
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| io::Error::other("client start identity unavailable"))?;
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    publish(
        Path::new("/var/run/aegis/client"),
        std::process::id(),
        start_time,
        boot.trim(),
    )
}

pub(crate) fn publish(directory: &Path, pid: u32, start_time: u64, boot: &str) -> io::Result<()> {
    let meta = fs::symlink_metadata(directory)?;
    // SAFETY: geteuid не принимает указателей и не меняет состояние процесса.
    let uid = unsafe { libc::geteuid() };
    if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o077 != 0 {
        return Err(io::Error::other("unsafe readiness directory"));
    }
    let temporary = directory.join(format!(".ready-{pid}.tmp"));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&temporary)?;
    let value = serde_json::json!({"pid":pid,"start_time":start_time,"boot_id":boot});
    let result = (|| {
        file.write_all(value.to_string().as_bytes())?;
        file.sync_all()?;
        fs::rename(&temporary, directory.join("ready.json"))
    })();
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}
