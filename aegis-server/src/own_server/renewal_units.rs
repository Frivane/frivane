//! Signed-binary-owned renewal timer installation, separate from legacy installer.
use super::renewal_boot;
use anyhow::{ensure, Result};
use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
pub(super) const SERVICE: &str = "aegis-own-leaf-renewal.service";
pub(super) const TIMER: &str = "aegis-own-leaf-renewal.timer";

fn bodies() -> (&'static str, &'static str) {
    (
        "[Unit]\nDescription=Renew AEGIS own-server public leaf\n\
[Service]\nType=oneshot\nUser=root\nGroup=root\nUMask=0077\n\
ExecStart=/opt/aegis-own/bin/aegis-server own-server renew-leaf\n\
TimeoutStartSec=45s\nNoNewPrivileges=true\nProtectSystem=strict\nProtectHome=true\n\
PrivateTmp=true\nPrivateNetwork=true\nCapabilityBoundingSet=CAP_CHOWN\n\
ReadWritePaths=/etc/aegis-own /run/aegis-own.lock\nRestrictAddressFamilies=AF_UNIX\n",
        "[Unit]\nDescription=Check AEGIS own-server leaf renewal\n\
[Timer]\nOnBootSec=2min\nOnCalendar=*-*-* 0/6:00:00\n\
RandomizedDelaySec=120s\nPersistent=true\nUnit=aegis-own-leaf-renewal.service\n\
[Install]\nWantedBy=timers.target\n",
    )
}

pub(super) fn timer_activation(defer_start: bool) -> &'static [&'static str] {
    if defer_start {
        &["enable", TIMER]
    } else {
        &["enable", "--now", TIMER]
    }
}

pub(super) fn install(defer_start: bool) -> Result<serde_json::Value> {
    let _lock = super::renewal_job::lock()?;
    let installed = super::installed::load()?;
    super::renewal_job::validate_layout(&installed)?;
    let (service, timer) = bodies();
    // A server installed before the boot file gets it on its next update or
    // invitation; its units are already exactly these.
    let boot = Path::new(renewal_boot::DIRECTORY);
    renewal_boot::ensure_directory(boot)?;
    ensure_file(
        &boot.join(renewal_boot::FILE),
        renewal_boot::BODY.as_bytes(),
    )?;
    let units = Path::new("/etc/systemd/system");
    ensure_file(&units.join(SERVICE), service.as_bytes())?;
    ensure_file(&units.join(TIMER), timer.as_bytes())?;
    systemctl(&["daemon-reload"])?;
    systemctl(timer_activation(defer_start))?;
    Ok(
        serde_json::json!({"schema":super::SCHEMA,"action":"configure-certificate-renewal",
        "enabled":true,"installed_acceptance":false}),
    )
}

fn ensure_file(path: &Path, expected: &[u8]) -> Result<()> {
    let parent = aegis_core::secret_file::trusted_parent(path)?;
    match fs::symlink_metadata(path) {
        Ok(_) => {
            ensure!(
                super::installed::read(path, 8192)? == expected,
                "renewal unit differs; explicit repair required"
            );
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut stage = tempfile::NamedTempFile::new_in(parent)?;
            stage
                .as_file()
                .set_permissions(fs::Permissions::from_mode(0o644))?;
            stage.write_all(expected)?;
            stage.as_file().sync_all()?;
            stage.persist_noclobber(path)?;
            aegis_core::secret_file::sync_directory(path.parent().unwrap())?;
        }
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

fn systemctl(args: &[&str]) -> Result<()> {
    let mut child = Command::new("/usr/bin/systemctl")
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("SYSTEMD_PAGER", "")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(status) = child.try_wait()? {
            ensure!(status.success(), "renewal timer systemctl operation failed");
            return Ok(());
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            anyhow::bail!("renewal timer systemctl operation timed out");
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[cfg(test)]
mod tests;
