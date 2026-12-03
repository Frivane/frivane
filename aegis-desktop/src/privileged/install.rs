use super::{process, store::Store};
use crate::{
    model::{install_complete, State, Step},
    Result, BUNDLE, RELEASE,
};
use std::fs;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

const LOG: &str = "/var/log/aegis-desktop-install.log";
const UNIT: &str = "aegis-desktop-install.service";

pub fn advance(store: &Store, state: &mut State) -> Result<()> {
    if state.step == Step::Installing {
        return finish(store, state);
    }
    // Never reuse an attempt's log or reset a failed unit automatically.
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(LOG)?;
    file.sync_all()?;
    state.step = Step::Installing;
    store.save(state)?;
    let script = format!("{RELEASE}/install.sh");
    let result = process::run(
        "/usr/bin/systemd-run",
        &[
            "--unit=aegis-desktop-install",
            "--wait",
            "-p",
            "StandardOutput=file:/var/log/aegis-desktop-install.log",
            "-p",
            "StandardError=append:/var/log/aegis-desktop-install.log",
            "/bin/bash",
            &script,
            "client",
            "--upgrade",
            "--bundle",
            BUNDLE,
            "--device-id",
            &state.device_id,
            "--profile",
            "full-wide-tun",
        ],
    );
    if let Err(error) = result {
        return Err(format!("{}{error}", log()?).into());
    }
    // --wait's successful exit is this invocation's completion receipt even
    // when systemd has already collected the now-inactive transient unit.
    if !log()?.contains("Device full-wide installation completed") {
        return Err("installer exited without its completion receipt".into());
    }
    state.step = Step::Installed;
    store.save(state)
}

fn finish(store: &Store, state: &mut State) -> Result<()> {
    let shown = process::run(
        "/usr/bin/systemctl",
        &[
            "show",
            UNIT,
            "-p",
            "ActiveState",
            "-p",
            "Result",
            "-p",
            "ExecMainStatus",
        ],
    )?;
    let log = log()?;
    if !install_complete(&shown, &log) {
        return Err(format!(
            "{log}\n{shown}\nInstallation is incomplete; retained identity must not be replaced."
        )
        .into());
    }
    state.step = Step::Installed;
    store.save(state)
}

fn log() -> Result<String> {
    use std::io::Read;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(LOG)?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.uid() != 0
        || meta.nlink() != 1
        || meta.mode() & 0o077 != 0
        || meta.len() > 16 << 20
    {
        return Err("unsafe installer log".into());
    }
    let mut text = String::new();
    file.take((16 << 20) + 1).read_to_string(&mut text)?;
    if text.len() > 16 << 20 {
        return Err("installer log oversized".into());
    }
    Ok(text)
}

pub fn cleanup_log() -> Result<()> {
    if !std::path::Path::new(LOG).exists() {
        return Ok(());
    }
    log()?;
    fs::remove_file(LOG)?;
    Ok(())
}
