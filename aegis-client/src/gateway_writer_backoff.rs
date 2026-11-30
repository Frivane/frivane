//! Protected, boot/identity-bound retry reservation, durable before networking.
use super::{custody, flow::Issuance};
use anyhow::{ensure, Result};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

const ROOT: &str = "/run/aegis-gateway-renewal";
const STATE: &str = "/run/aegis-gateway-renewal/retry.json";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Retry {
    version: u8,
    binding: String,
    failures: u32,
    delay_secs: u64,
    next_attempt: u64,
}

fn root() -> Result<()> {
    let path = Path::new(ROOT);
    let row = fs::symlink_metadata(path)?;
    ensure!(
        path.canonicalize()? == path
            && row.is_dir()
            && row.uid() == 0
            && row.mode() & 0o7777 == 0o700,
        "gateway retry directory custody refused"
    );
    for parent in path.ancestors().skip(1) {
        let row = fs::symlink_metadata(parent)?;
        ensure!(
            row.is_dir() && row.uid() == 0 && row.mode() & 0o022 == 0,
            "gateway retry ancestry refused"
        );
    }
    Ok(())
}

fn load() -> Result<Option<Retry>> {
    root()?;
    match fs::symlink_metadata(STATE) {
        Ok(row) => {
            ensure!(
                row.mode() & 0o7777 == 0o600,
                "gateway retry state mode refused"
            );
            let state: Retry = serde_json::from_slice(&custody::read(Path::new(STATE), 4096)?)?;
            ensure!(
                state.version == 1
                    && state.failures <= 32
                    && state.binding.len() == 64
                    && state.binding.bytes().all(|b| b.is_ascii_hexdigit()),
                "gateway retry record refused"
            );
            ensure!(
                (state.failures == 0 && state.delay_secs == 0 && state.next_attempt == 0)
                    || (state.failures > 0 && (1..=2160).contains(&state.delay_secs)),
                "gateway retry delay refused"
            );
            Ok(Some(state))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn save(state: &Retry) -> Result<()> {
    root()?;
    if let Ok(row) = fs::symlink_metadata(STATE) {
        ensure!(
            row.is_file() && row.uid() == 0 && row.nlink() == 1 && row.mode() & 0o7777 == 0o600,
            "gateway retry destination custody refused"
        );
    }
    let temporary = Path::new(ROOT).join("retry.json.write");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&temporary)?;
    let before = file.metadata()?;
    let result = (|| -> Result<()> {
        file.write_all(&serde_json::to_vec(state)?)?;
        file.sync_all()?;
        fs::rename(&temporary, STATE)?;
        fs::File::open(ROOT)?.sync_all()?;
        Ok(())
    })();
    if result.is_err()
        && fs::symlink_metadata(&temporary)
            .is_ok_and(|m| m.dev() == before.dev() && m.ino() == before.ino())
    {
        let _ = fs::remove_file(temporary);
    }
    result
}

fn reserve(
    previous: Option<Retry>,
    binding: &str,
    facts: &Issuance,
    unit: f64,
    persist: impl FnOnce(&Retry) -> Result<()>,
) -> Result<bool> {
    let previous = previous.filter(|state| state.binding == binding);
    if previous
        .as_ref()
        .is_some_and(|state| facts.now < state.next_attempt)
    {
        return Ok(false);
    }
    let failures = previous.map_or(1, |state| state.failures.saturating_add(1).min(32));
    let delay = aegis_client::online_renewal_schedule::retry_delay_secs(
        facts.not_before,
        facts.not_after,
        failures,
        unit,
    );
    let state = Retry {
        version: 1,
        binding: binding.into(),
        failures,
        delay_secs: delay,
        next_attempt: facts.now.saturating_add(125).saturating_add(delay),
    };
    persist(&state)?;
    Ok(true)
}

pub(super) fn attempt_due(binding: &str, facts: &Issuance) -> Result<bool> {
    let previous = load()?;
    let mut random = [0u8; 8];
    rand::rngs::OsRng
        .try_fill_bytes(&mut random)
        .map_err(|_| anyhow::anyhow!("gateway retry entropy unavailable"))?;
    let unit = u64::from_le_bytes(random) as f64 / u64::MAX as f64;
    reserve(previous, binding, facts, unit, save)
}

pub(super) fn succeeded(binding: &str) -> Result<()> {
    save(&Retry {
        version: 1,
        binding: binding.into(),
        failures: 0,
        delay_secs: 0,
        next_attempt: 0,
    })
}

fn failed_at(mut state: Retry, now: u64) -> Retry {
    state.next_attempt = now.saturating_add(state.delay_secs);
    state
}

pub(super) fn failed(binding: &str, now: u64) -> Result<()> {
    let state = load()?.ok_or_else(|| anyhow::anyhow!("gateway retry reservation absent"))?;
    ensure!(
        state.binding == binding && state.failures > 0,
        "gateway retry reservation changed"
    );
    save(&failed_at(state, now))
}

#[cfg(test)]
#[path = "gateway_writer_backoff_tests.rs"]
mod tests;
