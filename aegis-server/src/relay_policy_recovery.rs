//! Explicit operator recovery, independent of relay and authority listeners.
use aegis_core::secure_channel::registry::{self, DeviceRegistry, RegistryTransaction};
use anyhow::{ensure, Context};
use serde::Serialize;
use std::{io, path::Path};

#[derive(Debug, Serialize)]
pub(super) struct RecoveryReport {
    event_code: &'static str,
    applied: bool,
    selected_generation: u64,
    selected_snapshot_sha256: String,
    new_generation: u64,
    issued_at_unix_secs: u64,
    expires_at_unix_secs: u64,
    distribution_confirmed: bool,
    live_relay_acknowledgements_confirmed: bool,
}

fn prepare(
    selected: &DeviceRegistry,
    ttl: u64,
    expected_now: u64,
    now: u64,
) -> anyhow::Result<(DeviceRegistry, RecoveryReport)> {
    ensure!(
        expected_now != 0 && now.abs_diff(expected_now) <= 60,
        "recovery clock differs from operator UTC by more than 60 seconds"
    );
    ensure!(
        selected.version == 2,
        "policy recovery requires an existing v2 policy"
    );
    let mut next = selected.clone();
    next.refresh_validity(now, ttl)?;
    let validity = next.validity.context("missing recovery validity")?;
    let report = RecoveryReport {
        event_code: "relay_policy_recovery",
        applied: false,
        selected_generation: selected.generation,
        selected_snapshot_sha256: hex::encode(registry::registry_digest(selected)?),
        new_generation: next.generation,
        issued_at_unix_secs: validity.issued_at_unix_secs,
        expires_at_unix_secs: validity.expires_at_unix_secs,
        distribution_confirmed: false,
        live_relay_acknowledgements_confirmed: false,
    };
    Ok((next, report))
}

pub(super) fn recover(
    path: &Path,
    ttl: u64,
    expected_now: u64,
    expected_sha256: Option<&str>,
    apply: bool,
    clock: impl Fn() -> io::Result<u64>,
) -> anyhow::Result<RecoveryReport> {
    if !apply {
        let selected = registry::inspect_recovery_snapshot(path)?;
        return Ok(prepare(&selected, ttl, expected_now, clock()?)?.1);
    }
    let expected =
        expected_sha256.context("--apply requires --expected-snapshot-sha256 from dry-run")?;
    let transaction = RegistryTransaction::begin(path)?;
    let now = clock()?;
    ensure!(
        expected_now != 0 && now.abs_diff(expected_now) <= 60,
        "recovery clock differs from operator UTC by more than 60 seconds"
    );
    if let Some((predecessor_generation, finished)) =
        transaction.resume_committed_refresh(expected)?
    {
        let validity = finished.validity.context("missing recovery validity")?;
        return Ok(RecoveryReport {
            event_code: "relay_policy_recovery",
            applied: true,
            selected_generation: predecessor_generation,
            selected_snapshot_sha256: expected.to_owned(),
            new_generation: finished.generation,
            issued_at_unix_secs: validity.issued_at_unix_secs,
            expires_at_unix_secs: validity.expires_at_unix_secs,
            distribution_confirmed: false,
            live_relay_acknowledgements_confirmed: false,
        });
    }
    let selected = transaction.recovery_snapshot()?;
    // Validate time, TTL, generation exhaustion and selection before even
    // completing the interrupted publication. No expired runtime is constructed.
    let (_, report) = prepare(&selected, ttl, expected_now, clock()?)?;
    ensure!(
        report.selected_snapshot_sha256 == expected,
        "policy recovery selection changed"
    );
    transaction.recover_snapshot(expected)?;
    // Sample again after disk I/O; never grant validity from an earlier clock.
    let (next, mut report) = prepare(&selected, ttl, expected_now, clock()?)?;
    transaction.save(path, &next, false)?;
    report.applied = true;
    Ok(report)
}

#[cfg(all(test, unix))]
#[path = "relay_policy_recovery_tests.rs"]
mod tests;
