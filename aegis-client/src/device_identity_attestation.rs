//! Qualification-only, post-durable observation. Not an authorization or signature.
//! No new key reads, public service, network dial, file log or product error path.
use super::{
    pin_text, sha, Operation, SavedResponse, Store, CA_TRANSITION, COMPLETED, REQUEST, RESPONSE,
};
use anyhow::{ensure, Result};
use serde::Serialize;
use std::os::unix::fs::MetadataExt;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Mutex, OnceLock,
};

#[path = "device_identity_attestation_transport.rs"]
mod transport;
use transport::{Channel, Config};

static SINK: OnceLock<Mutex<Option<Session>>> = OnceLock::new();
static FAILED: AtomicBool = AtomicBool::new(false);

#[derive(Serialize)]
struct Observation {
    schema: &'static str,
    evidence_scope: &'static str,
    plan_sha256: String,
    attempt_nonce: String,
    challenge: String,
    sequence: u64,
    pid: u32,
    observed_unix_secs: u64,
    predecessor_profile_sha256: String,
    successor_profile_sha256: String,
    public_pin_sha256: String,
    device_ca_sha256: String,
    certificate_pem_sha256: String,
    certificate_sha256: String,
    public_projection_struct_sha256: String,
    receipt_struct_sha256: String,
    transition_struct_sha256: String,
    issuer_generation: u64,
    browser_profile_id: Option<String>,
}

fn cleanup_is_complete(store: &Store) -> Result<()> {
    store.protected.revalidate()?;
    let completed = std::fs::symlink_metadata(store.path(COMPLETED))?;
    ensure!(
        completed.is_file()
            && completed.nlink() == 1
            && completed.mode() & 0o077 == 0
            && completed.uid() == unsafe { libc::geteuid() }
            && (1..=super::MAX_ONLINE).contains(&completed.len()),
        "qualification completed record"
    );
    for name in [REQUEST, RESPONSE, CA_TRANSITION] {
        ensure!(
            matches!(std::fs::symlink_metadata(store.path(name)), Err(e) if e.kind() == std::io::ErrorKind::NotFound),
            "qualification cleanup incomplete"
        );
    }
    Ok(())
}

fn snapshot(
    store: &Store,
    response: &SavedResponse,
    config: &Config,
    sequence: u64,
) -> Result<Vec<u8>> {
    config.validate(transport::now()?)?;
    ensure!(
        sequence > 0 && response.receipt.binding.operation == Operation::Renew,
        "qualification scope"
    );
    let statement = response
        .profile_transition
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("qualification scope"))?;
    ensure!(response.ca_transition.is_none(), "qualification scope");
    ensure!(
        statement.predecessor_profile_sha256 == config.predecessor_profile_sha256
            && statement.successor_profile_sha256 == config.successor_profile_sha256,
        "qualification target"
    );
    cleanup_is_complete(store)?;
    let record = store.record()?;
    let pin = pin_text(store)?;
    let ca = store.read("device-ca.pem")?;
    let certificate = store.read("device.pem")?;
    ensure!(
        pin == statement.successor_profile_sha256
            && sha(&ca) == statement.ca_sha256
            && record.device_ca_sha256 == statement.ca_sha256
            && record.phase == "ready"
            && record.certificate_sha256.as_deref()
                == Some(response.receipt.certificate_sha256.as_str())
            && certificate.as_slice() == response.receipt.certificate_pem.as_bytes(),
        "qualification readback"
    );
    if let Some(binding) = record.browser_profile_binding.as_ref() {
        ensure!(
            binding.profile_sha256() == pin,
            "qualification browser binding"
        );
    }
    // Deliberately excludes device_id, CSR, pending request and all private material.
    let projection = serde_json::json!({"version": record.version, "phase": record.phase,
        "ca_sha256": record.device_ca_sha256, "certificate_sha256": record.certificate_sha256,
        "browser_binding": record.browser_profile_binding.as_ref()});
    let frame = Observation {
        schema: "aegis_qualification_profile_completion_v0",
        evidence_scope: "post_completed_cleanup_under_store_lock_not_fresh_authorization",
        plan_sha256: config.plan_sha256.clone(),
        attempt_nonce: config.attempt_nonce.clone(),
        challenge: config.challenge.clone(),
        sequence,
        pid: std::process::id(),
        observed_unix_secs: transport::now()?,
        predecessor_profile_sha256: statement.predecessor_profile_sha256.clone(),
        successor_profile_sha256: statement.successor_profile_sha256.clone(),
        public_pin_sha256: pin,
        device_ca_sha256: sha(&ca),
        certificate_pem_sha256: sha(&certificate),
        certificate_sha256: response.receipt.certificate_sha256.clone(),
        public_projection_struct_sha256: sha(&serde_json::to_vec(&projection)?),
        receipt_struct_sha256: sha(&serde_json::to_vec(&response.receipt)?),
        transition_struct_sha256: sha(&serde_json::to_vec(statement)?),
        issuer_generation: response.receipt.issued_generation,
        browser_profile_id: record
            .browser_profile_binding
            .as_ref()
            .map(|v| v.browser_profile_id().to_owned()),
    };
    store.protected.revalidate()?;
    let bytes = serde_json::to_vec(&frame)?;
    ensure!(
        bytes.len() <= transport::MAX_FRAME,
        "qualification frame bound"
    );
    Ok(bytes)
}

struct Session {
    config: Config,
    channel: Channel,
    sequence: u64,
}

impl Session {
    fn from_environment() -> Result<Option<Self>> {
        let Some(value) = std::env::var_os("AEGIS_QUAL_COMPLETION_CONFIG_FD") else {
            return Ok(None);
        };
        let fd: i32 = value
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("qualification descriptor"))?
            .parse()?;
        let config = Config::from_sealed_fd(fd)?;
        let channel = Channel::new(&config)?;
        Ok(Some(Self {
            config,
            channel,
            sequence: 0,
        }))
    }

    fn observe(&mut self, store: &Store, response: &SavedResponse) -> Result<()> {
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("qualification sequence"))?;
        self.channel
            .send(&snapshot(store, response, &self.config, self.sequence)?)
    }
}

pub(super) fn after_completion(store: &Store, response: &SavedResponse) {
    if response.receipt.binding.operation != Operation::Renew
        || response.profile_transition.is_none()
    {
        return;
    }
    #[cfg(test)]
    if test_support::dispatch(store, response) {
        return;
    }
    if FAILED.load(Ordering::Relaxed) {
        return;
    }
    let state = SINK.get_or_init(|| {
        let session = Session::from_environment().unwrap_or_else(|_| {
            FAILED.store(true, Ordering::Relaxed);
            None
        });
        Mutex::new(session)
    });
    let Ok(mut state) = state.try_lock() else {
        FAILED.store(true, Ordering::Relaxed);
        return;
    };
    let Some(session) = state.as_mut() else {
        return;
    };
    if session.observe(store, response).is_err() {
        // Never turn a completed transaction into an apparent renewal failure.
        // The qualification collector must refuse missing/gapped evidence.
        FAILED.store(true, Ordering::Relaxed);
    }
}

#[cfg(test)]
#[path = "device_identity_attestation_test_support.rs"]
mod test_support;

#[cfg(test)]
pub(super) use test_support::{capture, public_frame};
