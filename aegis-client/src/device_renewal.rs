//! Owner of an installed online identity for one client process. Startup
//! recovers/renews and requires a live targetless relay ACK before capture
//! and readiness can proceed. Afterwards two renewal policies exist:
//!
//! - `AtStart` (gateway data plane, macOS worker): renewal only while
//!   ingress is stopped. A due or journaled renewal makes the monitor request
//!   a process restart.
//! - `InSession` (Linux and Windows clients, audit 32): a renewer task renews
//!   at two thirds of the lifetime inside the running session, through the
//!   same pinned enrollment carrier as startup, and retries a failure with a
//!   growing pause. A failed renewal keeps the still-valid certificate and
//!   the session; the monitor stops the session for the real expiry, and a
//!   completed renewal asks for the authenticated restart that adopts it.
use crate::{device_bundle::online::OnlineProfile, device_identity::store};
use aegis_client::{
    browser_profile_admission::BrowserProfileSession,
    observed_policy_ack::ObservedPolicyAck,
    online_ack_observation::{observe_policy_ack, ObservationFailure},
    online_expectation::OnlineExpectation,
    online_renewal_plan::{after_protected_status, RenewalPlan},
    online_renewal_schedule::{self as schedule, CertificateWarning},
    online_session_observation::OnlineSessionObservation,
    runtime_event_stream,
    runtime_events::RuntimeEventCode,
    session_expiry::SessionExpiry,
};
use aegis_core::{
    secure_channel::{enrollment::protocol::Operation, registry},
    Settings,
};
use anyhow::{ensure, Context, Result};
use std::{
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
#[cfg(target_os = "linux")]
use tokio::time::Instant;

/// Who renews the installed identity after startup (module comment).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RenewalMode {
    AtStart,
    InSession,
}

/// The relay gave no policy ACK at start-up. The cause is below it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RelayUnconfirmed;

impl std::fmt::Display for RelayUnconfirmed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("live relay policy has not confirmed this device; ingress remains blocked")
    }
}

struct Prepared {
    bundle: PathBuf,
    identity: PathBuf,
    profile: OnlineProfile,
    settings: Settings,
    expected: OnlineExpectation,
    mode: RenewalMode,
    /// After a failed startup renewal: the next in-session attempt (Unix s).
    retry_after: Option<u64>,
}

/// Session end after an in-session renewal completed; the restart adopts it.
pub(crate) const CERTIFICATE_RENEWED: &str =
    "device certificate renewed; authenticated restart required to adopt it";
/// Session end at the real expiry of the installed certificate.
pub(crate) const CERTIFICATE_EXPIRED: &str =
    "device certificate expired; the tunnel is stopped until the device is enrolled again";
/// The longest one in-session renewal attempt (three bounded exchanges).
const RENEWAL_ATTEMPT_BUDGET: Duration = Duration::from_secs(120);

/// Every check of the protected identity store in this process (the
/// periodic monitor, every lease heartbeat, readiness and the gateway ACK
/// refresh) opens the store, which takes its exclusive non-blocking lock.
/// Two concurrent opens in one process would make one of them see "busy" and
/// report a false renewal/recovery condition, closing a healthy gateway (KVM
/// r2). Serialize them here. The in-session renewer's store writes (request,
/// proof, accepted receipt) take the same lock, one short synchronous call at
/// a time, never across an await.
static PROTECTED_READS: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub(crate) fn with_protected_reads<T>(read: impl FnOnce() -> T) -> T {
    let _held = PROTECTED_READS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    read()
}

#[cfg(any(target_os = "linux", all(test, unix)))]
fn require_gateway_online_issuance(expected: &OnlineExpectation) -> Result<()> {
    ensure!(
        expected.issued_generation.is_some() && expected.snapshot_sha256.is_some(),
        "gateway requires completed online issuance before data admission"
    );
    Ok(())
}

/// Read-only config validation. A pending transaction remains for explicit
/// startup recovery; this function neither repairs it nor opens a connection.
pub(crate) fn validate(bundle: Option<&Path>, settings: &Settings) -> Result<()> {
    if let Some(bundle) = bundle {
        let _ = OnlineProfile::for_runtime(bundle, settings)?;
    }
    Ok(())
}

/// The stopped-ingress identity owner may replay an authenticated retained
/// RESPONSE before strict runtime admission. A read-only gateway or config
/// validation never calls this path. No request, dial or listener is opened.
pub(crate) fn recover_pending_before_runtime(bundle: &Path, settings: &Settings) -> Result<()> {
    let identity = OnlineProfile::validate_before_recovery(bundle, settings)?;
    // The preflight above authenticated the public ID against these settings.
    // Check the selected backend and every configured route before replay can
    // advance the protected pin/record or consume a retained response.
    let _browser_profile_session = BrowserProfileSession::admit_relay(
        settings.relay.browser_profile_id.as_deref(),
        &settings.relay,
    )
    .map_err(anyhow::Error::msg)?;
    if let Some(completed) =
        store::resume_online_response_for_bundle(&identity, bundle, registry::unix_now()?)?
    {
        ensure!(
            completed.certificate_valid_now,
            "recovered device certificate expired"
        );
    }
    let _ = OnlineProfile::for_runtime(bundle, settings)?;
    Ok(())
}

/// An explicit browser identity is accepted only from the installed, pinned
/// public bundle. This runs before the owned-control branch or any broker/dial.
/// Old configs without an ID retain their existing startup path.
pub(crate) fn browser_profile_session(
    bundle: Option<&Path>,
    settings: &Settings,
) -> Result<Option<BrowserProfileSession>> {
    // Read the signed side even if the local field was stripped. Otherwise an
    // attacker could erase the selector in aegis.toml and take the old-bundle
    // fast path before the ordinary renewal check runs.
    let signed_id = match bundle {
        Some(path) => aegis_client::device_bundle_profile::load(path)?.browser_profile_id,
        None => None,
    };
    ensure!(
        signed_id.as_deref() == settings.relay.browser_profile_id.as_deref(),
        "browser profile differs from signed public bundle"
    );
    let Some(id) = signed_id.as_deref() else {
        return Ok(None);
    };
    ensure!(
        cfg!(target_os = "linux"),
        "signed browser selection is admitted only on Linux"
    );
    let bundle = bundle.context("browser profile selection requires an online bundle")?;
    OnlineProfile::for_runtime(bundle, settings)?;
    let session = BrowserProfileSession::admit_relay(Some(id), &settings.relay)
        .map_err(anyhow::Error::msg)?;
    Ok(Some(session))
}

pub(crate) struct Supervisor {
    prepared: Option<Prepared>,
    session: Option<OnlineSessionObservation>,
    /// Held only for its drop, which aborts the in-session renewer task.
    _renewer: Option<InSessionRenewer>,
    /// In session: the certificate's end, enforced on the packet path and by
    /// `failure` at that instant (audit 32 review).
    expiry: Option<SessionExpiry>,
    /// Shared with the in-session monitor: one expiry line per session.
    expiry_reported: Arc<AtomicBool>,
}

impl Supervisor {
    /// Renewal only at a stopped-ingress start (`RenewalMode::AtStart`).
    #[cfg_attr(not(any(test, target_os = "macos")), allow(dead_code))]
    pub(crate) async fn start(bundle: Option<&Path>, settings: &Settings) -> Result<Self> {
        Self::start_with_renewal(bundle, settings, true).await
    }

    /// Linux and Windows clients: renew inside the running session
    /// (`RenewalMode::InSession`). A due renewal that fails at startup keeps
    /// a still-valid certificate; an expired one refuses.
    #[cfg_attr(not(any(test, target_os = "linux", windows)), allow(dead_code))]
    pub(crate) async fn start_in_session(
        bundle: Option<&Path>,
        settings: &Settings,
    ) -> Result<Self> {
        let Some(bundle) = bundle else {
            return Ok(Self::offline());
        };
        let prepared =
            crate::boxed_startup(|| PreparedIdentity::prepare_in_session(bundle, settings)).await?;
        crate::boxed_startup(|| prepared.confirm()).await
    }

    fn offline() -> Self {
        Self {
            prepared: None,
            session: None,
            _renewer: None,
            expiry: None,
            expiry_reported: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Gateway data-plane processes have no write access to enrolled identity
    /// material. A separate stopped-ingress owner must complete renewal first;
    /// this path refuses pending/due work before requesting a live ACK.
    #[cfg(target_os = "linux")]
    pub(crate) async fn start_gateway_read_only(
        bundle: Option<&Path>,
        settings: &Settings,
    ) -> Result<Self> {
        Self::start_with_renewal(bundle, settings, false).await
    }

    async fn start_with_renewal(
        bundle: Option<&Path>,
        settings: &Settings,
        renewal_allowed: bool,
    ) -> Result<Self> {
        let Some(bundle) = bundle else {
            return Ok(Self::offline());
        };
        let prepared =
            crate::boxed_startup(|| PreparedIdentity::prepare(bundle, settings, renewal_allowed))
                .await?;
        crate::boxed_startup(|| prepared.confirm()).await
    }

    /// What a running session needs to ask its relay for one more policy ACK.
    #[cfg(windows)]
    pub(crate) fn relay_question(&self) -> Option<(aegis_core::RelaySettings, OnlineExpectation)> {
        self.prepared
            .as_ref()
            .map(|prepared| (prepared.settings.relay.clone(), prepared.expected.clone()))
    }

    pub(crate) async fn confirm_before_ready(&self) -> Result<()> {
        if let Some(prepared) = &self.prepared {
            let confirmed = prepared.confirm().await?;
            // Lock acquisition can outlive the authenticated grant. Do not
            // publish a now-expired result or attach it to another issuance.
            self.session
                .as_ref()
                .context("online acknowledgement owner missing")?
                .replace_observed(confirmed, prepared.expected.binding())?;
        }
        Ok(())
    }

    /// Final synchronous readiness boundary. Local checks after the awaited
    /// ACK cannot inherit an expired grant or a changed on-disk issuance.
    pub(crate) fn ensure_confirmation_current(&self) -> Result<()> {
        let Some(prepared) = &self.prepared else {
            return Ok(());
        };
        self.session
            .as_ref()
            .context("online acknowledgement owner missing")?
            .ensure_current(prepared.expected.binding())
    }

    /// Read-only bound on gateway admission. The same protected issuance and
    /// retained authenticated ACK are checked again before each lease packet.
    #[cfg(target_os = "linux")]
    pub(crate) fn gateway_valid_until_checked(&self) -> Result<Option<Instant>> {
        let Some(prepared) = &self.prepared else {
            return Ok(None);
        };
        require_gateway_online_issuance(&prepared.expected)?;
        Ok(Some(
            self.session
                .as_ref()
                .context("online acknowledgement owner missing")?
                .valid_until_checked(prepared.expected.binding())?,
        ))
    }

    #[cfg(all(test, unix))]
    pub(crate) fn retained_ack_deadline_for_test(&self) -> Result<Option<tokio::time::Instant>> {
        let Some(prepared) = &self.prepared else {
            return Ok(None);
        };
        Ok(Some(
            self.session
                .as_ref()
                .context("missing retained ACK")?
                .valid_until_checked(prepared.expected.binding())?,
        ))
    }

    #[cfg(any(target_os = "linux", all(test, unix)))]
    /// Open the gateway's single in-session refresh stream, retain its first
    /// ACK and start refreshing on that stream. Only a completed online
    /// issuance may hold a gateway; any failure leaves the gateway closed.
    pub(crate) async fn start_gateway_refresh(&self) -> Result<GatewayAckRefresher> {
        let prepared = self
            .prepared
            .as_ref()
            .context("gateway requires an online enrolled identity")?;
        require_gateway_online_issuance(&prepared.expected)?;
        let digest = prepared.profile.digest().to_owned();
        let certificate = prepared.expected.certificate_sha256.clone();
        let before = current_expectation(&prepared.identity, &digest, &certificate)?;
        prepared.expected.ensure_same_issuance(&before)?;
        let (session, valid_until) =
            crate::relay::open_policy_refresh(&prepared.settings.relay, &before).await?;
        let after = current_expectation(&prepared.identity, &digest, &certificate)?;
        before.ensure_same_issuance(&after)?;
        let observed = ObservedPolicyAck::retain_observed(after.binding(), valid_until)?;
        let valid_until = observed.valid_until();
        self.replace_gateway_ack(observed)?;
        let (sender, results) = tokio::sync::mpsc::channel(4);
        let task = tokio::spawn(gateway_refresh_loop(
            session,
            prepared.identity.clone(),
            digest,
            prepared.expected.clone(),
            valid_until,
            sender,
        ));
        Ok(GatewayAckRefresher { results, task })
    }

    #[cfg(any(target_os = "linux", all(test, unix)))]
    /// Retain one refreshed gateway ACK for the next lease packets.
    pub(crate) fn replace_gateway_ack(&self, observed: ObservedPolicyAck) -> Result<()> {
        let prepared = self
            .prepared
            .as_ref()
            .context("gateway requires an online enrolled identity")?;
        self.session
            .as_ref()
            .context("online acknowledgement owner missing")?
            .replace_observed(observed, prepared.expected.binding())
    }

    /// The certificate end the packet path must enforce (in session only).
    #[cfg_attr(not(any(test, target_os = "linux", windows)), allow(dead_code))]
    pub(crate) fn expiry(&self) -> Option<SessionExpiry> {
        self.expiry
    }

    /// The session's end: the monitor's reason, or the certificate's end at
    /// not_after itself (a precise timer, not the 5 s tick).
    pub(crate) async fn failure(&mut self) -> &'static str {
        let expiry = self.expiry;
        let reported = self.expiry_reported.clone();
        let session = self.session.as_mut();
        let expired = async move {
            match expiry {
                Some(expiry) => expiry.expired().await,
                None => std::future::pending().await,
            }
        };
        let monitor = async move {
            match session {
                Some(session) => session.failure().await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            biased;
            () = expired => {
                report_expired_once(&reported);
                CERTIFICATE_EXPIRED
            }
            reason = monitor => reason,
        }
    }

    #[cfg(target_os = "macos")]
    pub(crate) async fn stop_monitor_and_join(&mut self) -> Result<()> {
        self._renewer.take();
        if let Some(session) = self.session.as_mut() {
            session.stop_and_join().await?;
        }
        Ok(())
    }
}

#[cfg(any(target_os = "linux", all(test, unix)))]
/// Nominal gateway ACK refresh cadence; each wait is jittered by +/-20%.
const GATEWAY_REFRESH_NOMINAL: Duration = Duration::from_millis(1000);
#[cfg(any(target_os = "linux", all(test, unix)))]
/// Mirrors the gateway authority's minimum remaining ACK per lease packet.
const GATEWAY_LEASE_MINIMUM: Duration = Duration::from_secs(1);
#[cfg(any(target_os = "linux", all(test, unix)))]
/// Budget kept above the lease minimum for one in-session round trip plus
/// the protected-store re-reads around it.
const GATEWAY_REFRESH_HEADROOM: Duration = Duration::from_millis(600);
#[cfg(any(target_os = "linux", all(test, unix)))]
/// Never ask faster than this (the relay refuses requests closer together
/// than `REFRESH_MIN_INTERVAL`). With the 1 s lease minimum and a 2-3 s
/// relay ACK, one refresh tolerates about 0.5 s of round trip.
const GATEWAY_REFRESH_MIN_GAP: Duration = Duration::from_millis(150);
#[cfg(any(target_os = "linux", all(test, unix)))]
const _: () = assert!(
    GATEWAY_REFRESH_MIN_GAP.as_millis()
        > aegis_core::secure_channel::policy_ack::REFRESH_MIN_INTERVAL.as_millis()
);

#[cfg(any(target_os = "linux", all(test, unix)))]
/// Wait before the next in-session refresh: about one second with +/-20%
/// jitter (`unit` in [0, 1)), earlier when the relay's ACK is short so that
/// one round trip keeps `GATEWAY_REFRESH_HEADROOM` before the lease minimum,
/// and never faster than `GATEWAY_REFRESH_MIN_GAP`.
fn gateway_refresh_delay(remaining: Duration, unit: f64) -> Duration {
    let jittered = GATEWAY_REFRESH_NOMINAL.mul_f64(0.8 + 0.4 * unit.clamp(0.0, 1.0));
    jittered
        .min(remaining.saturating_sub(GATEWAY_LEASE_MINIMUM + GATEWAY_REFRESH_HEADROOM))
        .max(GATEWAY_REFRESH_MIN_GAP)
}

#[cfg(any(target_os = "linux", all(test, unix)))]
/// The gateway's in-session ACK refresher. Its task owns the single
/// authenticated refresh stream and delivers each fresh, issuance-bound ACK;
/// the first failure ends it. The owner must close the gateway on that
/// failure: no other ACK source exists and nothing reconnects.
pub(crate) struct GatewayAckRefresher {
    results: tokio::sync::mpsc::Receiver<Result<ObservedPolicyAck>>,
    task: tokio::task::JoinHandle<()>,
}

#[cfg(any(target_os = "linux", all(test, unix)))]
impl Drop for GatewayAckRefresher {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[cfg(any(target_os = "linux", all(test, unix)))]
impl GatewayAckRefresher {
    /// The freshest delivered ACK (after a stall, older queued ones are
    /// skipped), or the refresher's terminal failure.
    pub(crate) async fn next(&mut self) -> Result<ObservedPolicyAck> {
        let mut latest = match self.results.recv().await {
            Some(result) => result?,
            None => return Err(anyhow::anyhow!("gateway ACK refresher stopped")),
        };
        while let Ok(result) = self.results.try_recv() {
            latest = result?;
        }
        Ok(latest)
    }
}

#[cfg(any(target_os = "linux", all(test, unix)))]
/// Fresh protected-store expectation, refusing due renewal or recovery.
pub(crate) fn current_expectation(
    identity: &Path,
    digest: &str,
    certificate: &str,
) -> Result<OnlineExpectation> {
    with_protected_reads(|| {
        ensure!(
            monitor_at(identity, digest, certificate, registry::unix_now()?).is_none(),
            "device renewal or recovery became due before readiness"
        );
        store::online_expectation(identity, digest, registry::unix_now()?)
    })
}

#[cfg(any(target_os = "linux", all(test, unix)))]
async fn gateway_refresh_once(
    session: &mut crate::relay::PolicyRefreshSession,
    identity: &Path,
    digest: &str,
    expected: &OnlineExpectation,
) -> Result<ObservedPolicyAck> {
    let before = current_expectation(identity, digest, &expected.certificate_sha256)?;
    expected.ensure_same_issuance(&before)?;
    let valid_until = session.refresh(&before).await?;
    let after = current_expectation(identity, digest, &expected.certificate_sha256)?;
    before.ensure_same_issuance(&after)?;
    let observed = ObservedPolicyAck::retain_observed(after.binding(), valid_until)?;
    observed.ensure_current(expected.binding())?;
    Ok(observed)
}

#[cfg(any(target_os = "linux", all(test, unix)))]
async fn gateway_refresh_loop(
    mut session: crate::relay::PolicyRefreshSession,
    identity: PathBuf,
    digest: String,
    expected: OnlineExpectation,
    mut valid_until: tokio::time::Instant,
    results: tokio::sync::mpsc::Sender<Result<ObservedPolicyAck>>,
) {
    loop {
        let remaining = valid_until.saturating_duration_since(tokio::time::Instant::now());
        tokio::time::sleep(gateway_refresh_delay(remaining, rand::random::<f64>())).await;
        let budget = valid_until
            .saturating_duration_since(tokio::time::Instant::now())
            .saturating_sub(GATEWAY_LEASE_MINIMUM);
        let outcome = if budget.is_zero() {
            Err(anyhow::anyhow!(
                "gateway ACK fell under the lease minimum before refresh"
            ))
        } else {
            match tokio::time::timeout(
                budget,
                gateway_refresh_once(&mut session, &identity, &digest, &expected),
            )
            .await
            {
                Ok(outcome) => outcome,
                Err(_) => Err(anyhow::anyhow!(
                    "gateway ACK refresh did not complete within the lease budget"
                )),
            }
        };
        match outcome {
            Ok(observed) => {
                valid_until = observed.valid_until();
                if results.send(Ok(observed)).await.is_err() {
                    return;
                }
            }
            Err(error) => {
                let _ = results.send(Err(error)).await;
                return;
            }
        }
    }
}

/// A validated stopped-ingress identity. Issuance/recovery is complete, but
/// this type provides no capture authorization or live relay confirmation.
pub(crate) struct PreparedIdentity(Prepared);
impl PreparedIdentity {
    pub(crate) async fn prepare(
        bundle: &Path,
        settings: &Settings,
        renewal_allowed: bool,
    ) -> Result<Self> {
        if renewal_allowed {
            recover_pending_before_runtime(bundle, settings)?;
        }
        let (profile, identity) = OnlineProfile::for_runtime(bundle, settings)?;
        if !renewal_allowed {
            let status = store::online_status(&identity, registry::unix_now()?)?;
            after_protected_status(false, status.pending, status.renewal_due)
                .map_err(anyhow::Error::msg)?;
        }
        if renewal_allowed {
            if let Some(completed) =
                store::resume_online_response_for_bundle(&identity, bundle, registry::unix_now()?)?
            {
                ensure!(
                    completed.certificate_valid_now,
                    "recovered device certificate expired"
                );
            }
        }
        let status = store::online_status(&identity, registry::unix_now()?)?;
        if after_protected_status(renewal_allowed, status.pending, status.renewal_due)
            .map_err(anyhow::Error::msg)?
            == RenewalPlan::Renew
        {
            let material = store::begin_online_request(
                &identity,
                Operation::Renew,
                profile.digest(),
                None,
                registry::unix_now()?,
            )?;
            let completed =
                crate::device_enrollment::perform(&identity, &profile, &material).await?;
            ensure!(
                completed.certificate_valid_now,
                "renewed device certificate expired"
            );
        }
        let expected =
            store::online_expectation(&identity, profile.digest(), registry::unix_now()?)?;
        let prepared = Prepared {
            bundle: bundle.to_owned(),
            identity,
            profile,
            settings: settings.clone(),
            expected,
            mode: RenewalMode::AtStart,
            retry_after: None,
        };
        Ok(Self(prepared))
    }

    /// Startup of an in-session owner (audit 32). Recovery and a due renewal
    /// run as in `prepare`, but a renewal that fails while the installed
    /// certificate is still valid only warns: the session starts with that
    /// certificate and the renewer retries after a pause. A request
    /// journaled before expiry still gets its receipt recovery here.
    pub(crate) async fn prepare_in_session(bundle: &Path, settings: &Settings) -> Result<Self> {
        let (profile, identity) = OnlineProfile::for_runtime(bundle, settings)?;
        if let Some(completed) = store::resume_online_response(&identity, registry::unix_now()?)? {
            // The closed expiry kind, so a tunnel rebuild ends on it too.
            if !completed.certificate_valid_now {
                report_expired();
                return Err(session_stop_error(CERTIFICATE_EXPIRED));
            }
        }
        let status = store::online_status(&identity, registry::unix_now()?)?;
        if status.state == "expired" && !status.pending {
            report_expired();
            return Err(session_stop_error(CERTIFICATE_EXPIRED));
        }
        let mut retry_after = None;
        if after_protected_status(true, status.pending, status.renewal_due)
            .map_err(anyhow::Error::msg)?
            == RenewalPlan::Renew
        {
            if let Err(error) = renew_now(&identity, &profile).await {
                let now = registry::unix_now()?;
                let status = store::online_status(&identity, now)?;
                let (Some(not_before), Some(not_after)) =
                    (status.not_before_unix_secs, status.not_after_unix_secs)
                else {
                    return Err(error);
                };
                if status.state == "expired" {
                    // Receipt recovery of a request journaled before expiry
                    // failed: say so, then refuse with the expiry's own kind.
                    report_renewal_failure(&error, now, not_before, not_after, None);
                    report_expired();
                    return Err(session_stop_error(CERTIFICATE_EXPIRED));
                }
                if status.state != "ready" {
                    return Err(error);
                }
                let delay = schedule::retry_delay_secs(not_before, not_after, 1, rand::random());
                report_renewal_failure(&error, now, not_before, not_after, Some(delay));
                retry_after = Some(now.saturating_add(delay));
            }
        }
        let expected = store::online_expectation_beside_renewal(
            &identity,
            profile.digest(),
            registry::unix_now()?,
        )?;
        Ok(Self(Prepared {
            bundle: bundle.to_owned(),
            identity,
            profile,
            settings: settings.clone(),
            expected,
            mode: RenewalMode::InSession,
            retry_after,
        }))
    }

    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(crate) fn fingerprint(&self) -> &str {
        &self.0.expected.certificate_sha256
    }
    pub(crate) async fn confirm(self) -> Result<Supervisor> {
        let prepared = self.0;
        let acknowledgement = prepared.confirm().await?;
        // The monitor has no network or key-generation path. Its task belongs
        // to this client process and is aborted on every startup/exit path.
        // The in-session renewer reuses the same key and the startup
        // enrollment carrier; it is owned and aborted the same way.
        let directory = prepared.identity.clone();
        let digest = prepared.profile.digest().to_owned();
        let expected = prepared.expected.clone();
        let expiry_reported = Arc::new(AtomicBool::new(false));
        let (session, renewer) = match prepared.mode {
            RenewalMode::AtStart => (
                OnlineSessionObservation::new(acknowledgement, move || {
                    monitor(&directory, &digest, &expected)
                }),
                None,
            ),
            RenewalMode::InSession => {
                let renewing = Arc::new(AtomicBool::new(false));
                let renewer = InSessionRenewer::spawn(
                    RenewalOwner {
                        bundle: prepared.bundle.clone(),
                        settings: prepared.settings.clone(),
                        identity: prepared.identity.clone(),
                        digest: digest.clone(),
                        certificate_sha256: expected.certificate_sha256.clone(),
                        renewing: renewing.clone(),
                    },
                    prepared.retry_after,
                );
                let expiry_reported = expiry_reported.clone();
                (
                    OnlineSessionObservation::new(acknowledgement, move || {
                        monitor_in_session(
                            &directory,
                            &digest,
                            &expected,
                            &renewing,
                            &expiry_reported,
                        )
                    }),
                    Some(renewer),
                )
            }
        };
        let expiry = (prepared.mode == RenewalMode::InSession)
            .then(|| SessionExpiry::new(prepared.expected.not_after_unix_secs));
        Ok(Supervisor {
            prepared: Some(prepared),
            expiry,
            expiry_reported,
            session: Some(session),
            _renewer: renewer,
        })
    }
}

/// One renewal of the installed certificate with its own key: a journaled
/// Renew request (resumed when one exists) over the pinned enrollment
/// carrier. Store calls hold the process store lock one at a time.
async fn renew_now(identity: &Path, profile: &OnlineProfile) -> Result<()> {
    let material = with_protected_reads(|| {
        store::begin_online_request(
            identity,
            Operation::Renew,
            profile.digest(),
            None,
            registry::unix_now()?,
        )
    })?;
    let completed = crate::device_enrollment::perform(identity, profile, &material).await?;
    ensure!(
        completed.certificate_valid_now,
        "renewed device certificate expired"
    );
    Ok(())
}

/// The process error for a session the identity owner stopped. Expiry and a
/// completed renewal carry their own closed kinds into `client_failed`.
pub(crate) fn session_stop_error(reason: &'static str) -> anyhow::Error {
    let kind = match reason {
        CERTIFICATE_EXPIRED => "device_certificate_expired",
        CERTIFICATE_RENEWED => "device_certificate_renewed",
        _ => return anyhow::anyhow!("{reason}"),
    };
    anyhow::Error::new(aegis_client::runtime_errors::ProfileCommandFailure {
        kind,
        message: reason.to_owned(),
    })
}

/// Both client log formats keep the code, the error class and whole days
/// left; the diagnostic format also keeps the prose with the time left.
fn report_renewal_failure(
    error: &anyhow::Error,
    now: u64,
    not_before: u64,
    not_after: u64,
    retry_in_secs: Option<u64>,
) {
    let seconds_left = not_after.saturating_sub(now);
    let warning = match schedule::status_warning(now, not_before, not_after, true) {
        Some(CertificateWarning::ExpiringSoon) => CertificateWarning::ExpiringSoon,
        _ => CertificateWarning::RenewalFailed,
    };
    let text = schedule::message(warning, seconds_left, true);
    let kind =
        aegis_client::runtime_errors::anyhow_error_kind_code(error).unwrap_or("unclassified");
    let days = schedule::days_left(seconds_left);
    tracing::warn!(
        event_code = RuntimeEventCode::DeviceRenewalFailed.as_str(),
        error_kind = kind,
        certificate_days_left = days,
        seconds_left,
        retry_in_secs,
        error = %runtime_event_stream::privacy::error_message(error),
        "device {text}"
    );
    runtime_event_stream::emit(
        "warn",
        RuntimeEventCode::DeviceRenewalFailed,
        "device certificate renewal failed",
        serde_json::json!({
            "error_kind": kind,
            "certificate_days_left": days,
            "seconds_left": seconds_left,
            "retry_in_secs": retry_in_secs,
        }),
    );
}

fn report_expiring(now: u64, not_after: u64, renewal_failed: bool) {
    let seconds_left = not_after.saturating_sub(now);
    let text = schedule::message(
        CertificateWarning::ExpiringSoon,
        seconds_left,
        renewal_failed,
    );
    let days = schedule::days_left(seconds_left);
    tracing::warn!(
        event_code = RuntimeEventCode::DeviceCertificateExpiring.as_str(),
        certificate_days_left = days,
        seconds_left,
        "device {text}"
    );
    runtime_event_stream::emit(
        "warn",
        RuntimeEventCode::DeviceCertificateExpiring,
        "device certificate expires soon",
        serde_json::json!({"certificate_days_left": days, "seconds_left": seconds_left}),
    );
}

fn report_renewed() {
    tracing::info!(
        event_code = RuntimeEventCode::DeviceCertificateRenewed.as_str(),
        "device certificate renewed in session; restarting to adopt it"
    );
    runtime_event_stream::emit(
        "info",
        RuntimeEventCode::DeviceCertificateRenewed,
        "device certificate renewed",
        serde_json::json!({}),
    );
}

/// One expiry line per session: the precise timer and the monitor tick can
/// both see the end.
fn report_expired_once(reported: &AtomicBool) {
    if !reported.swap(true, Ordering::AcqRel) {
        report_expired();
    }
}

fn report_expired() {
    tracing::error!(
        event_code = RuntimeEventCode::DeviceCertificateExpired.as_str(),
        error_kind = "device_certificate_expired",
        certificate_days_left = 0u64,
        "{CERTIFICATE_EXPIRED}"
    );
    runtime_event_stream::emit(
        "error",
        RuntimeEventCode::DeviceCertificateExpired,
        "device certificate expired",
        serde_json::json!({"error_kind": "device_certificate_expired", "certificate_days_left": 0}),
    );
}

/// The in-session renewer's task. Dropping the owner aborts it; an attempt
/// cut short leaves its journaled request for receipt recovery.
struct InSessionRenewer(tokio::task::JoinHandle<()>);

impl InSessionRenewer {
    fn spawn(owner: RenewalOwner, retry_after: Option<u64>) -> Self {
        Self(tokio::spawn(owner.run(retry_after)))
    }
}

impl Drop for InSessionRenewer {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct RenewalOwner {
    bundle: PathBuf,
    settings: Settings,
    identity: PathBuf,
    digest: String,
    certificate_sha256: String,
    /// Set while an attempt runs and after one completed.
    renewing: Arc<AtomicBool>,
}

#[derive(Default)]
struct RenewalState {
    failures: u32,
    next_attempt: Option<u64>,
    warned_at: Option<u64>,
}

impl RenewalOwner {
    async fn run(self, retry_after: Option<u64>) {
        let mut state = RenewalState {
            failures: u32::from(retry_after.is_some()),
            next_attempt: retry_after,
            warned_at: None,
        };
        while let Some(wait) = self.step(&mut state).await {
            tokio::time::sleep(Duration::from_secs(wait)).await;
        }
    }

    /// One look at the protected status: warn near expiry, attempt a due
    /// renewal at its scheduled instant. `None` after a completed renewal.
    async fn step(&self, state: &mut RenewalState) -> Option<u64> {
        let fallback = schedule::CHECK_MAX_SECS;
        let Ok(now) = registry::unix_now() else {
            return Some(fallback);
        };
        // An unreadable store is the monitor's to report, not a renewal.
        let Ok(status) = with_protected_reads(|| store::online_status(&self.identity, now)) else {
            return Some(fallback);
        };
        let (Some(not_before), Some(not_after)) =
            (status.not_before_unix_secs, status.not_after_unix_secs)
        else {
            return Some(fallback);
        };
        let interval = schedule::check_interval_secs(not_before, not_after);
        if status.state != "ready" {
            // Expired (the monitor stops the session) or not yet valid.
            return Some(interval);
        }
        if now >= schedule::near_expiry_at(not_before, not_after)
            && state
                .warned_at
                .is_none_or(|at| now >= at.saturating_add(schedule::WARNING_REPEAT_SECS))
        {
            state.warned_at = Some(now);
            report_expiring(now, not_after, state.failures > 0 || status.pending);
        }
        if !(status.renewal_due || status.pending) {
            return Some(interval);
        }
        let attempt_at = state
            .next_attempt
            .unwrap_or_else(|| schedule::first_attempt_at(not_before, not_after));
        if now < attempt_at {
            return Some(interval.min(attempt_at - now).max(1));
        }
        // Raised before the store can change, so a monitor tick that already
        // sees the successor reports the adopting restart, not a foreign change.
        self.renewing.store(true, Ordering::Release);
        match tokio::time::timeout(RENEWAL_ATTEMPT_BUDGET, self.attempt()).await {
            Ok(Ok(())) => {
                report_renewed();
                None
            }
            outcome => {
                self.renewing.store(false, Ordering::Release);
                let error = match outcome {
                    Ok(Err(error)) => error,
                    _ => anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::TimedOut))
                        .context("device renewal attempt exceeded its budget"),
                };
                state.failures = state.failures.saturating_add(1);
                let after = registry::unix_now().unwrap_or(now);
                let delay = schedule::retry_delay_secs(
                    not_before,
                    not_after,
                    state.failures,
                    rand::random(),
                );
                state.next_attempt = Some(after.saturating_add(delay));
                report_renewal_failure(&error, after, not_before, not_after, Some(delay));
                Some(interval.min(delay).max(1))
            }
        }
    }

    async fn attempt(&self) -> Result<()> {
        // Revalidate path/config/pin as startup does before any request.
        let (profile, identity) = OnlineProfile::for_runtime(&self.bundle, &self.settings)?;
        ensure!(
            identity == self.identity && profile.digest() == self.digest,
            "online profile changed during the session"
        );
        let installed = with_protected_reads(|| {
            store::online_expectation_beside_renewal(
                &self.identity,
                &self.digest,
                registry::unix_now()?,
            )
        })?;
        ensure!(
            installed.certificate_sha256 == self.certificate_sha256,
            "device certificate changed during the session"
        );
        renew_now(&self.identity, &profile).await
    }
}

impl Prepared {
    async fn confirm(&self) -> Result<ObservedPolicyAck> {
        // Revalidate path/config/pin after any local recovery and immediately
        // before readiness. No changed profile can inherit the previous ACK.
        let (profile, identity) = OnlineProfile::for_runtime(&self.bundle, &self.settings)?;
        ensure!(
            identity == self.identity && profile.digest() == self.profile.digest(),
            "online profile changed during startup"
        );
        let mut last_error = anyhow::anyhow!("no live relay policy acknowledgement attempted");
        for attempt in 0..3 {
            let observation = observe_policy_ack(
                &self.expected,
                || with_protected_reads(|| self.readiness_expectation()),
                |current| async move {
                    // The full relay connect is polled on the process main
                    // thread; keep its deep debug future out of ACK owners.
                    crate::boxed_startup(|| {
                        crate::relay::policy_ack(&self.settings.relay, &current)
                    })
                    .await
                },
            )
            .await;
            match observation {
                Ok(confirmed) => return Ok(confirmed),
                Err(ObservationFailure::Ack(error)) => last_error = error,
                Err(error) => return Err(terminal_observation_error(error)),
            }
            if attempt < 2 {
                // During a Windows rebuild the pause ends once the relays'
                // paths move (review i10); otherwise it is a plain timer.
                #[cfg(windows)]
                crate::windows_rebuild::wake::global()
                    .pause(Duration::from_secs(attempt + 1))
                    .await;
                #[cfg(not(windows))]
                tokio::time::sleep(Duration::from_secs(attempt + 1)).await;
            }
        }
        // Keep the final transport/authentication/ACK cause for the explicit
        // diagnostic mode. Default and forensic-safe log boundaries still
        // reduce this chain to closed error codes; ingress remains stopped.
        Err(last_error.context(RelayUnconfirmed))
    }

    /// The protected issuance read around each readiness ACK. An in-session
    /// owner admits its own journaled renewal of the installed certificate;
    /// `observe_policy_ack` still refuses any change of issuance.
    fn readiness_expectation(&self) -> Result<OnlineExpectation> {
        let now = registry::unix_now()?;
        match self.mode {
            RenewalMode::AtStart => {
                ensure!(
                    monitor_at(
                        &self.identity,
                        self.profile.digest(),
                        &self.expected.certificate_sha256,
                        now,
                    )
                    .is_none(),
                    "device renewal or recovery became due before readiness"
                );
                store::online_expectation(&self.identity, self.profile.digest(), now)
            }
            RenewalMode::InSession => {
                store::online_expectation_beside_renewal(&self.identity, self.profile.digest(), now)
            }
        }
    }
}

fn terminal_observation_error(failure: ObservationFailure) -> anyhow::Error {
    match failure {
        ObservationFailure::BeforeRead(error)
        | ObservationFailure::Ack(error)
        | ObservationFailure::After(error) => error,
        ObservationFailure::BeforeChanged(error) => {
            error.context("device identity changed during startup")
        }
        ObservationFailure::AfterChanged(error) => {
            error.context("device identity changed during policy acknowledgement")
        }
    }
}

pub(crate) fn monitor(
    directory: &Path,
    digest: &str,
    expected: &OnlineExpectation,
) -> Option<&'static str> {
    with_protected_reads(|| match registry::unix_now() {
        Ok(now) => monitor_issuance_at(directory, digest, expected, now),
        Err(_) => Some("device renewal clock became invalid"),
    })
}

fn monitor_issuance_at(
    directory: &Path,
    digest: &str,
    expected: &OnlineExpectation,
    now: u64,
) -> Option<&'static str> {
    if let Some(reason) = monitor_at(directory, digest, &expected.certificate_sha256, now) {
        return Some(reason);
    }
    match store::online_expectation(directory, digest, now) {
        Ok(current) if expected.ensure_same_issuance(&current).is_ok() => None,
        Ok(_) => Some("device issuance changed; authenticated restart required"),
        Err(_) => Some("device identity or renewal state became invalid"),
    }
}

/// The in-session monitor (audit 32): a due or journaled renewal belongs to
/// the renewer and keeps the session; the real expiry, a completed renewal
/// and any other change of issuance or state stop it.
fn monitor_in_session(
    directory: &Path,
    digest: &str,
    expected: &OnlineExpectation,
    renewing: &AtomicBool,
    expiry_reported: &AtomicBool,
) -> Option<&'static str> {
    with_protected_reads(|| {
        let Ok(now) = registry::unix_now() else {
            return Some("device renewal clock became invalid");
        };
        let reason = in_session_issuance_at(
            directory,
            digest,
            expected,
            now,
            renewing.load(Ordering::Acquire),
        );
        if reason == Some(CERTIFICATE_EXPIRED) {
            report_expired_once(expiry_reported);
        }
        reason
    })
}

fn in_session_issuance_at(
    directory: &Path,
    digest: &str,
    expected: &OnlineExpectation,
    now: u64,
    renewing: bool,
) -> Option<&'static str> {
    if now >= expected.not_after_unix_secs {
        return Some(CERTIFICATE_EXPIRED);
    }
    match store::online_expectation_beside_renewal(directory, digest, now) {
        Ok(current) if expected.ensure_same_issuance(&current).is_ok() => None,
        Ok(current)
            if renewing
                && current.certificate_sha256 != expected.certificate_sha256
                && current.not_after_unix_secs > expected.not_after_unix_secs =>
        {
            Some(CERTIFICATE_RENEWED)
        }
        Ok(_) => Some("device issuance changed; authenticated restart required"),
        Err(_) => Some("device identity or renewal state became invalid"),
    }
}

pub(crate) fn monitor_at(
    directory: &Path,
    digest: &str,
    fingerprint: &str,
    now: u64,
) -> Option<&'static str> {
    let check = || -> Result<Option<&'static str>> {
        let status = store::online_status(directory, now)?;
        if status.pending || status.renewal_due {
            return Ok(Some("device renewal requires restart before issuance"));
        }
        let expected = store::online_expectation(directory, digest, now)?;
        if expected.certificate_sha256 != fingerprint {
            return Ok(Some(
                "device certificate changed; authenticated restart required",
            ));
        }
        Ok(None)
    };
    check().unwrap_or(Some("device identity or renewal state became invalid"))
}

#[cfg(test)]
mod boundary_tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn gateway_refresh_cadence_is_jittered_and_keeps_a_round_trip_budget() {
        let ms = Duration::from_millis;
        // A long-lived ACK: about one second, +/-20%.
        assert_eq!(gateway_refresh_delay(ms(3000), 0.0), ms(800));
        assert_eq!(gateway_refresh_delay(ms(3000), 0.5), ms(1000));
        assert_eq!(gateway_refresh_delay(ms(3000), 1.0), ms(1200));
        // A short ACK refreshes earlier so 600 ms stay for one round trip.
        for remaining in [2000, 2200, 2500] {
            let delay = gateway_refresh_delay(ms(remaining), 1.0);
            assert!(ms(remaining) - delay >= GATEWAY_LEASE_MINIMUM + GATEWAY_REFRESH_HEADROOM);
        }
        // Never faster than the relay's pacing floor.
        assert_eq!(
            gateway_refresh_delay(ms(1200), 0.5),
            GATEWAY_REFRESH_MIN_GAP
        );
        assert_eq!(
            gateway_refresh_delay(Duration::ZERO, 0.0),
            GATEWAY_REFRESH_MIN_GAP
        );
    }

    /// Audit 32 review (reviewer): on an injected clock the in-session owner
    /// reports the certificate's end at not_after itself, not at the next
    /// 5 s protected-store tick.
    #[tokio::test(start_paused = true)]
    async fn in_session_failure_fires_at_the_certificate_end() {
        let now = std::time::SystemTime::now();
        let not_after = now.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() + 10;
        let expiry = SessionExpiry::at(not_after, now);
        let mut supervisor = Supervisor {
            expiry: Some(expiry),
            ..Supervisor::offline()
        };
        let reason = tokio::time::timeout(Duration::from_secs(11), supervisor.failure())
            .await
            .expect("the session outlived its certificate");
        assert_eq!(reason, CERTIFICATE_EXPIRED);
        assert!(tokio::time::Instant::now() >= expiry.deadline());
        assert!(tokio::time::Instant::now() < expiry.deadline() + Duration::from_millis(5));
    }

    #[test]
    fn device_bundle_startup_futures_stay_small() {
        // Unpolled futures include the bundle/ACK branches even with no live
        // identity. Each debug poll frame must stay small on the 1 MiB main stack.
        const BUDGET: usize = 8 * 1024;
        let settings = Settings::default();
        let supervisor = Supervisor::offline();
        let sizes = [
            (
                "Supervisor::start",
                std::mem::size_of_val(&Supervisor::start(Some(Path::new("bundle")), &settings)),
            ),
            (
                "Supervisor::start_in_session",
                std::mem::size_of_val(&Supervisor::start_in_session(
                    Some(Path::new("bundle")),
                    &settings,
                )),
            ),
            (
                "Supervisor::confirm_before_ready",
                std::mem::size_of_val(&supervisor.confirm_before_ready()),
            ),
        ];
        for (name, size) in sizes {
            eprintln!("{name}: {size} bytes (budget {BUDGET})");
        }
        assert!(
            sizes.iter().all(|(_, size)| *size <= BUDGET),
            "device bundle startup futures exceed {BUDGET} bytes: {sizes:?}"
        );
    }

    fn issuance(generation: Option<u64>, snapshot: Option<&str>) -> OnlineExpectation {
        OnlineExpectation {
            certificate_sha256: "same-certificate".into(),
            not_after_unix_secs: 10_000,
            issued_generation: generation,
            snapshot_sha256: snapshot.map(str::to_owned),
        }
    }

    #[test]
    fn post_ack_changed_issuance_preserves_diagnostic_context() {
        let changed = terminal_observation_error(ObservationFailure::AfterChanged(
            anyhow::anyhow!("online issuance changed; authenticated restart required"),
        ));
        assert_eq!(
            changed.to_string(),
            "device identity changed during policy acknowledgement"
        );
        let expired = terminal_observation_error(ObservationFailure::After(anyhow::anyhow!(
            "policy acknowledgement expired before readiness"
        )));
        assert_eq!(
            expired.to_string(),
            "policy acknowledgement expired before readiness"
        );
    }

    #[test]
    fn readiness_ack_cannot_cross_same_certificate_issuance_generations() {
        let prepared = issuance(Some(7), Some("snapshot-seven"));
        assert!(prepared
            .ensure_same_issuance(&issuance(Some(7), Some("snapshot-seven")))
            .is_ok());
        for changed in [
            issuance(Some(8), Some("snapshot-seven")),
            issuance(Some(7), Some("snapshot-eight")),
            issuance(None, None),
        ] {
            assert!(prepared.ensure_same_issuance(&changed).is_err());
        }
    }

    #[test]
    fn offline_prepared_identity_cannot_inherit_a_new_online_ack_floor() {
        let prepared = issuance(None, None);
        assert!(prepared.ensure_same_issuance(&issuance(None, None)).is_ok());
        assert!(prepared
            .ensure_same_issuance(&issuance(Some(1), Some("online")))
            .is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn gateway_requires_completed_issuance_even_with_live_ack() {
        let mut current = issuance(None, None);
        assert!(require_gateway_online_issuance(&current).is_err());
        current.issued_generation = Some(7);
        assert!(require_gateway_online_issuance(&current).is_err());
        current.snapshot_sha256 = Some("snapshot-seven".into());
        assert!(require_gateway_online_issuance(&current).is_ok());
    }

    #[test]
    fn readiness_ack_cannot_inherit_changed_certificate_or_expiry() {
        let prepared = issuance(Some(7), Some("snapshot-seven"));
        let mut current = issuance(Some(7), Some("snapshot-seven"));
        current.certificate_sha256 = "replacement-certificate".into();
        assert!(prepared.ensure_same_issuance(&current).is_err());
        current.certificate_sha256 = prepared.certificate_sha256.clone();
        current.not_after_unix_secs += 1;
        assert!(prepared.ensure_same_issuance(&current).is_err());
    }

    #[test]
    fn retained_live_ack_rejects_same_certificate_issuance_change() {
        // The library tests the exact expiry boundary with an injected clock.
        // This integration check uses a long live deadline so scheduler delay
        // cannot convert its positive issuance assertion into a timing test.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3600);
        let retained = ObservedPolicyAck::retain_observed(
            issuance(Some(7), Some("snapshot-seven")).binding(),
            deadline,
        )
        .unwrap();
        assert!(retained
            .ensure_current(issuance(Some(7), Some("snapshot-seven")).binding())
            .is_ok());
        assert!(retained
            .ensure_current(issuance(Some(8), Some("snapshot-seven")).binding())
            .is_err());
        assert!(retained
            .ensure_current(issuance(Some(7), Some("snapshot-eight")).binding())
            .is_err());
        assert!(retained
            .ensure_current(issuance(None, None).binding())
            .is_err());
    }

    #[test]
    fn windows_tunnel_requires_a_valid_online_profile() {
        let settings = Settings {
            windows_tunnel: Some(Default::default()),
            ..Default::default()
        };
        let error = validate(Some(Path::new("not-a-bundle")), &settings).unwrap_err();
        assert!(error.to_string().contains("absolute directory"));
        assert!(validate(None, &settings).is_ok());
    }

    #[test]
    fn local_browser_id_without_online_bundle_refuses_before_network() {
        let mut settings = Settings::default();
        settings.relay.browser_profile_id =
            Some(aegis_chrome_profile::active_browser_profile_id().into());
        assert!(browser_profile_session(None, &settings).is_err());
        settings.relay.browser_profile_id = None;
        assert!(browser_profile_session(None, &settings).unwrap().is_none());
    }
}
