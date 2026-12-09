//! Pinned, enrollment-only network operations over the private relay carrier.
//! The identity store owns all keys, invitations, request bindings and recovery.
use crate::device_bundle::online::{OnlineMigration, OnlineProfile, RenewalTransition};
use crate::device_identity::store::{self, LocalCompletion, RequestMaterial};
use aegis_core::secure_channel::{
    enrollment::protocol::{Operation, ProofPurpose, CHALLENGE_SECS},
    enrollment_wire::{self as wire, ExchangeResponse, FailureCode},
    registry,
};
#[cfg(unix)]
use anyhow::{bail, Context};
use anyhow::{ensure, Result};
#[cfg(target_os = "android")]
use std::path::Path;
use std::{path::PathBuf, time::Duration};

#[derive(Clone, Debug, clap::Args)]
pub struct RedeemArgs {
    #[arg(long)]
    pub identity_dir: PathBuf,
    #[arg(long)]
    pub bundle_dir: PathBuf,
    /// Protected invitation file; omit only to resume the same saved request.
    #[arg(long)]
    pub invitation_file: Option<PathBuf>,
}

/// Explicit same-binding recovery after an ambiguous Redeem and operator
/// issuance of a new one-use invitation. No new key or CSR is generated.
#[cfg(unix)]
#[derive(Clone, Debug, clap::Args)]
pub struct RefreshRedeemInvitationArgs {
    #[arg(long)]
    pub identity_dir: PathBuf,
    #[arg(long)]
    pub bundle_dir: PathBuf,
    #[arg(long)]
    pub new_invitation_file: PathBuf,
    /// Exclusive private journal outside the identity and public bundle.
    #[arg(long)]
    pub recovery_out: PathBuf,
}

#[derive(Clone, Debug, clap::Args)]
pub struct RenewArgs {
    #[arg(long)]
    pub identity_dir: PathBuf,
    #[arg(long)]
    pub bundle_dir: PathBuf,
    /// Return the current valid status when renewal is not yet due.
    #[arg(long)]
    pub if_due: bool,
}

#[derive(Clone, Debug, clap::Args)]
pub struct EnableOnlineArgs {
    #[arg(long)]
    pub identity_dir: PathBuf,
    #[arg(long)]
    pub old_bundle_dir: PathBuf,
    #[arg(long)]
    pub bundle_dir: PathBuf,
}

#[derive(Clone, Debug, clap::Args)]
pub struct OnlineStatusArgs {
    #[arg(long)]
    pub identity_dir: PathBuf,
}

#[derive(Clone, Debug, clap::Args)]
pub struct RecoverLocalArgs {
    #[arg(long)]
    pub device_id: String,
    #[arg(long)]
    pub identity_dir: PathBuf,
    #[arg(long)]
    pub bundle_dir: PathBuf,
    #[arg(long)]
    pub json: bool,
}

pub fn recover_local(args: &RecoverLocalArgs) -> Result<()> {
    let recovery: store::LocalRecovery = store::recover_local(
        &args.identity_dir,
        &args.bundle_dir,
        &args.device_id,
        registry::unix_now()?,
    )?;
    if args.json {
        println!("{}", serde_json::to_string(&recovery)?);
    } else {
        println!("device local recovery: {}", recovery.phase);
    }
    Ok(())
}

fn print_completion(completion: &LocalCompletion) -> Result<()> {
    println!("{}", serde_json::to_string(completion)?);
    ensure!(
        completion.certificate_valid_now,
        "saved enrollment was recovered, but its certificate is no longer valid"
    );
    Ok(())
}

pub async fn redeem(args: &RedeemArgs) -> Result<()> {
    let profile = OnlineProfile::load(&args.bundle_dir, &args.identity_dir)?;
    store::bind_initial_browser_identity(
        &args.identity_dir,
        profile.digest(),
        profile.browser_profile_id(),
    )?;
    if let Some(completion) =
        store::resume_online_response(&args.identity_dir, registry::unix_now()?)?
    {
        return print_completion(&completion);
    }
    let material = store::begin_online_request(
        &args.identity_dir,
        Operation::Redeem,
        profile.digest(),
        args.invitation_file.as_deref(),
        registry::unix_now()?,
    )?;
    let completion = perform(&args.identity_dir, &profile, &material).await?;
    print_completion(&completion)
}

#[cfg(target_os = "android")]
pub async fn redeem_token(identity_dir: &Path, bundle_dir: &Path, token: &str) -> Result<()> {
    let profile = OnlineProfile::load(bundle_dir, identity_dir)?;
    if let Some(completion) = store::resume_online_response(identity_dir, registry::unix_now()?)? {
        ensure!(
            completion.certificate_valid_now,
            "saved enrollment was recovered, but its certificate is no longer valid"
        );
        return Ok(());
    }
    let material = store::begin_online_request_token(
        identity_dir,
        Operation::Redeem,
        profile.digest(),
        token,
        registry::unix_now()?,
    )?;
    let completion = perform(identity_dir, &profile, &material).await?;
    ensure!(
        completion.certificate_valid_now,
        "saved enrollment was recovered, but its certificate is no longer valid"
    );
    Ok(())
}

#[cfg(unix)]
pub async fn refresh_redeem_invitation(args: &RefreshRedeemInvitationArgs) -> Result<()> {
    ensure!(
        args.bundle_dir.is_absolute()
            && args.bundle_dir.canonicalize()? == args.bundle_dir
            && !args.recovery_out.starts_with(&args.bundle_dir)
            && !args.new_invitation_file.starts_with(&args.bundle_dir),
        "refresh recovery and invitation must stay outside the public bundle"
    );
    let profile = OnlineProfile::load(&args.bundle_dir, &args.identity_dir)?;
    store::bind_initial_browser_identity(
        &args.identity_dir,
        profile.digest(),
        profile.browser_profile_id(),
    )?;
    if let Some(completion) =
        store::resume_online_response(&args.identity_dir, registry::unix_now()?)
            .context("refresh saved-response preflight")?
    {
        return print_completion(&completion);
    }
    let snapshot = store::prepare_refresh(&args.identity_dir, profile.digest())
        .context("refresh pending snapshot")?;
    // Query the original binding under fresh pinned TLS and PoP before any
    // local token read or mutation. An ambiguous exchange is terminal here.
    let receipt = exchange(
        &args.identity_dir,
        &profile,
        &snapshot.material,
        ProofPurpose::Receipt,
        &registry::unix_now,
    )
    .await
    .context("refresh original receipt exchange");
    refresh_after_receipt(args, &profile, &snapshot, receipt).await
}

#[cfg(unix)]
async fn refresh_after_receipt(
    args: &RefreshRedeemInvitationArgs,
    profile: &OnlineProfile,
    snapshot: &store::RefreshSnapshot,
    receipt: Result<ExchangeResponse>,
) -> Result<()> {
    match receipt? {
        ExchangeResponse::Issued { receipt } => {
            let completion = accept_issued(&args.identity_dir, &receipt, &registry::unix_now, None)
                .await
                .context("refresh original issuance persistence")?;
            print_completion(&completion)
        }
        ExchangeResponse::Failed {
            code: FailureCode::Rejected,
        } => {
            let replacement = store::replace_refresh_invitation(
                &args.identity_dir,
                profile.digest(),
                snapshot,
                &args.new_invitation_file,
                &args.recovery_out,
            )
            .context("refresh pending invitation replacement")?;
            let completion = perform(&args.identity_dir, profile, &replacement)
                .await
                .context("refresh new authorization")?;
            print_completion(&completion)
        }
        ExchangeResponse::Failed { .. } => {
            bail!("authority did not conclusively reject the original receipt; request retained")
        }
    }
}

pub async fn renew(args: &RenewArgs) -> Result<()> {
    if let Some(completion) = store::resume_online_response_for_bundle(
        &args.identity_dir,
        &args.bundle_dir,
        registry::unix_now()?,
    )? {
        return print_completion(&completion);
    }
    let (profile, renewal) = OnlineProfile::load_renewal(&args.bundle_dir, &args.identity_dir)?;
    let status: store::OnlineStatus =
        store::online_status(&args.identity_dir, registry::unix_now()?)?;
    if args.if_due && !status.pending && !status.renewal_due {
        ensure!(
            status.state == "ready",
            "renewal requires a currently valid identity"
        );
        println!("{}", serde_json::to_string(&status)?);
        return Ok(());
    }
    let material = store::begin_online_request(
        &args.identity_dir,
        Operation::Renew,
        profile.digest(),
        None,
        registry::unix_now()?,
    )?;
    let completion = perform_with_transition(
        &args.identity_dir,
        &profile,
        &material,
        &registry::unix_now,
        renewal.as_ref(),
    )
    .await?;
    print_completion(&completion)
}

pub fn enable_online(args: &EnableOnlineArgs) -> Result<()> {
    let intent = OnlineMigration::validate(&args.old_bundle_dir, &args.bundle_dir)?;
    store::enable_online(&args.identity_dir, &intent)?;
    println!("{{\"state\":\"online_profile_enabled\"}}");
    Ok(())
}

pub fn online_status(args: &OnlineStatusArgs) -> Result<()> {
    store::resume_online_response(&args.identity_dir, registry::unix_now()?)?;
    let status: store::OnlineStatus =
        store::online_status(&args.identity_dir, registry::unix_now()?)?;
    println!("{}", serde_json::to_string(&status)?);
    Ok(())
}

async fn exchange(
    identity: &std::path::Path,
    profile: &OnlineProfile,
    material: &RequestMaterial,
    purpose: ProofPurpose,
    clock: &Clock,
) -> Result<ExchangeResponse> {
    // The connector returns only after both explicit TLS trust checks. Neither
    // the invitation nor the device CSR is available to the outer carrier.
    let mut connection = crate::relay::open_enrollment(profile).await?;
    let deadline = connection.deadline();
    let challenge =
        tokio::time::timeout_at(deadline, wire::read_challenge(connection.stream_mut())).await??;
    // The proof is checked against this clock. A host a second or two behind
    // the authority used to fail it three times and report the exchange as
    // temporarily unavailable, without the authority ever seeing a request.
    let now = signing_now(challenge.expires_at_unix_secs, clock).await?;
    tokio::time::timeout_at(deadline, async {
        // A running client's monitor reads the same store; one lock per process.
        let signature = crate::device_renewal::with_protected_reads(|| {
            store::sign_online_request(identity, &material.binding, &challenge, purpose, now)
        })?;
        let authorize = purpose == ProofPurpose::Authorize;
        let request = wire::ExchangeRequest {
            binding: material.binding.clone(),
            purpose,
            csr_pem: material.csr_pem.clone(),
            predecessor_certificate_pem: if authorize {
                material.predecessor_certificate_pem.clone()
            } else {
                None
            },
            invitation: if authorize {
                material.invitation.as_ref().map(|v| v.to_string())
            } else {
                None
            },
            signature: hex::encode(signature),
            predecessor_signature: None,
        };
        wire::write_request(connection.stream_mut(), &request).await?;
        Ok::<_, anyhow::Error>(wire::read_response(connection.stream_mut()).await?)
    })
    .await?
}

/// Local wall clock in Unix seconds; tests substitute a lagging one.
pub(crate) type Clock = dyn Fn() -> std::io::Result<u64> + Sync;

/// Longest local clock lag behind the enrollment authority that enrollment
/// waits out. The authority stamps a challenge expiry and a new certificate's
/// not_before from its own current second. A host whose clock was set at boot
/// from the one-second RTC and has not synchronised yet runs up to a second
/// behind (more with RTC drift). The proof transcript admits an expiry only
/// through `now + CHALLENGE_SECS`, so that same lag makes the challenge
/// unsignable until the local second catches the authority. A larger lag is
/// the operator's clock to fix.
const ISSUED_CLOCK_LAG_MAX_SECS: u64 = 10;

/// How a challenge expiry sits relative to `now`. The authority sets
/// `expires_at` to its own second plus `CHALLENGE_SECS`.
#[derive(Debug, PartialEq, Eq)]
enum ChallengeClock {
    Ready,
    /// Local clock is behind, and the gap is inside the acceptance bound.
    Wait(u64),
    /// Local clock is behind by more than the acceptance bound.
    Behind(u64),
    /// Local clock is already past the challenge. Waiting cannot help.
    Ahead(u64),
}

fn challenge_clock(expires_at: u64, now: u64) -> ChallengeClock {
    if expires_at > now && expires_at <= now.saturating_add(CHALLENGE_SECS) {
        return ChallengeClock::Ready;
    }
    if expires_at <= now {
        let authority_now = expires_at.saturating_sub(CHALLENGE_SECS);
        return ChallengeClock::Ahead(now.saturating_sub(authority_now));
    }
    let lag = expires_at
        .saturating_sub(CHALLENGE_SECS)
        .saturating_sub(now);
    if lag > ISSUED_CLOCK_LAG_MAX_SECS {
        ChallengeClock::Behind(lag)
    } else {
        ChallengeClock::Wait(lag)
    }
}

fn clock_behind(lag: u64) -> anyhow::Error {
    anyhow::Error::new(aegis_client::runtime_errors::ProfileCommandFailure {
        kind: "clock_behind_authority",
        message: format!(
            "the local clock is {lag} s behind the enrollment authority; synchronise it \
             (timedatectl), then run the same command again: the request is retained"
        ),
    })
}

fn clock_ahead(by: u64) -> anyhow::Error {
    anyhow::Error::new(aegis_client::runtime_errors::ProfileCommandFailure {
        kind: "clock_ahead_of_authority",
        message: format!(
            "the local clock is {by} s ahead of the enrollment authority; synchronise it \
             (timedatectl), then run the same command again: the request is retained"
        ),
    })
}

fn clock_refusal(error: &anyhow::Error) -> bool {
    matches!(
        aegis_client::runtime_errors::anyhow_error_kind_code(error),
        Some("clock_behind_authority" | "clock_ahead_of_authority")
    )
}

/// Local second that can sign `expires_at`, after a short wait when this
/// clock is behind the authority that stamped the challenge.
async fn signing_now(expires_at: u64, clock: &Clock) -> Result<u64> {
    let now = clock()?;
    let lag = match challenge_clock(expires_at, now) {
        ChallengeClock::Ready => return Ok(now),
        ChallengeClock::Ahead(by) => return Err(clock_ahead(by)),
        ChallengeClock::Behind(lag) => return Err(clock_behind(lag)),
        ChallengeClock::Wait(lag) => lag,
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(lag.saturating_add(2));
    loop {
        let now = clock()?;
        match challenge_clock(expires_at, now) {
            ChallengeClock::Ready => return Ok(now),
            ChallengeClock::Ahead(by) => return Err(clock_ahead(by)),
            ChallengeClock::Behind(lag) => return Err(clock_behind(lag)),
            ChallengeClock::Wait(lag) => {
                if tokio::time::Instant::now() >= deadline {
                    return Err(clock_behind(lag));
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// Accept an issued receipt once the local clock has reached its start. The
/// receipt is not verified yet: its not_before only bounds this short wait,
/// and `accept_online_response` keeps the unchanged strict validity check.
async fn accept_issued(
    identity: &std::path::Path,
    receipt: &wire::EnrollmentReceipt,
    clock: &Clock,
    renewal: Option<&RenewalTransition>,
) -> Result<LocalCompletion> {
    let start = receipt.not_before_unix_secs;
    let lag = start.saturating_sub(clock()?);
    if lag > ISSUED_CLOCK_LAG_MAX_SECS {
        return Err(clock_behind(lag));
    }
    if lag > 0 {
        // Bounded even if the local clock stalls.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(lag + 2);
        while clock()? < start {
            ensure!(
                tokio::time::Instant::now() < deadline,
                "the local clock did not reach the issued certificate start; the request is retained"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    let now = clock()?;
    crate::device_renewal::with_protected_reads(|| match renewal {
        Some(RenewalTransition::Ca(renewal)) => store::accept_signed_ca_transition(
            identity,
            receipt,
            &renewal.transition,
            &renewal.successor_ca_pem,
            now,
        ),
        Some(RenewalTransition::Profile(renewal)) => {
            store::accept_signed_profile_transition_for_bundle(
                identity,
                receipt,
                &renewal.transition,
                &renewal.successor_bundle,
                renewal.successor_browser_binding.as_ref(),
                now,
            )
        }
        None => store::accept_online_response(identity, receipt, now),
    })
}

pub(crate) async fn perform(
    identity: &std::path::Path,
    profile: &OnlineProfile,
    material: &RequestMaterial,
) -> Result<LocalCompletion> {
    perform_with_clock(identity, profile, material, &registry::unix_now).await
}

pub(crate) async fn perform_with_clock(
    identity: &std::path::Path,
    profile: &OnlineProfile,
    material: &RequestMaterial,
    clock: &Clock,
) -> Result<LocalCompletion> {
    perform_with_transition(identity, profile, material, clock, None).await
}

fn enrollment_named(kind: &'static str, message: &str) -> anyhow::Error {
    anyhow::Error::new(aegis_client::runtime_errors::ProfileCommandFailure {
        kind,
        message: message.to_owned(),
    })
}

enum ExchangeFailure {
    AuthorityUnavailable,
    Transport(anyhow::Error),
}

async fn perform_with_transition(
    identity: &std::path::Path,
    profile: &OnlineProfile,
    material: &RequestMaterial,
    clock: &Clock,
    renewal: Option<&RenewalTransition>,
) -> Result<LocalCompletion> {
    let mut purpose = if material.resume {
        ProofPurpose::Receipt
    } else {
        ProofPurpose::Authorize
    };
    let mut last = None;
    // Each attempt has a fresh connection challenge and a bounded TLS session.
    // Lost delivery never creates another request or another private key.
    for attempt in 0..3 {
        match exchange(identity, profile, material, purpose, clock).await {
            Ok(ExchangeResponse::Issued { receipt }) => {
                return accept_issued(identity, &receipt, clock, renewal).await;
            }
            Ok(ExchangeResponse::Failed {
                code: FailureCode::Rejected,
            }) if purpose == ProofPurpose::Receipt => {
                purpose = ProofPurpose::Authorize;
                last = None;
            }
            Ok(ExchangeResponse::Failed {
                code: FailureCode::Rejected,
            }) => {
                return Err(enrollment_named(
                    "enrollment_rejected",
                    "the enrollment authority rejected this request; the local request is \
                     retained. Check that the invitation is unused and was issued for this \
                     device, then run the same command again",
                ));
            }
            Ok(ExchangeResponse::Failed {
                code: FailureCode::RecoveryRequired,
            }) => {
                return Err(enrollment_named(
                    "enrollment_recovery_required",
                    "enrollment requires authority recovery; the local request is retained",
                ));
            }
            Err(error) if clock_refusal(&error) => return Err(error),
            Ok(ExchangeResponse::Failed {
                code: FailureCode::Busy | FailureCode::Unavailable,
            }) => {
                last = Some(ExchangeFailure::AuthorityUnavailable);
                purpose = ProofPurpose::Receipt;
            }
            Err(error) => {
                last = Some(ExchangeFailure::Transport(error));
                purpose = ProofPurpose::Receipt;
            }
        }
        if attempt < 2 {
            tokio::time::sleep(Duration::from_millis(100 * (attempt + 1))).await;
        }
    }
    match last {
        Some(ExchangeFailure::Transport(error))
            if aegis_client::runtime_errors::anyhow_error_kind_code(&error).is_some() =>
        {
            Err(error)
        }
        Some(ExchangeFailure::Transport(_)) => Err(enrollment_named(
            "enrollment_transport_failed",
            "the enrollment exchange did not finish; run the same command again: the local \
             request is retained",
        )),
        Some(ExchangeFailure::AuthorityUnavailable) | None => Err(enrollment_named(
            "enrollment_authority_unavailable",
            "the enrollment authority is not issuing right now. Its device policy lasts at most \
             one hour and may need a refresh, or the authority is restarting. Ask the operator \
             to refresh the device policy, then run the same command again: the local request \
             is retained",
        )),
    }
}

#[cfg(all(test, unix))]
#[path = "device_enrollment_tests.rs"]
mod tests;
