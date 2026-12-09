//! Local certificate admission before the shell is allowed to create a VPN.
use super::*;
use crate::device_certificate_status::{CertificateStatus, DeviceRefusal};
use crate::online_expectation::OnlineExpectation;
use aegis_core::secure_channel::registry;

struct Cached {
    checked: Option<Instant>,
    bounds: Option<(u64, u64)>,
    refusal: Option<DeviceRefusal>,
}

static CACHED: Mutex<Cached> = Mutex::new(Cached {
    checked: None,
    bounds: None,
    refusal: None,
});

fn now() -> Result<u64, DeviceRefusal> {
    registry::unix_now().map_err(|_| DeviceRefusal::Invalid)
}

fn read_admission(root: &Path) -> Result<(u64, u64, Option<DeviceRefusal>), DeviceRefusal> {
    OnlineProfile::load(&root.join("bundle"), &root.join("identity"))
        .map_err(|_| DeviceRefusal::Invalid)?;
    crate::device_renewal::with_protected_reads(|| {
        let (fingerprint, before, after) =
            device_identity::store::certificate_admission(&root.join("identity"), now()?)
                .map_err(|_| DeviceRefusal::Invalid)?;
        let refusal = crate::android_refusal_store::load(root, &fingerprint)
            .map_err(|_| DeviceRefusal::Invalid)?;
        Ok((before, after, refusal))
    })
}

fn refresh_locked(root: &Path) -> CertificateStatus {
    let admission = read_admission(root).ok();
    *lock(&CACHED) = Cached {
        checked: Some(Instant::now()),
        bounds: admission.map(|(before, after, _)| (before, after)),
        refusal: admission.and_then(|(_, _, refusal)| refusal),
    };
    current()
}

pub(super) fn check(root: &Path) -> Result<(), DeviceRefusal> {
    let _gate = lock(&RENEW_GATE);
    let status = refresh_locked(root);
    match lock(&CACHED).refusal {
        Some(reason) => Err(reason),
        None => status.admit(),
    }
}

/// Status polling never waits behind a network renewal. Keystore validation
/// is cached for 30 s; time boundaries are still evaluated on every render.
pub(super) fn refresh_status(root: &Path) {
    if lock(&CACHED)
        .checked
        .is_some_and(|checked| checked.elapsed() < Duration::from_secs(30))
    {
        return;
    }
    let Ok(_gate) = RENEW_GATE.try_lock() else {
        return;
    };
    refresh_locked(root);
}

pub(super) fn renewed(root: &Path) {
    // The caller already owns RENEW_GATE.
    refresh_locked(root);
}

pub(super) fn invalidate() {
    *lock(&CACHED) = Cached {
        checked: None,
        bounds: None,
        refusal: None,
    };
}

fn current() -> CertificateStatus {
    match (now(), lock(&CACHED).bounds) {
        (Ok(now), Some((before, after))) => CertificateStatus::at(now, before, after),
        _ => CertificateStatus::Invalid,
    }
}

pub(super) fn renew_label(renew: &'static str) -> &'static str {
    if current() == CertificateStatus::ExpiringSoon {
        "expiring_soon"
    } else {
        renew
    }
}

pub(super) fn idle_code(code: &'static str) -> &'static str {
    if let Some(reason) = lock(&CACHED).refusal {
        return reason.code();
    }
    // Keep a transient refusal even if this phone's clock considers the
    // certificate valid. An explicit start rechecks the protected Store.
    if matches!(code, "disconnected" | "need_invite") {
        current()
            .admit()
            .err()
            .map_or("disconnected", DeviceRefusal::code)
    } else {
        code
    }
}

/// Targetless authenticated startup ACK, using the same protected issuance
/// as the other clients. No app flow can race an already refused startup.
pub(super) fn expectation(root: &Path) -> Result<OnlineExpectation> {
    let _gate = lock(&RENEW_GATE);
    let profile = OnlineProfile::load(&root.join("bundle"), &root.join("identity"))?;
    crate::device_renewal::with_protected_reads(|| {
        device_identity::store::online_expectation_beside_renewal(
            &root.join("identity"),
            profile.digest(),
            registry::unix_now()?,
        )
    })
}

/// Rust owns admission; the JNI boolean only tells the shell whether it may
/// call Builder.establish. A second check in start closes any raced fd.
pub fn prepare_tunnel(root: &Path) -> bool {
    match check(root) {
        Ok(()) => true,
        Err(reason) => {
            finish(reason.code(), identity_present(root), read_lan(root), false);
            false
        }
    }
}
