//! Broker-local linkage from authenticated device control to both media roles.
use super::*;
use std::{future::Future, pin::Pin, sync::Arc};

#[cfg(test)]
mod tests;

/// Implemented by the product's verified device lease, not by wire credentials.
/// The generic broker deliberately knows no certificate or registry format.
pub trait MediaDeviceAuthorization: Send + Sync {
    fn check_current(&self) -> Result<()>;
    fn revoked(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;
}

pub type MediaDeviceLease = Arc<dyn MediaDeviceAuthorization>;

impl OwnedBroker {
    pub(crate) fn begin_media_for_issuer<I: MediaGrantIssuer>(
        &self,
        key: &AdmissionKey,
        issuer: &I,
    ) -> Result<SessionId> {
        let device = issuer.device_authorization();
        if let Some(device) = &device {
            device.check_current()?;
        }
        self.begin_media_with_device(key, device)
    }

    pub(crate) fn check_media_device_binding(
        &self,
        session: SessionId,
        presented: Option<&MediaDeviceLease>,
    ) -> Result<()> {
        let pending = self.media_pending.lock().map_err(|_| Error::Signaling)?;
        let entry = pending.get(&session).ok_or(Error::Session)?;
        match (&entry.device, presented) {
            (None, None) => Ok(()), // Generic broker only, not the product v2 wrapper.
            (Some(expected), Some(actual)) if Arc::ptr_eq(expected, actual) => {
                expected.check_current()
            }
            _ => Err(Error::Admission),
        }
    }

    /// Only the admitted in-process intermediary can recover the exact session's
    /// device proof. A generic/legacy reservation has no proof and is refused.
    pub fn media_device_authorization(
        &self,
        role: Role,
        key: &AdmissionKey,
        session: SessionId,
        claim: Option<SessionId>,
    ) -> Result<MediaDeviceLease> {
        self.authenticate(role, key)?;
        if role != Role::Intermediary {
            return Err(Error::Admission);
        }
        let pending = self.media_pending.lock().map_err(|_| Error::Signaling)?;
        let entry = pending.get(&session).ok_or(Error::Session)?;
        if entry.expires <= Instant::now() || !entry.claimed || claim != Some(entry.claim) {
            return Err(Error::Session);
        }
        entry.device.clone().ok_or(Error::Admission)
    }
}
