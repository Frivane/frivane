//! Product intermediary issuance/Join boundary, separated for admission regression tests.
use super::*;
use aegis_webrtc::MediaDeviceLease;

#[cfg(all(test, unix))]
mod tests;

pub(super) fn issue(
    broker: &OwnedBroker,
    issuer: &SfuBootstrap,
    role: Role,
    key: &AdmissionKey,
    session: SessionId,
    claim: Option<SessionId>,
) -> Result<IssuedMedia, MediaTransactionError> {
    let authorization = broker.media_device_authorization(role, key, session, claim)?;
    authorization.check_current()?;
    let descriptor = broker.take_claimed_media_v1(role, key, session, claim)?;
    checked_issue(&authorization, || {
        Ok(issuer.issue_for_authenticated_v1(descriptor)?)
    })
}

fn checked_issue<T>(
    authorization: &MediaDeviceLease,
    callback: impl FnOnce() -> Result<T, MediaTransactionError>,
) -> Result<T, MediaTransactionError> {
    authorization.check_current()?;
    let issued = callback()?;
    authorization.check_current()?;
    Ok(issued)
}

pub(super) async fn connect(
    broker: &OwnedBroker,
    issuer: &SfuBootstrap,
    role: Role,
    key: &AdmissionKey,
    session: SessionId,
    claim: Option<SessionId>,
    path: aegis_webrtc::sfu_peer::SfuPath,
) -> Result<DeviceMediaSession, MediaTransactionError> {
    path.validate()
        .map_err(|_| MediaTransactionError::Issuer(BootstrapError::Configuration))?;
    let authorization = broker.media_device_authorization(role, key, session, claim)?;
    let issued = issue(broker, issuer, role, key, session, claim)?;
    let media = tokio::select! {
        biased;
        () = authorization.revoked() => return Err(aegis_webrtc::Error::Admission.into()),
        media = async {
            authorization.check_current()?;
            let signal = issuer.connect_authenticated_signal_on_path(issued, Some(&path.allowed_sfu_ips)).await?;
            authorization.check_current()?;
            let media = LiveMediaSession::from_authenticated(signal, path).await?;
            authorization.check_current()?;
            Ok::<_, MediaTransactionError>(media)
        } => media?,
    };
    Ok(DeviceMediaSession {
        media,
        authorization,
    })
}

pub(crate) struct DeviceMediaSession {
    media: LiveMediaSession,
    authorization: MediaDeviceLease,
}

impl DeviceMediaSession {
    pub(crate) async fn serve_inner_tls(
        self,
        server: aegis_core::secure_channel::Server,
        policy: &crate::config::TargetPolicyConfig,
        rate_limiter: &crate::rate_limit::RateLimiter,
        privacy: Option<&aegis_core::carrier_runtime::PrivacySettings>,
        operational_log: crate::operational_log::OperationalLogPolicy,
    ) -> Result<(), BootstrapError> {
        self.media
            .serve_inner_tls(
                self.authorization,
                server,
                policy,
                rate_limiter,
                privacy,
                operational_log,
            )
            .await
    }
}

/// JoinHandle drop detaches; cancellation of the parent must abort the pump.
pub(super) struct AbortWorker(pub tokio::task::AbortHandle);
impl Drop for AbortWorker {
    fn drop(&mut self) {
        self.0.abort();
    }
}
