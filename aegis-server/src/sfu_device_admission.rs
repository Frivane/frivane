//! C1-F01: the media broker must not allocate resources before device admission.
use aegis_core::secure_channel::registry::AuthorizationLease;
use aegis_core::secure_channel::Server;
use aegis_webrtc::{MediaDeviceAuthorization, MediaDeviceLease, MediaGrantIssuer, OwnedBroker};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};

struct AuthorizedIssuer<'a, I> {
    issuer: &'a I,
    authorization: Arc<DeviceAuthorization>,
}

struct DeviceAuthorization(AuthorizationLease);

impl MediaDeviceAuthorization for DeviceAuthorization {
    fn check_current(&self) -> aegis_webrtc::Result<()> {
        self.0
            .check_dynamic_current()
            .map_err(|_| aegis_webrtc::Error::Admission)
    }
    fn revoked(&self) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            let _ = self.0.revoked().await;
        })
    }
}

impl<I: MediaGrantIssuer> MediaGrantIssuer for AuthorizedIssuer<'_, I> {
    fn device_authorization(&self) -> Option<MediaDeviceLease> {
        Some(self.authorization.clone())
    }
    fn authorize_control(&self, role: aegis_webrtc::Role) -> aegis_webrtc::Result<()> {
        if role != aegis_webrtc::Role::Client {
            return Err(aegis_webrtc::Error::Admission);
        }
        self.authorization
            .check_current()
            .map_err(|_| aegis_webrtc::Error::Admission)?;
        self.issuer.authorize_control(role)
    }
    fn issue_client(
        &self,
        descriptor: aegis_webrtc::sfu_media::ProvisionedSession,
    ) -> aegis_webrtc::Result<aegis_webrtc::sfu_media::ProtectedMediaGrant> {
        self.authorization
            .check_current()
            .map_err(|_| aegis_webrtc::Error::Admission)?;
        let grant = self.issuer.issue_client(descriptor)?;
        self.authorization
            .check_current()
            .map_err(|_| aegis_webrtc::Error::Admission)?;
        Ok(grant)
    }
}

pub(crate) async fn serve<S, I>(
    broker: &OwnedBroker,
    issuer: &I,
    mut tls: tokio_rustls::server::TlsStream<S>,
    device: &Server,
) -> aegis_webrtc::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    I: MediaGrantIssuer,
{
    use aegis_webrtc::Error;
    if !device.has_dynamic_registry() {
        return Err(Error::Admission);
    }
    let permit = device
        .try_acquire_handshake(None)
        .map_err(|_| Error::Capacity)?;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    broker.accept_media_device_v2(&mut tls, deadline).await?;
    let (tls, authorization) = tokio::time::timeout_at(deadline, device.accept_with_lease(tls))
        .await
        .map_err(|_| Error::Deadline)?
        .map_err(|_| Error::Admission)?;
    if tokio::time::Instant::now() >= deadline {
        return Err(Error::Deadline);
    }
    authorization
        .check_dynamic_current()
        .map_err(|_| Error::Admission)?;
    drop(permit);
    let issuer = AuthorizedIssuer {
        issuer,
        authorization: Arc::new(DeviceAuthorization(authorization.clone())),
    };
    tokio::select! {
        biased;
        _=authorization.revoked()=>Err(Error::Admission),
        result=broker.serve_tls_media(tls,&issuer)=>result,
    }
}

#[cfg(all(test, unix))]
pub(crate) mod tests;
