//! Media-control v2: broker credential first, then mandatory device mTLS owned
//! by the product. No begin/claim/token/resource is issued by this preface.
use super::*;

mod authorization;
pub use authorization::{MediaDeviceAuthorization, MediaDeviceLease};

#[cfg(test)]
mod tests;

pub async fn begin_media_device_v2<S>(
    tls: &mut tokio_rustls::client::TlsStream<S>,
    key: AdmissionKey,
    deadline: Instant,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    if Instant::now() >= deadline {
        return Err(Error::Deadline);
    }
    tokio::time::timeout_at(
        deadline,
        write_frame(
            tls,
            &SignalingRequest::new(Role::Client, key, Operation::MediaDeviceAuthV2),
        ),
    )
    .await
    .map_err(|_| Error::Deadline)?
}

impl OwnedBroker {
    /// Only the verified outer TLS owner may call this. A successful preface
    /// authenticates broker custody, NOT the device: perform nested mTLS next.
    pub async fn accept_media_device_v2<S>(
        &self,
        tls: &mut tokio_rustls::server::TlsStream<S>,
        deadline: Instant,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        if Instant::now() >= deadline {
            return Err(Error::Deadline);
        }
        let request: SignalingRequest = tokio::time::timeout_at(deadline, read_frame(tls))
            .await
            .map_err(|_| Error::Deadline)??;
        if request.role != Role::Client
            || !matches!(request.operation, Operation::MediaDeviceAuthV2)
        {
            return Err(Error::Admission);
        }
        self.authenticate(Role::Client, &request.key)
    }
}
