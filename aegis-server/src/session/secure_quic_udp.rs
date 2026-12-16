//! The DATAGRAM data plane stays inside the existing authorization/revocation
//! select in secure.rs. It never acquires an independent target grant.
use aegis_core::{
    auto_capture_probe,
    secure_channel::{
        datagram,
        quic_datagram::{self, Binding, Keys},
        SessionPermit,
    },
};
use std::{io, time::Duration};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

pub(super) async fn forward<S>(
    control: S,
    binding: Binding,
    keys: Keys,
    target: &tokio::net::UdpSocket,
    idle: Duration,
    permit: &SessionPermit,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // Datagrams to the client go out whether or not it is still there, so
    // only what arrives from it keeps the session: its datagrams, and the
    // connection's receipts, which include the acknowledgements a client
    // sends while it only receives.
    let receipts = binding.clone();
    let (mut data, pump) = quic_datagram::channel(binding, keys, control);
    let mut data = permit.touching_reads(&mut data);
    tokio::select! {
        result = pump => result,
        result = super::secure_udp::copy(&mut data, target, idle) => result,
        () = permit.touch_on_receipts(|| receipts.received_packets(), RECEIPT_LOOK) => unreachable!(),
    }
}

/// How often a datagram session looks at its connection's receipts.
const RECEIPT_LOOK: Duration = Duration::from_secs(1);

pub(super) async fn capture<S>(
    mut control: S,
    binding: Binding,
    keys: Keys,
    deadline: tokio::time::Instant,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    control.write_u8(0).await?;
    control.flush().await?;
    let (mut data, pump) = quic_datagram::channel(binding, keys, control);
    let proof = async {
        let payload = datagram::read(&mut data)
            .await?
            .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
        if payload.len() != auto_capture_probe::CHALLENGE_BYTES {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        datagram::write(&mut data, &payload).await?;
        // A reliable stream close must not overtake the last queued datagram.
        tokio::time::sleep(Duration::from_millis(100)).await;
        Ok(())
    };
    tokio::time::timeout_at(deadline, async {
        tokio::select! { result = pump => result, result = proof => result }
    })
    .await
    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}
