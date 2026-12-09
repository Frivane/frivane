//! Bounded reliable overflow lane inside the existing authenticated TLS stream.
//! It shares the target grant, UDP socket and revocation owner with DATAGRAM.
use super::{datagram, Binding, Codec};
use std::io;
use tokio::io::{AsyncRead, AsyncWrite};

pub(super) async fn run<S>(
    binding: Binding,
    mut receive: Codec,
    control: &mut S,
    wire: &mut tokio::io::DuplexStream,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let (mut control_read, mut control_write) = tokio::io::split(control);
    let (mut local_read, mut local_write) = tokio::io::split(wire);
    // At most two complete packets wait for the local reader. No independent
    // tasks outlive the driver; partial frame reads are never restarted.
    let (received, mut incoming) = tokio::sync::mpsc::channel::<Vec<u8>>(2);
    let unreliable = async {
        loop {
            let packet = binding.receive(&mut receive).await?;
            received
                .send(packet)
                .await
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
        }
        #[allow(unreachable_code)]
        io::Result::Ok(())
    };
    let reliable = async {
        while let Some(packet) = datagram::read(&mut control_read).await? {
            received
                .send(packet)
                .await
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
        }
        io::Result::Ok(())
    };
    let deliver = async {
        while let Some(packet) = incoming.recv().await {
            datagram::write(&mut local_write, &packet).await?;
        }
        io::Result::Ok(())
    };
    let outgoing = async {
        while let Some(packet) = datagram::read(&mut local_read).await? {
            datagram::write(&mut control_write, &packet).await?;
        }
        io::Result::Ok(())
    };
    tokio::select! {
        biased;
        result = reliable => result,
        result = unreliable => result,
        result = outgoing => result,
        result = deliver => result,
    }
}
