//! The gRPC carrier's upload: local bytes to the relay, one gRPC message per
//! local read, never more than the relay's HTTP/2 window allows.
//!
//! Review D1 (13 Dec 2026): the loop used to hand each chunk to h2's
//! `send_data` without asking for flow-control capacity. h2 keeps such data
//! in memory without a limit. While a pause followed every chunk, that pause
//! was the only brake; once a bulk upload stopped pausing (super::uplink_pace)
//! the loop took 32 MiB from the program in 210 ms against a relay that read
//! nothing. A 2 GB upload over a slow link would sit in client memory, and on
//! Android the system kills a VPN that does that.
//!
//! Now each chunk waits for window (super::grpc::send_grpc_message) before
//! the next local read. What the program has handed over and the relay has
//! not yet granted is at most the window plus one chunk; TCP backpressure
//! reaches the program as it would with any other socket.
use super::grpc::{benign_h2_close, send_grpc_message_alive, SendClosed};
use super::policy::RelaySessionProfile;
use super::RelaySessionCounters;
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt};

/// Copy the local side to the relay until the local side ends, then end the
/// request stream. A benign close by the relay ends the copy without error.
pub(super) async fn pump<R: AsyncRead + Unpin>(
    local_read: &mut R,
    send_stream: &mut h2::SendStream<Bytes>,
    mut ping: Option<h2::PingPong>,
    profile: &RelaySessionProfile,
    counters: &RelaySessionCounters,
) -> anyhow::Result<()> {
    let mut buf = vec![0u8; super::policy::write_chunk_size(profile)];
    // Opt-in path record: where a second of upload goes (x64-live-21).
    #[cfg(windows)]
    let mut pace = crate::windows_grpc_pace::UploadPace::new();
    // A bulk upload is not paused between writes (super::uplink_pace).
    let mut uplink = super::uplink_pace::UplinkPace::new();
    let mut queued = None;
    loop {
        #[cfg(windows)]
        let began = std::time::Instant::now();
        let n = match queued.take() {
            Some(n) => n,
            None => local_read.read(&mut buf).await?,
        };
        #[cfg(windows)]
        pace.read(n, began.elapsed());
        if n == 0 {
            if let Err(err) = send_stream.send_data(Bytes::new(), true) {
                let err = anyhow::Error::from(err);
                if !benign_h2_close(&err) {
                    return Err(err);
                }
            }
            return Ok(());
        }
        counters.add_sent(n);
        #[cfg(windows)]
        let began = std::time::Instant::now();
        if let Err(err) =
            send_grpc_message_alive(send_stream, &buf[..n], false, ping.as_mut()).await
        {
            if benign_h2_close(&err) || err.downcast_ref::<SendClosed>().is_some() {
                return Ok(());
            }
            return Err(err);
        }
        #[cfg(windows)]
        let began = {
            pace.sent(began.elapsed());
            std::time::Instant::now()
        };
        queued = uplink.after_write(profile, local_read, &mut buf).await?;
        #[cfg(windows)]
        pace.paused(began.elapsed());
    }
}

#[cfg(test)]
#[path = "grpc_uplink_tests.rs"]
mod tests;
