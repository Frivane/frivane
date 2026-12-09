//! Local framing adapter for the enrolled QUIC UDP channel.
use super::*;

/// Local u16 framing adapter. It carries plaintext only inside this process;
/// small frames become independent HTTP Datagrams.
/// Oversized packets use the authenticated reliable lane of the same target.
/// A pump error is preserved across both lanes.
pub struct DatagramIo {
    pub(super) io: tokio::io::DuplexStream,
    pub(super) failure: Failure,
    pub(super) binding: Binding,
    pub(super) send: Codec,
    pub(super) frame: Vec<u8>,
    pub(super) length: Option<usize>,
    pub(super) pending: Vec<u8>,
    pub(super) pending_offset: usize,
}
impl DatagramIo {
    fn send_frame(&mut self) -> io::Result<()> {
        if self.frame.len() > self.binding.max_payload() {
            self.pending
                .extend_from_slice(&(self.frame.len() as u16).to_be_bytes());
            self.pending.extend_from_slice(&self.frame);
        } else {
            self.binding.send(&mut self.send, &self.frame)?;
        }
        self.frame.clear();
        self.length = None;
        Ok(())
    }

    fn poll_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.pending_offset < self.pending.len() {
            let n = std::task::ready!(
                Pin::new(&mut self.io).poll_write(cx, &self.pending[self.pending_offset..])
            )?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.pending_offset += n;
        }
        self.pending.clear();
        self.pending_offset = 0;
        Poll::Ready(Ok(()))
    }

    fn failure(&self) -> io::Result<()> {
        if let Some((kind, message)) = &*self.failure.lock().unwrap_or_else(|e| e.into_inner()) {
            return Err(io::Error::new(*kind, message.clone()));
        }
        Ok(())
    }
}
impl AsyncRead for DatagramIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.failure()?;
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}
impl AsyncWrite for DatagramIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.failure()?;
        std::task::ready!(self.poll_pending(cx))?;
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.length.is_none() {
            let n = (2 - self.frame.len()).min(bytes.len());
            self.frame.extend_from_slice(&bytes[..n]);
            if self.frame.len() == 2 {
                let size = u16::from_be_bytes([self.frame[0], self.frame[1]]) as usize;
                if size > datagram::MAX_PAYLOAD {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "secure datagram too large",
                    )));
                }
                self.frame.clear();
                self.length = Some(size);
                if size == 0 {
                    self.send_frame()?;
                }
            }
            return Poll::Ready(Ok(n));
        }
        let n = (self.length.expect("frame length") - self.frame.len()).min(bytes.len());
        self.frame.extend_from_slice(&bytes[..n]);
        if self.frame.len() == self.length.expect("frame length") {
            self.send_frame()?;
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.failure()?;
        std::task::ready!(self.poll_pending(cx))?;
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.failure()?;
        std::task::ready!(self.poll_pending(cx))?;
        if !self.frame.is_empty() || self.length.is_some() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "udp_quic_datagram_truncated_local_frame",
            )));
        }
        Poll::Ready(self.failure())
    }
}
