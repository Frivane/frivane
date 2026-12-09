//! Shared or explicit directional wire budget below TLS. No bytes are inserted or rewritten.
use std::{
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Counts TCP payload, including the TLS handshake, ciphertext and H2 control
/// traffic. An exhausted budget fails closed; it never replays application data.
pub struct RotationIo<T> {
    inner: T,
    budget: WireBudget,
}

#[derive(Clone)]
pub(crate) struct WireBudget(Arc<Mutex<Credit>>);

struct Credit {
    read: usize,
    write: usize,
    total: Option<usize>,
    reserved_write: usize,
}

impl WireBudget {
    /// Reserve a complete bounded reply before any session mutation. There is
    /// only one POST on this connection. Later socket reads can use only
    /// surplus credit; they cannot consume the complete response's reserve.
    pub(crate) fn admit_response(&self, bytes: usize) -> bool {
        let mut credit = self.0.lock().unwrap();
        if bytes >= credit.write.min(credit.total.unwrap_or(usize::MAX)) {
            return false;
        }
        credit.reserved_write = bytes;
        true
    }
}

impl<T> RotationIo<T> {
    pub fn new(inner: T, byte_limit: usize) -> Self {
        Self::with_accounting(inner, byte_limit, crate::TcpRotationAccounting::Total)
    }

    pub fn with_accounting(
        inner: T,
        byte_limit: usize,
        accounting: crate::TcpRotationAccounting,
    ) -> Self {
        Self {
            inner,
            budget: WireBudget(Arc::new(Mutex::new(Credit {
                read: byte_limit,
                write: byte_limit,
                total: (accounting == crate::TcpRotationAccounting::Total).then_some(byte_limit),
                reserved_write: 0,
            }))),
        }
    }

    pub(crate) fn budget(&self) -> WireBudget {
        self.budget.clone()
    }
}

fn exhausted() -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "TCP rotation budget exhausted",
    )
}

impl<T: AsyncRead + Unpin> AsyncRead for RotationIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut credit = this.budget.0.lock().unwrap();
        let remaining = credit.read.min(credit.total.unwrap_or(usize::MAX));
        let available = credit.total.map_or(remaining, |total| {
            total.saturating_sub(credit.reserved_write)
        });
        if remaining != 0 && available == 0 {
            return Poll::Pending;
        }
        let remaining = remaining.min(available);
        if remaining == 0 {
            return Poll::Ready(Err(exhausted()));
        }
        let length = output.remaining().min(remaining);
        let mut limited = ReadBuf::new(output.initialize_unfilled_to(length));
        match Pin::new(&mut this.inner).poll_read(cx, &mut limited) {
            Poll::Ready(Ok(())) => {
                let read = limited.filled().len();
                output.advance(read);
                credit.read -= read;
                if let Some(total) = &mut credit.total {
                    *total -= read;
                }
                Poll::Ready(Ok(()))
            }
            result => result,
        }
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for RotationIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut credit = this.budget.0.lock().unwrap();
        let remaining = credit.write.min(credit.total.unwrap_or(usize::MAX));
        if remaining == 0 {
            return Poll::Ready(Err(exhausted()));
        }
        let length = bytes.len().min(remaining);
        match Pin::new(&mut this.inner).poll_write(cx, &bytes[..length]) {
            Poll::Ready(Ok(written)) => {
                credit.write -= written;
                credit.reserved_write = credit.reserved_write.saturating_sub(written);
                if let Some(total) = &mut credit.total {
                    *total -= written;
                }
                Poll::Ready(Ok(written))
            }
            result => result,
        }
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffers: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buffers.iter().all(|buffer| buffer.is_empty()) {
            return Poll::Ready(Ok(0));
        }
        let mut credit = this.budget.0.lock().unwrap();
        let remaining = credit.write.min(credit.total.unwrap_or(usize::MAX));
        if remaining == 0 {
            return Poll::Ready(Err(exhausted()));
        }
        let fits = buffers
            .iter()
            .try_fold(remaining, |left, buffer| left.checked_sub(buffer.len()))
            .is_some();
        let result = if fits {
            // Preserve the original TLS stack's writev and coalescing while
            // there is room. Default-off connections take this exact path.
            Pin::new(&mut this.inner).poll_write_vectored(cx, buffers)
        } else {
            let mut remaining = remaining;
            let mut limited = Vec::new();
            for buffer in buffers {
                let length = buffer.len().min(remaining);
                limited.push(io::IoSlice::new(&buffer[..length]));
                remaining -= length;
                if remaining == 0 {
                    break;
                }
            }
            Pin::new(&mut this.inner).poll_write_vectored(cx, &limited)
        };
        match result {
            Poll::Ready(Ok(written)) => {
                credit.write -= written;
                credit.reserved_write = credit.reserved_write.saturating_sub(written);
                if let Some(total) = &mut credit.total {
                    *total -= written;
                }
                Poll::Ready(Ok(written))
            }
            result => result,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
#[path = "rotation_io_tests.rs"]
mod tests;
