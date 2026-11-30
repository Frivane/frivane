//! Test-only encrypted-write metadata. Never stores plaintext/ciphertext bodies.
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Default)]
pub(super) struct Trace {
    header: Vec<u8>,
    remaining: usize,
    record: Option<(u8, usize, bool)>,
    application: bool,
    failed: bool,
    records: Vec<(u8, usize, bool)>,
}

impl Trace {
    fn feed(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() && !self.failed {
            if self.remaining > 0 {
                let n = self.remaining.min(bytes.len());
                self.remaining -= n;
                bytes = &bytes[n..];
                if self.remaining == 0 {
                    if let Some(record) = self.record.take() {
                        self.records.push(record);
                    }
                    if self.records.len() > 256 {
                        self.failed = true;
                    }
                }
            } else {
                let n = (5 - self.header.len()).min(bytes.len());
                self.header.extend_from_slice(&bytes[..n]);
                bytes = &bytes[n..];
                if self.header.len() == 5 {
                    let size = usize::from(u16::from_be_bytes([self.header[3], self.header[4]]));
                    if size == 0 || size > 18432 || ![20, 21, 22, 23].contains(&self.header[0]) {
                        self.failed = true;
                        break;
                    }
                    self.record = Some((self.header[0], size + 5, self.application));
                    self.remaining = size;
                    self.header.clear();
                }
            }
        }
    }
    fn mark(&mut self) -> io::Result<()> {
        if self.failed || self.remaining != 0 || !self.header.is_empty() || self.application {
            return Err(io::Error::other(
                "TLS record boundary not clean at handshake completion",
            ));
        }
        self.application = true;
        Ok(())
    }
    pub(super) fn sizes(&self) -> io::Result<Vec<usize>> {
        if self.failed || self.remaining != 0 || !self.header.is_empty() || !self.application {
            return Err(io::Error::other("incomplete TLS record observation"));
        }
        Ok(self
            .records
            .iter()
            .filter_map(|(kind, n, app)| (*kind == 23 && *app).then_some(*n))
            .collect())
    }
}

tokio::task_local! {static TRACE:Arc<Mutex<Trace>>;}
pub(super) async fn scope<F: Future>(trace: Arc<Mutex<Trace>>, future: F) -> F::Output {
    TRACE.scope(trace, future).await
}

pub(super) struct Tap<T> {
    inner: T,
    trace: Option<Arc<Mutex<Trace>>>,
}
impl<T> Tap<T> {
    pub(super) fn new(inner: T) -> Self {
        Self {
            inner,
            trace: TRACE.try_with(Arc::clone).ok(),
        }
    }
    pub(super) fn mark_handshake(&self) -> io::Result<()> {
        if let Some(trace) = &self.trace {
            trace.lock().unwrap().mark()?;
        }
        Ok(())
    }
    fn committed(&self, bytes: &[u8]) {
        if let Some(trace) = &self.trace {
            trace.lock().unwrap().feed(bytes);
        }
    }
}
impl<T: AsyncRead + Unpin> AsyncRead for Tap<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}
impl<T: AsyncWrite + Unpin> AsyncWrite for Tap<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &result {
            this.committed(&buf[..*n]);
        }
        result
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(n)) = &result {
            let mut remaining = *n;
            for buf in bufs {
                let n = remaining.min(buf.len());
                this.committed(&buf[..n]);
                remaining -= n;
                if remaining == 0 {
                    break;
                }
            }
        }
        result
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(all(feature = "chrome-like-tls", any(unix, windows)))]
#[path = "tls_record_sizes_tests.rs"]
mod tests;

#[path = "tls_record_sizes_model_tests.rs"]
mod models;
