//! Bounded callback-to-tokio byte stream. No worker task survives stream Drop.
use super::{
    ffi::{self, Object, Raw},
    path::Binding,
};
use aegis_family_safari::apple_native::buffer::{RxBuffer, TxCredit, RX_CHUNK};
use block2::RcBlock;
use dispatch2::{DispatchData, DispatchQueue, DispatchRetained};
use std::{
    io,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard},
    task::{Context, Poll, Waker},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Default)]
pub(super) struct Shared {
    pub ready: bool,
    pub verified: bool,
    pub alpn: Vec<u8>,
    pub error: Option<io::ErrorKind>,
    rx: RxBuffer,
    tx: TxCredit,
    shutdown_started: bool,
    shutdown_done: bool,
    connect: Option<Waker>,
    read: Option<Waker>,
    write: Option<Waker>,
}
impl Shared {
    pub fn certificate_result(&mut self, accepted: bool) {
        self.verified = accepted;
        if !accepted {
            self.error.get_or_insert(io::ErrorKind::InvalidData);
            self.wake();
        }
    }
    fn wake(&mut self) {
        for waker in [&mut self.connect, &mut self.read, &mut self.write] {
            if let Some(waker) = waker.take() {
                waker.wake();
            }
        }
    }
    fn result(&self) -> io::Result<()> {
        self.error.map_or(Ok(()), |kind| {
            Err(io::Error::new(kind, "apple_native_connection_failed"))
        })
    }
}

pub(super) struct Connection {
    pub raw: Object,
    pub binding: Binding,
    pub shared: Arc<Mutex<Shared>>,
    pub _queue: DispatchRetained<DispatchQueue>,
}
impl Connection {
    pub fn lock(&self) -> MutexGuard<'_, Shared> {
        self.shared.lock().unwrap_or_else(|e| e.into_inner())
    }
    pub fn fail(&self, kind: io::ErrorKind) {
        {
            let mut s = self.lock();
            s.error.get_or_insert(kind);
            s.wake();
        }
        // SAFETY: held +1 NW connection. Cancellation is idempotent.
        unsafe { ffi::nw_connection_cancel(self.raw.raw()) }
    }
    pub async fn ready(&self) -> io::Result<Vec<u8>> {
        std::future::poll_fn(|cx| {
            let mut s = self.lock();
            if let Err(e) = s.result() {
                return Poll::Ready(Err(e));
            }
            if s.ready {
                return Poll::Ready(Ok(s.alpn.clone()));
            }
            s.connect = Some(cx.waker().clone());
            Poll::Pending
        })
        .await
    }
    pub fn became_ready(&self, alpn: Vec<u8>) {
        let mut s = self.lock();
        if s.error.is_some() {
            return;
        }
        s.ready = true;
        s.alpn = alpn;
        s.wake();
    }
    fn receive(self: &Arc<Self>) {
        {
            let mut s = self.lock();
            if s.error.is_some() || !s.ready || !s.rx.wants_more() {
                return;
            }
            s.rx.armed();
        }
        let weak = Arc::downgrade(self);
        let completion = RcBlock::new(
            move |data: *mut DispatchData, _: Raw, complete: objc2::runtime::Bool, error: Raw| {
                let Some(connection) = weak.upgrade() else {
                    return;
                };
                if !error.is_null() {
                    // SAFETY: NW lends this error for the callback.
                    connection.fail(unsafe { ffi::error_kind(error) });
                    return;
                }
                // SAFETY: borrowed dispatch data is live for this callback. Check
                // its bound before copying non-contiguous regions into our buffer.
                let bytes = unsafe {
                    match data.as_ref() {
                        Some(data) if data.size() <= RX_CHUNK => data.to_vec(),
                        Some(_) => {
                            connection.fail(io::ErrorKind::InvalidData);
                            return;
                        }
                        None => Vec::new(),
                    }
                };
                let failed = {
                    let mut s = connection.lock();
                    if s.error.is_some() {
                        return;
                    }
                    let failed = s.rx.deliver(&bytes, complete.as_bool()).is_err();
                    s.wake();
                    failed
                };
                if failed {
                    connection.fail(io::ErrorKind::InvalidData);
                }
            },
        );
        // SAFETY: connection is retained; NW copies the completion block.
        unsafe { ffi::nw_connection_receive(self.raw.raw(), 1, RX_CHUNK as u32, &completion) }
    }
    fn send(self: &Arc<Self>, bytes: &[u8], final_send: bool) {
        let data = (!bytes.is_empty()).then(|| DispatchData::from_bytes(bytes));
        let len = bytes.len();
        let weak = Arc::downgrade(self);
        let completion = RcBlock::new(move |error: Raw| {
            let Some(connection) = weak.upgrade() else {
                return;
            };
            if !error.is_null() {
                // SAFETY: NW lends this error for the callback.
                connection.fail(unsafe { ffi::error_kind(error) });
                return;
            }
            let failed = {
                let mut s = connection.lock();
                if s.error.is_some() {
                    return;
                }
                let failed = s.tx.complete(len).is_err();
                s.shutdown_done |= final_send;
                s.wake();
                failed
            };
            if failed {
                connection.fail(io::ErrorKind::InvalidData);
            }
        });
        // SAFETY: NW retains data and copies the completion; static contexts
        // are borrowed constants. The final context closes only the write side.
        unsafe {
            let context = if final_send {
                ffi::_nw_content_context_final_send
            } else {
                ffi::_nw_content_context_default_message
            };
            ffi::nw_connection_send(self.raw.raw(), data.as_deref(), context, true, &completion);
        }
    }
}
impl Drop for Connection {
    fn drop(&mut self) {
        // No callback owns a strong reference: after Drop callbacks only see a
        // dead Weak. NW drains/cancels its own callbacks and retains its queue.
        unsafe { ffi::nw_connection_cancel(self.raw.raw()) }
    }
}

/// One authenticated TLS stream, or one native QUIC bidirectional stream.
/// QUIC is the OS implementation, not a qualified Safari/H3 transport.
pub struct NativeStream {
    pub(super) connection: Arc<Connection>,
    pub(super) alpn: Vec<u8>,
}
impl NativeStream {
    pub fn alpn_protocol(&self) -> &[u8] {
        &self.alpn
    }
}
impl AsyncRead for NativeStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let result = {
            let mut s = self.connection.lock();
            if let Err(e) = s.result() {
                return Poll::Ready(Err(e));
            }
            let count = s.rx.read(out.initialize_unfilled());
            out.advance(count);
            if count > 0 || s.rx.is_finished() {
                Poll::Ready(Ok(()))
            } else {
                s.read = Some(cx.waker().clone());
                Poll::Pending
            }
        };
        self.connection.receive();
        result
    }
}
impl AsyncWrite for NativeStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let count = {
            let mut s = self.connection.lock();
            if let Err(e) = s.result() {
                return Poll::Ready(Err(e));
            }
            if s.shutdown_started {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "apple_native_write_closed",
                )));
            }
            let count = s.tx.take(bytes.len());
            if count == 0 {
                s.write = Some(cx.waker().clone());
                return Poll::Pending;
            }
            count
        };
        self.connection.send(&bytes[..count], false);
        Poll::Ready(Ok(count))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut s = self.connection.lock();
        if let Err(e) = s.result() {
            return Poll::Ready(Err(e));
        }
        if s.tx.in_flight() == 0 {
            Poll::Ready(Ok(()))
        } else {
            s.write = Some(cx.waker().clone());
            Poll::Pending
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => {}
            other => return other,
        }
        let start = {
            let mut s = self.connection.lock();
            if s.shutdown_done {
                return Poll::Ready(Ok(()));
            }
            s.write = Some(cx.waker().clone());
            let start = !s.shutdown_started;
            s.shutdown_started = true;
            start
        };
        if start {
            self.connection.send(&[], true);
        }
        Poll::Pending
    }
}
