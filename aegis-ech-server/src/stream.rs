//! Bounded memory-BIO adapter. All native calls happen through an exclusive stream borrow.
use crate::identity::ServerContext;
use crate::native::{Bio, Session};
use aws_lc_sys as ssl;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const RECORD: usize = 16 * 1024;

pub struct TlsStream<S> {
    session: Session,
    _context: Arc<ServerContext>,
    io: S,
    input: *mut ssl::BIO,
    output: *mut ssl::BIO,
    pending: Vec<u8>,
    offset: usize,
    shutdown: bool,
}

// The SSL and both BIOs are exclusively owned and never accessed concurrently.
unsafe impl<S: Send> Send for TlsStream<S> {}

impl<S: AsyncRead + AsyncWrite + Unpin> TlsStream<S> {
    pub(crate) fn new(io: S, context: Arc<ServerContext>) -> anyhow::Result<Self> {
        // SAFETY: all allocations are guarded until ownership passes to SSL_set_bio.
        unsafe {
            let session = Session::new(ssl::SSL_new(context.ptr()))?;
            let input = Bio::new(ssl::BIO_new(ssl::BIO_s_mem()))?;
            let output = Bio::new(ssl::BIO_new(ssl::BIO_s_mem()))?;
            let input_ptr = input.ptr();
            let output_ptr = output.ptr();
            std::mem::forget(input);
            std::mem::forget(output);
            let (input, output) = (input_ptr, output_ptr);
            // Owners are reconstructed below only by SSL_free after this transfer.
            // Raw pointers remain borrowed from the session for its lifetime.
            ssl::SSL_set_bio(session.ptr(), input, output);
            ssl::SSL_set_accept_state(session.ptr());
            Ok(Self {
                session,
                _context: context,
                io,
                input,
                output,
                pending: Vec::new(),
                offset: 0,
                shutdown: false,
            })
        }
    }

    pub(crate) async fn handshake(&mut self) -> io::Result<()> {
        let mut completed = false;
        std::future::poll_fn(|cx| {
            loop {
                ready!(self.flush_wire(cx))?;
                if completed {
                    return Poll::Ready(Ok(()));
                }
                // SAFETY: this task owns the session. Get_error immediately follows the failed call.
                unsafe {
                    ssl::ERR_clear_error();
                    let rc = ssl::SSL_do_handshake(self.session.ptr());
                    if rc == 1 {
                        completed = true;
                        continue;
                    }
                    match ssl::SSL_get_error(self.session.ptr(), rc) {
                        ssl::SSL_ERROR_WANT_READ => {
                            ready!(self.flush_wire(cx))?;
                            ready!(self.read_wire(cx))?;
                        }
                        _ => return Poll::Ready(Err(failure("ECH TLS handshake failed"))),
                    }
                }
            }
        })
        .await
    }

    pub fn ech_accepted(&self) -> bool {
        // SAFETY: immutable access after handshake; the stream is not Sync.
        unsafe { ssl::SSL_ech_accepted(self.session.ptr()) == 1 }
    }

    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        // SAFETY: selected ALPN is owned by SSL and stable for this borrow after handshake.
        unsafe {
            let mut pointer = std::ptr::null();
            let mut length = 0;
            ssl::SSL_get0_alpn_selected(self.session.ptr(), &mut pointer, &mut length);
            (!pointer.is_null() && length != 0)
                .then(|| std::slice::from_raw_parts(pointer, length as usize))
        }
    }

    fn read_wire(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let mut bytes = [0u8; RECORD];
        let mut buf = ReadBuf::new(&mut bytes);
        ready!(Pin::new(&mut self.io).poll_read(cx, &mut buf))?;
        if buf.filled().is_empty() {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        // SAFETY: the BIO is session-owned; input is bounded by RECORD.
        let rc = unsafe {
            ssl::BIO_write(
                self.input,
                buf.filled().as_ptr().cast(),
                buf.filled().len() as i32,
            )
        };
        if rc as usize != buf.filled().len() {
            return Poll::Ready(Err(failure("ECH TLS input failed")));
        }
        Poll::Ready(Ok(()))
    }

    fn flush_wire(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        loop {
            while self.offset < self.pending.len() {
                let size =
                    ready!(Pin::new(&mut self.io).poll_write(cx, &self.pending[self.offset..]))?;
                if size == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                self.offset += size;
            }
            self.pending.resize(RECORD, 0);
            // SAFETY: the BIO is session-owned and the output capacity matches its argument.
            let size = unsafe {
                ssl::BIO_read(self.output, self.pending.as_mut_ptr().cast(), RECORD as i32)
            };
            self.offset = 0;
            self.pending.truncate(size.max(0) as usize);
            if size <= 0 {
                return Pin::new(&mut self.io).poll_flush(cx);
            }
        }
    }
}

fn failure(message: &'static str) -> io::Error {
    io::Error::other(message)
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TlsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            ready!(this.flush_wire(cx))?;
            let bytes = buf.initialize_unfilled_to(buf.remaining().min(RECORD));
            // SAFETY: writable initialized buffer, exclusive session access and immediate error lookup.
            let error = unsafe {
                ssl::ERR_clear_error();
                let rc = ssl::SSL_read(
                    this.session.ptr(),
                    bytes.as_mut_ptr().cast(),
                    bytes.len().min(RECORD) as i32,
                );
                if rc > 0 {
                    buf.advance(rc as usize);
                    return Poll::Ready(Ok(()));
                }
                ssl::SSL_get_error(this.session.ptr(), rc)
            };
            match error {
                ssl::SSL_ERROR_WANT_READ => {
                    ready!(this.flush_wire(cx))?;
                    ready!(this.read_wire(cx))?;
                }
                ssl::SSL_ERROR_ZERO_RETURN => return Poll::Ready(Ok(())),
                _ => return Poll::Ready(Err(failure("ECH TLS read failed"))),
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TlsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.shutdown {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(this.flush_wire(cx))?;
        // The unbounded memory BIO can accept a whole bounded TLS record without WANT_WRITE.
        // TLS 1.3 has no renegotiation. Any other native result closes the session.
        // SAFETY: valid input span, exclusive access, immediate error handling without a retry buffer.
        unsafe {
            ssl::ERR_clear_error();
            let rc = ssl::SSL_write(
                this.session.ptr(),
                data.as_ptr().cast(),
                data.len().min(RECORD) as i32,
            );
            if rc > 0 {
                Poll::Ready(Ok(rc as usize))
            } else {
                Poll::Ready(Err(failure("ECH TLS write failed")))
            }
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.get_mut().flush_wire(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.flush_wire(cx))?;
        if !this.shutdown {
            // SAFETY: exclusive session access. 0 also means close_notify was sent.
            let rc = unsafe { ssl::SSL_shutdown(this.session.ptr()) };
            if rc < 0 {
                return Poll::Ready(Err(failure("ECH TLS shutdown failed")));
            }
            this.shutdown = true;
        }
        this.flush_wire(cx)
    }
}
