//! Process-wide cap on bytes sitting in HTTP/2 send buffers.
//!
//! `max_send_buffer_size` is one stream. Many secure sessions each holding
//! that cap are a separate, larger queue. This budget is that shared queue.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use aegis_core::h2_stream::SendPermit;

/// Default share of relay memory for every H2 send buffer together.
pub const DEFAULT_SEND_QUEUE_BYTES: usize = 256 * 1024 * 1024;

/// Bytes reserved for `send_data` and not yet removed from an H2 stream buffer.
pub struct SendQueueBudget {
    limit: usize,
    used: AtomicUsize,
    high_water: AtomicUsize,
    waiters: Mutex<Vec<Waker>>,
}

impl SendQueueBudget {
    pub fn new(limit: usize) -> Self {
        assert!(limit > 0, "send queue budget is empty");
        Self {
            limit,
            used: AtomicUsize::new(0),
            high_water: AtomicUsize::new(0),
            waiters: Mutex::new(Vec::new()),
        }
    }

    pub fn limit(&self) -> usize {
        self.limit
    }

    pub fn used(&self) -> usize {
        self.used.load(Ordering::Acquire)
    }

    pub fn high_water(&self) -> usize {
        self.high_water.load(Ordering::Relaxed)
    }

    pub fn release_hook(self: &Arc<Self>) -> Arc<dyn Fn(usize) + Send + Sync> {
        let budget = Arc::clone(self);
        Arc::new(move |n| budget.release(n))
    }

    fn try_take(&self, n: usize) -> bool {
        self.used
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(n).filter(|next| *next <= self.limit)
            })
            .map(|prev| {
                self.high_water.fetch_max(prev + n, Ordering::Relaxed);
            })
            .is_ok()
    }
}

impl std::fmt::Debug for SendQueueBudget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SendQueueBudget")
            .field("limit", &self.limit)
            .field("used", &self.used())
            .field("high_water", &self.high_water())
            .finish()
    }
}

impl SendPermit for SendQueueBudget {
    fn limit(&self) -> usize {
        self.limit
    }

    fn poll_acquire(&self, n: usize, cx: &mut Context<'_>) -> Poll<()> {
        if n == 0 {
            return Poll::Ready(());
        }
        assert!(n <= self.limit, "one send is larger than the queue budget");
        if self.try_take(n) {
            return Poll::Ready(());
        }
        let mut waiters = self
            .waiters
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.try_take(n) {
            return Poll::Ready(());
        }
        waiters.push(cx.waker().clone());
        Poll::Pending
    }

    fn release(&self, n: usize) {
        if n == 0 {
            return;
        }
        let _ = self
            .used
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                Some(used.saturating_sub(n))
            });
        let waiters = std::mem::take(
            &mut *self
                .waiters
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        );
        for waiter in waiters {
            waiter.wake();
        }
    }
}

/// Queue `data` on `send`, waiting when the shared budget is full.
/// A failed `send_data` returns the reservation. H2 releases it again when
/// the bytes leave the stream buffer.
pub async fn write(
    budget: &SendQueueBudget,
    send: &mut h2::SendStream<bytes::Bytes>,
    data: bytes::Bytes,
    end: bool,
) -> Result<(), h2::Error> {
    if data.is_empty() {
        return send.send_data(data, end);
    }
    let mut rest = data;
    while !rest.is_empty() {
        let n = rest.len().min(budget.limit());
        let chunk = rest.split_to(n);
        let last = rest.is_empty();
        std::future::poll_fn(|cx| budget.poll_acquire(n, cx)).await;
        if let Err(err) = send.send_data(chunk, end && last) {
            budget.release(n);
            return Err(err);
        }
    }
    Ok(())
}

/// `None` is an unbudgeted connection: enrollment and tests that do not
/// install the H2 release hook. `Some` charges the shared queue.
pub async fn write_optional(
    budget: Option<&SendQueueBudget>,
    send: &mut h2::SendStream<bytes::Bytes>,
    data: bytes::Bytes,
    end: bool,
) -> Result<(), h2::Error> {
    match budget {
        Some(budget) => write(budget, send, data, end).await,
        None => send.send_data(data, end),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::sync::atomic::AtomicBool;
    use std::task::Context;

    use bytes::Bytes;
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    const BUDGET: usize = 48 * 1024;
    const STREAMS: usize = 4;
    const EACH: usize = 256 * 1024;

    struct CountData<T> {
        inner: T,
        pending: Vec<u8>,
        data: Arc<AtomicUsize>,
    }

    impl<T> CountData<T> {
        fn ingest(&mut self, bytes: &[u8]) {
            self.pending.extend_from_slice(bytes);
            loop {
                if self.pending.len() < 9 {
                    return;
                }
                let len = u32::from_be_bytes([0, self.pending[0], self.pending[1], self.pending[2]])
                    as usize;
                if self.pending.len() < 9 + len {
                    return;
                }
                let kind = self.pending[3];
                let flags = self.pending[4];
                if kind == 0 {
                    let mut payload = len;
                    if flags & 0x8 != 0 && len > 0 {
                        let pad = self.pending[9] as usize;
                        payload = len.saturating_sub(1 + pad);
                    }
                    self.data.fetch_add(payload, Ordering::Relaxed);
                }
                self.pending.drain(..9 + len);
            }
        }
    }

    impl<T: AsyncRead + Unpin> AsyncRead for CountData<T> {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
        }
    }

    impl<T: AsyncWrite + Unpin> AsyncWrite for CountData<T> {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let this = self.get_mut();
            let n = std::task::ready!(Pin::new(&mut this.inner).poll_write(cx, buf))?;
            this.ingest(&buf[..n]);
            Poll::Ready(Ok(n))
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
        }
    }

    struct Hold<T> {
        inner: T,
        held: Arc<AtomicBool>,
        waiter: Arc<Mutex<Option<std::task::Waker>>>,
    }

    impl<T: AsyncRead + Unpin> AsyncRead for Hold<T> {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let this = self.get_mut();
            if this.held.load(Ordering::Acquire) {
                *this.waiter.lock().expect("hold waker") = Some(cx.waker().clone());
                if this.held.load(Ordering::Acquire) {
                    return Poll::Pending;
                }
            }
            Pin::new(&mut this.inner).poll_read(cx, buf)
        }
    }

    impl<T: AsyncWrite + Unpin> AsyncWrite for Hold<T> {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
        }
    }

    /// Four streams, each allowed a 1 MiB send buffer, against readers that
    /// stop pulling. The shared budget stays the cap, and reading later
    /// releases it instead of refusing the streams.
    #[tokio::test]
    async fn slow_readers_stay_inside_the_shared_send_budget() {
        let budget = Arc::new(SendQueueBudget::new(BUDGET));
        let written = Arc::new(AtomicUsize::new(0));
        let sent = Arc::new(AtomicUsize::new(0));
        let accepted = Arc::new(AtomicUsize::new(0));
        let held = Arc::new(AtomicBool::new(false));
        let waiter = Arc::new(Mutex::new(None));
        let (client_io, server_io) = tokio::io::duplex(4 * 1024);
        let client_io = Hold {
            inner: client_io,
            held: Arc::clone(&held),
            waiter: Arc::clone(&waiter),
        };
        let server_io = CountData {
            inner: server_io,
            pending: Vec::new(),
            data: Arc::clone(&written),
        };
        let mut server_builder = h2::server::Builder::new();
        server_builder
            .max_send_buffer_size(1024 * 1024)
            .on_send_buffer_release(budget.release_hook());
        let mut client_builder = h2::client::Builder::new();
        // A large receive window is what let one unbudgeted stream queue
        // 1 MiB while this duplex stopped taking writes.
        client_builder
            .initial_window_size(1024 * 1024)
            .initial_connection_window_size(8 * 1024 * 1024);
        let budget_for_server = Arc::clone(&budget);
        let sent_for_server = Arc::clone(&sent);
        let accepted_for_server = Arc::clone(&accepted);
        let server = tokio::spawn(async move {
            let mut connection = server_builder.handshake(server_io).await.unwrap();
            for _ in 0..STREAMS {
                let (_request, mut respond) = connection.accept().await.unwrap().unwrap();
                accepted_for_server.fetch_add(1, Ordering::Relaxed);
                let mut send = respond
                    .send_response(http::Response::new(()), false)
                    .unwrap();
                let sent = Arc::clone(&sent_for_server);
                let budget = Arc::clone(&budget_for_server);
                tokio::spawn(async move {
                    let chunk = Bytes::from(vec![7u8; 16 * 1024]);
                    let mut left = EACH;
                    while left > 0 {
                        let n = chunk.len().min(left);
                        write(&budget, &mut send, chunk.slice(..n), false)
                            .await
                            .unwrap();
                        sent.fetch_add(n, Ordering::Relaxed);
                        left -= n;
                    }
                });
            }
            while connection.accept().await.is_some() {}
        });
        let (mut client, client_connection) = client_builder
            .handshake::<_, Bytes>(client_io)
            .await
            .unwrap();
        // Stop the client from pulling before any response DATA is queued.
        // Writes stay open so the four requests still go out.
        held.store(true, Ordering::Release);
        let client_driver = tokio::spawn(async move {
            let _ = client_connection.await;
        });
        let mut responses = Vec::new();
        for _ in 0..STREAMS {
            let (response, send) = client
                .send_request(http::Request::builder().uri("/").body(()).unwrap(), true)
                .unwrap();
            drop(send);
            responses.push(response);
        }
        let stalled = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while sent.load(Ordering::Relaxed) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert!(
            stalled.is_ok(),
            "sender never queued DATA while the reader was held"
        );
        let mut peak = 0usize;
        let started = std::time::Instant::now();
        while started.elapsed() < std::time::Duration::from_millis(400) {
            let queued = sent
                .load(Ordering::Relaxed)
                .saturating_sub(written.load(Ordering::Relaxed));
            peak = peak.max(queued);
            assert!(budget.used() <= BUDGET, "in use {}", budget.used());
            tokio::task::yield_now().await;
        }
        let sent_while_held = sent.load(Ordering::Relaxed);
        assert!(
            sent_while_held <= BUDGET + 32 * 1024,
            "held reader queued {sent_while_held} bytes, budget {BUDGET}"
        );
        assert!(
            peak <= BUDGET + 16 * 1024,
            "queued {peak} while the reader was held, budget {BUDGET}"
        );
        assert!(budget.high_water() <= BUDGET);
        assert_eq!(accepted.load(Ordering::Relaxed), STREAMS);
        held.store(false, Ordering::Release);
        if let Some(waker) = waiter.lock().expect("hold waker").take() {
            waker.wake();
        }
        let readers = responses
            .into_iter()
            .map(|response| {
                tokio::spawn(async move {
                    let mut body = response.await.unwrap().into_body();
                    while let Some(chunk) = body.data().await.transpose().unwrap() {
                        let n = chunk.len();
                        if n > 0 {
                            body.flow_control().release_capacity(n).unwrap();
                        }
                    }
                })
            })
            .collect::<Vec<_>>();
        let finished = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while sent.load(Ordering::Relaxed) < STREAMS * EACH {
                assert!(budget.used() <= BUDGET, "in use {}", budget.used());
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert!(
            finished.is_ok(),
            "reading did not release the budget, sent {} of {}",
            sent.load(Ordering::Relaxed),
            STREAMS * EACH
        );
        assert!(budget.high_water() <= BUDGET);
        for reader in readers {
            reader.abort();
        }
        drop(client);
        server.abort();
        client_driver.abort();
    }
}
