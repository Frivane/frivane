//! One handshake segmentation gate for every AEGIS quinn endpoint socket.
//!
//! On an egress without UDP checksum offload (F20 stage 4 guest: virtio-net,
//! tx-checksumming off) a segmented (GSO) send fails with EIO. quinn-udp 0.5
//! logs it, drops that whole batch, reports success to quinn and stops
//! segmenting for that one socket. A Chrome-class ClientHello needs two
//! Initial datagrams, aegis-server answers an unvalidated client with a
//! stateless Retry (after which the client sends that flight again), and a
//! server flight with its certificate chain spans several datagrams. A lost
//! handshake flight has no RTT sample yet, so it waits one initial PTO (~1 s
//! at quinn's 333 ms initial RTT). Client sessions bind a fresh socket each,
//! and a relay's listening socket serves every client.
//!
//! [`HandshakeSegmentGate`] decides per send, with no state of its own: a
//! segmented batch that carries a long-header datagram (a handshake flight;
//! quinn coalesces Initial, Handshake and 1-RTT in that order) leaves as
//! single datagrams. Neither a stateless reset, nor 0.5-RTT data, nor another
//! client's 1-RTT on a shared socket changes that. 1-RTT batches keep the
//! socket's segmentation: their RTT is measured, so a refused batch is
//! recovered within a few RTTs and quinn-udp halts segmentation for that
//! socket. Wire datagrams are the same; only send batching differs.
//!
//! Client session sockets ([`HandshakeSegmentGate::wrap_session`]) also
//! share one record per process: after quinn-udp halted one of them (a
//! segmented send refused on this host's egress), every session socket sends
//! single datagrams, so a later session does not lose its first 1-RTT batch
//! too. A relay's single listening socket ([`HandshakeSegmentGate::wrap`])
//! needs no record: quinn-udp already halts it for the whole process.

use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

/// Whether a segmented send of one socket in a group has been refused.
#[derive(Debug)]
pub struct SegmentationRefusals(AtomicBool);

impl SegmentationRefusals {
    pub const fn new() -> Self {
        Self(AtomicBool::new(false))
    }

    fn seen(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }

    fn record(&self) {
        if !self.seen() {
            self.0.store(true, Ordering::Relaxed);
        }
    }
}

impl Default for SegmentationRefusals {
    fn default() -> Self {
        Self::new()
    }
}

/// The client session sockets of this process.
static SESSION_SOCKETS: SegmentationRefusals = SegmentationRefusals::new();

/// Wraps a quinn socket so that a handshake flight is never sent segmented.
#[derive(Debug)]
pub struct HandshakeSegmentGate {
    inner: Arc<dyn quinn::AsyncUdpSocket>,
    refusals: Option<&'static SegmentationRefusals>,
}

impl HandshakeSegmentGate {
    /// A long-lived socket shared by many connections (a relay's listener),
    /// ready for `quinn::Endpoint::new_with_abstract_socket`.
    pub fn wrap(inner: Arc<dyn quinn::AsyncUdpSocket>) -> Arc<dyn quinn::AsyncUdpSocket> {
        Self::with(inner, None)
    }

    /// A fresh socket of one client session (MASQUE, enrolled QUIC), sharing
    /// this process's refusal record with every other session socket.
    pub fn wrap_session(inner: Arc<dyn quinn::AsyncUdpSocket>) -> Arc<dyn quinn::AsyncUdpSocket> {
        Self::with(inner, Some(&SESSION_SOCKETS))
    }

    fn with(
        inner: Arc<dyn quinn::AsyncUdpSocket>,
        refusals: Option<&'static SegmentationRefusals>,
    ) -> Arc<dyn quinn::AsyncUdpSocket> {
        Arc::new(Self { inner, refusals })
    }

    fn refused(&self) -> bool {
        self.refusals.is_some_and(SegmentationRefusals::seen)
    }

    /// `transmit` as single datagrams. `WouldBlock` before the first one
    /// leaves is returned, and quinn keeps the batch and retries it whole.
    /// Once a datagram has left, a later `WouldBlock` ends the send: the rest
    /// is a lost tail that loss recovery resends, as with quinn-udp's own
    /// batched `sendmsg_x`, never a datagram sent twice.
    fn send_one_by_one(&self, transmit: &quinn::udp::Transmit, size: usize) -> std::io::Result<()> {
        for (index, datagram) in transmit.contents.chunks(size).enumerate() {
            let sent = self.inner.try_send(&quinn::udp::Transmit {
                destination: transmit.destination,
                ecn: transmit.ecn,
                contents: datagram,
                segment_size: None,
                src_ip: transmit.src_ip,
            });
            match sent {
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock && index > 0 => {
                    return Ok(());
                }
                other => other?,
            }
        }
        Ok(())
    }
}

/// Long-header packets (Initial, Handshake, 0-RTT, Retry) set the high bit in
/// every QUIC version; a short-header packet (1-RTT, stateless reset) clears it.
fn long_header(first: u8) -> bool {
    first & 0x80 != 0
}

/// A `size`-byte datagram of the batch starts with a long header: quinn
/// coalesces Initial, Handshake and 1-RTT in that order, so such a datagram
/// carries a handshake flight.
fn carries_long_header(contents: &[u8], size: usize) -> bool {
    contents
        .chunks(size)
        .any(|datagram| datagram.first().copied().is_some_and(long_header))
}

impl quinn::AsyncUdpSocket for HandshakeSegmentGate {
    fn create_io_poller(self: Arc<Self>) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit) -> std::io::Result<()> {
        let segmented = transmit
            .segment_size
            .filter(|&size| size > 0 && size < transmit.contents.len());
        let Some(size) = segmented else {
            return self.inner.try_send(transmit);
        };
        if self.refused() || carries_long_header(transmit.contents, size) {
            return self.send_one_by_one(transmit, size);
        }
        self.inner.try_send(transmit)?;
        // quinn-udp lowers a socket's limit to one only after the kernel
        // refused a segmented send (EIO or EINVAL) and the batch was lost.
        if let Some(refusals) = self.refusals {
            if self.inner.max_transmit_segments() <= 1 {
                refusals.record();
            }
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut std::task::Context,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.inner.poll_recv(cx, bufs, meta)
    }

    fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        if self.refused() {
            1
        } else {
            self.inner.max_transmit_segments()
        }
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

/// The test seam the handshake regressions share (client and server).
#[cfg(any(test, feature = "quic-segment-gate-testing"))]
pub mod testing {
    use std::sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    };

    /// quinn-udp on an egress without UDP checksum offload (F20 stage 4
    /// guest wan0: virtio-net, tx-checksumming off): a segmented (GSO) send
    /// fails with EIO, the whole batch is lost while quinn is told it was
    /// sent, and that socket stops segmenting. Unsegmented datagrams pass.
    #[derive(Debug)]
    pub struct SegmentationRefusingSocket {
        inner: Arc<dyn quinn::AsyncUdpSocket>,
        halted: AtomicBool,
        lost_batches: AtomicUsize,
    }

    impl SegmentationRefusingSocket {
        pub fn new(inner: Arc<dyn quinn::AsyncUdpSocket>) -> Arc<Self> {
            Arc::new(Self {
                inner,
                halted: AtomicBool::new(false),
                lost_batches: AtomicUsize::new(0),
            })
        }

        /// Segmented batches this socket refused (and so lost).
        pub fn lost_batches(&self) -> usize {
            self.lost_batches.load(Ordering::SeqCst)
        }
    }

    impl quinn::AsyncUdpSocket for SegmentationRefusingSocket {
        fn create_io_poller(self: Arc<Self>) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
            self.inner.clone().create_io_poller()
        }

        fn try_send(&self, transmit: &quinn::udp::Transmit) -> std::io::Result<()> {
            if transmit
                .segment_size
                .is_some_and(|size| size < transmit.contents.len())
            {
                self.halted.store(true, Ordering::SeqCst);
                self.lost_batches.fetch_add(1, Ordering::SeqCst);
                return Ok(());
            }
            self.inner.try_send(transmit)
        }

        fn poll_recv(
            &self,
            cx: &mut std::task::Context,
            bufs: &mut [std::io::IoSliceMut<'_>],
            meta: &mut [quinn::udp::RecvMeta],
        ) -> std::task::Poll<std::io::Result<usize>> {
            self.inner.poll_recv(cx, bufs, meta)
        }

        fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
            self.inner.local_addr()
        }

        fn max_transmit_segments(&self) -> usize {
            if self.halted.load(Ordering::SeqCst) {
                1
            } else {
                10
            }
        }

        fn max_receive_segments(&self) -> usize {
            self.inner.max_receive_segments()
        }

        fn may_fragment(&self) -> bool {
            self.inner.may_fragment()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{testing::SegmentationRefusingSocket, HandshakeSegmentGate, SegmentationRefusals};
    use std::sync::Arc;

    /// One send as quinn makes it: wait until the socket is writable, then
    /// `try_send`, again after a spurious `WouldBlock`.
    async fn send(
        socket: &Arc<dyn quinn::AsyncUdpSocket>,
        to: std::net::SocketAddr,
        contents: &[u8],
        segment_size: Option<usize>,
    ) {
        let transmit = quinn::udp::Transmit {
            destination: to,
            ecn: None,
            contents,
            segment_size,
            src_ip: None,
        };
        let mut poller = socket.clone().create_io_poller();
        loop {
            std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx))
                .await
                .unwrap();
            match socket.try_send(&transmit) {
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => continue,
                sent => return sent.unwrap(),
            }
        }
    }

    /// The gate keeps no state of its own: the socket's limit from the first
    /// send; a handshake flight (Initial, Handshake, Retry, each segmented) as
    /// single datagrams before and after a short-header datagram such as a
    /// stateless reset; a 1-RTT batch segmented (this socket refuses it and
    /// halts).
    #[tokio::test]
    async fn the_gate_decides_per_send_without_socket_state() {
        let (sink, to) = sink();
        let refusing = SegmentationRefusingSocket::new(bound_socket());
        let gate = HandshakeSegmentGate::wrap(refusing.clone());
        assert_eq!(gate.max_transmit_segments(), 10);
        for first in [0xc0u8, 0xe0, 0xf0] {
            send(&gate, to, &[first; 80], Some(40)).await;
        }
        send(&gate, to, &[0x40; 40], None).await;
        send(&gate, to, &[0xc0; 80], Some(40)).await;
        assert_eq!(
            refusing.lost_batches(),
            0,
            "a handshake batch left segmented"
        );
        assert_eq!(received(&sink).len(), 9);
        send(&gate, to, &[0x40; 80], Some(40)).await;
        assert_eq!(refusing.lost_batches(), 1);
        assert_eq!(gate.max_transmit_segments(), 1);
    }

    /// Session sockets share one refusal record: after one of them had a
    /// segmented send refused (quinn-udp halted it), another session socket
    /// reports one segment and sends a batch as single datagrams, so it does
    /// not lose its first 1-RTT batch too. A socket outside the group (a
    /// relay's listener) keeps its own limit.
    #[tokio::test]
    async fn a_refused_session_socket_makes_every_session_socket_send_single_datagrams() {
        let refusals: &'static SegmentationRefusals =
            Box::leak(Box::new(SegmentationRefusals::new()));
        let (sink, to) = sink();
        let first = SegmentationRefusingSocket::new(bound_socket());
        let second = SegmentationRefusingSocket::new(bound_socket());
        let listener = SegmentationRefusingSocket::new(bound_socket());
        let first_gate = HandshakeSegmentGate::with(first.clone(), Some(refusals));
        let second_gate = HandshakeSegmentGate::with(second.clone(), Some(refusals));
        let listener_gate = HandshakeSegmentGate::with(listener.clone(), None);
        assert_eq!(second_gate.max_transmit_segments(), 10);
        send(&first_gate, to, &[0x40; 80], Some(40)).await;
        assert_eq!(first.lost_batches(), 1);
        assert_eq!(second_gate.max_transmit_segments(), 1);
        send(&second_gate, to, &[0x40; 80], Some(40)).await;
        assert_eq!(
            second.lost_batches(),
            0,
            "a later session socket lost its first 1-RTT batch"
        );
        assert_eq!(received(&sink).len(), 2);
        assert_eq!(listener_gate.max_transmit_segments(), 10);
    }

    fn bound_socket() -> Arc<dyn quinn::AsyncUdpSocket> {
        quinn::Runtime::wrap_udp_socket(
            &quinn::TokioRuntime,
            std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
        )
        .unwrap()
    }

    fn sink() -> (std::net::UdpSocket, std::net::SocketAddr) {
        let sink = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sink.set_read_timeout(Some(std::time::Duration::from_millis(300)))
            .unwrap();
        let to = sink.local_addr().unwrap();
        (sink, to)
    }

    /// The first bytes of the datagrams `sink` has received, until it is quiet.
    fn received(sink: &std::net::UdpSocket) -> Vec<(usize, u8)> {
        let mut bytes = [0u8; 256];
        let mut seen = Vec::new();
        while let Ok(length) = sink.recv(&mut bytes) {
            seen.push((length, bytes[0]));
        }
        seen
    }

    /// A relay's listening socket is shared: after it has sent 1-RTT to one
    /// client, another client's handshake flight (here Initial + Handshake +
    /// Handshake) must still leave as single datagrams. A 1-RTT batch keeps
    /// its segmentation.
    #[tokio::test]
    async fn a_handshake_batch_leaves_unsegmented_after_the_gate_opened() {
        let (sink, to) = sink();
        let refusing = SegmentationRefusingSocket::new(bound_socket());
        let gate = HandshakeSegmentGate::wrap(refusing.clone());
        send(&gate, to, &[0x40; 40], None).await;
        assert_eq!(gate.max_transmit_segments(), 10);
        let mut flight = [0xe0u8; 120];
        flight[0] = 0xc0;
        send(&gate, to, &flight, Some(40)).await;
        assert_eq!(
            refusing.lost_batches(),
            0,
            "a handshake batch left segmented"
        );
        assert_eq!(
            received(&sink),
            [(40, 0x40), (40, 0xc0), (40, 0xe0), (40, 0xe0)]
        );
        send(&gate, to, &[0x40; 80], Some(40)).await;
        assert_eq!(refusing.lost_batches(), 1);
    }

    /// A socket that reports `WouldBlock` after `sends_left` sends.
    #[derive(Debug)]
    struct BlockingAfter {
        inner: Arc<dyn quinn::AsyncUdpSocket>,
        sends_left: std::sync::atomic::AtomicUsize,
    }

    impl quinn::AsyncUdpSocket for BlockingAfter {
        fn create_io_poller(self: Arc<Self>) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
            self.inner.clone().create_io_poller()
        }

        fn try_send(&self, transmit: &quinn::udp::Transmit) -> std::io::Result<()> {
            let left = self.sends_left.load(std::sync::atomic::Ordering::SeqCst);
            if left == 0 {
                return Err(std::io::ErrorKind::WouldBlock.into());
            }
            self.inner.try_send(transmit)?;
            self.sends_left
                .store(left - 1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }

        fn poll_recv(
            &self,
            cx: &mut std::task::Context,
            bufs: &mut [std::io::IoSliceMut<'_>],
            meta: &mut [quinn::udp::RecvMeta],
        ) -> std::task::Poll<std::io::Result<usize>> {
            self.inner.poll_recv(cx, bufs, meta)
        }

        fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
            self.inner.local_addr()
        }

        fn max_transmit_segments(&self) -> usize {
            10
        }
    }

    /// A split handshake batch that blocks before its first datagram is
    /// `WouldBlock` (quinn keeps it and retries it whole). Once a datagram
    /// has left, the rest is a lost tail, as with quinn-udp's own batched
    /// `sendmsg_x`, and is never sent twice.
    #[tokio::test]
    async fn a_split_batch_that_blocks_never_repeats_a_datagram() {
        for (allowed, expected) in [(0, vec![]), (1, vec![(40, 0xc0)])] {
            let (sink, to) = sink();
            let inner = bound_socket();
            let mut poller = inner.clone().create_io_poller();
            std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx))
                .await
                .unwrap();
            let gate = HandshakeSegmentGate::wrap(Arc::new(BlockingAfter {
                inner,
                sends_left: allowed.into(),
            }));
            let flight = [0xc0u8; 120];
            let sent = gate.try_send(&quinn::udp::Transmit {
                destination: to,
                ecn: None,
                contents: &flight,
                segment_size: Some(40),
                src_ip: None,
            });
            match allowed {
                0 => assert_eq!(sent.unwrap_err().kind(), std::io::ErrorKind::WouldBlock),
                _ => sent.unwrap(),
            }
            assert_eq!(received(&sink), expected, "allowed {allowed}");
        }
    }
}
