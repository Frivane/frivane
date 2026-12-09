//! Quinn driver for a keystore QUIC handshake.
//!
//! BoringSSL calls `SSL_PRIVATE_KEY_METHOD` on the thread that is inside
//! `SSL_do_handshake`. Quinn's `Session` callbacks are synchronous, and the
//! connection does not ask for more handshake bytes until another packet
//! arrives, so `ssl_private_key_retry` cannot be resumed from a task waker.
//! The driver runs on `aegis-quic-driver` and waits there while
//! `aegis-external-sign` holds the key. The tokio worker stays free.
//! Chrome TCP TLS uses the retry path instead; it polls `SSL_do_handshake`
//! itself.
//!
//! The timer and the UDP socket live on a runtime this driver owns. The
//! caller's runtime can shut down while the connection is still open. Drop
//! does not join the driver on the caller's thread.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Instant;

#[path = "quic_driver_lifetime.rs"]
mod lifetime;

#[derive(Debug)]
pub struct EnrolledRuntime {
    timer: lifetime::DriverRuntime,
}

impl EnrolledRuntime {
    pub fn start() -> io::Result<Self> {
        Ok(Self {
            timer: lifetime::DriverRuntime::start()?,
        })
    }
}

impl quinn::Runtime for EnrolledRuntime {
    fn new_timer(&self, when: Instant) -> Pin<Box<dyn quinn::AsyncTimer>> {
        let _enter = self.timer.handle().enter();
        quinn::Runtime::new_timer(&quinn::TokioRuntime, when)
    }

    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        self.timer.spawn_driver(future);
    }

    fn wrap_udp_socket(
        &self,
        socket: std::net::UdpSocket,
    ) -> io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
        let _enter = self.timer.handle().enter();
        quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, socket)
    }

    fn now(&self) -> Instant {
        let _enter = self.timer.handle().enter();
        quinn::Runtime::now(&quinn::TokioRuntime)
    }
}
