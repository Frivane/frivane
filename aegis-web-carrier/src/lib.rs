//! Owned HTTPS deferred request/reply bytes. Admission never grants egress.
//! Feed every accepted stream into the existing device mTLS and lease handler.
//! This is not Huma wire compatibility or a browser-unobservability claim.
mod client;
mod fetch;
#[cfg(feature = "browser-family-firefox")]
mod firefox;
mod ledger;
mod postgres_ledger;
mod protocol;
mod rotation_io;
mod rotation_reply;
mod server;
mod settings;
pub use aegis_core::tcp_rotation::{TcpRotationAccounting, TcpRotationSettings};
pub use rotation_io::RotationIo;

pub use aegis_core::fetch_post::FetchPostContract;
pub use client::{
    chrome_profile_h2_builder, chrome_profile_h2_builder_for, Client, Connector, OuterConnect,
    OuterIo, OuterStream, OuterTls, SessionTasks, WebStream,
};
#[cfg(feature = "browser-family-firefox")]
pub use client::{firefox_h2_handshake, firefox_profile_h2_builder};
pub use ledger::{InMemorySessionLedger, LedgerFuture, SessionLedger};
pub use postgres_ledger::PostgresSessionLedger;
pub use server::{AcceptedSession, ApplicationStream, AuthenticationHandle, Server, ServerStats};
pub use settings::{
    ClientSettings, Credential, Descriptor, Limits, ServerSettings, KEY_HEADER, MAX_IN_FLIGHT,
};

use std::{io, sync::Arc};
use tokio::sync::watch;

fn rejected() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "web carrier rejected")
}

/// The descriptor failed its signed policy or identity. This is not a carrier
/// outage: the caller stops instead of trying another carrier. The value
/// carries no field, address, or authority.
#[derive(Debug)]
pub struct DescriptorPolicy;

impl std::fmt::Display for DescriptorPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("web carrier descriptor rejected")
    }
}

impl std::error::Error for DescriptorPolicy {}

fn descriptor_rejected() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, DescriptorPolicy)
}

pub fn is_descriptor_policy(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|source| source.is::<DescriptorPolicy>())
}
fn failed() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, "web carrier ended")
}
/// The outer TLS handshake was refused (certificate, TLS alert or ECH), as
/// opposed to a cut connection. The caller stops instead of trying another
/// carrier; like every error here it carries no detail.
fn tls_refused() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "web carrier TLS refused")
}
fn convert(error: impl std::error::Error + Send + Sync + 'static) -> io::Error {
    // Deliberately do not include request headers, identifiers or credentials.
    let _ = error;
    failed()
}

/// Explicit cancellation shared with owned server and client tasks.
#[derive(Clone)]
pub struct Cancellation(Arc<watch::Sender<bool>>);
impl Default for Cancellation {
    fn default() -> Self {
        Self(Arc::new(watch::channel(false).0))
    }
}
impl Cancellation {
    pub fn cancel(&self) {
        self.0.send_replace(true);
    }
    pub fn is_cancelled(&self) -> bool {
        *self.0.borrow()
    }
    /// Wait until cancellation, including when it happened before this call.
    pub async fn cancelled(&self) {
        let mut receiver = self.0.subscribe();
        if *receiver.borrow_and_update() {
            return;
        }
        while receiver.changed().await.is_ok() {
            if *receiver.borrow_and_update() {
                return;
            }
        }
    }
}
