//! Handshake session: the quinn `Session`/`ClientConfig` implementations and
//! the state they share with the BoringSSL callbacks.
//!
//! [`state`] holds no BoringSSL types and is unit-tested on its own;
//! `state_cell` owns it for the callbacks and is tested without BoringSSL too.
//! The rest needs the `boring` feature.

pub mod state;
#[cfg(any(feature = "boring", test))]
pub(crate) mod state_cell;

#[cfg(feature = "boring")]
mod chrome_transport;
#[cfg(feature = "boring")]
pub mod client_config;
#[cfg(feature = "boring")]
pub mod handshake_data;
#[cfg(feature = "boring")]
pub mod tls_session;

#[cfg(feature = "boring")]
mod explain;

#[cfg(feature = "browser-family-firefox")]
pub mod firefox_config;
#[cfg(feature = "boring")]
mod quic_v2;
