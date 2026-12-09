//! Shared Chromium transport behavior. The QUIC transport-parameter rewrite
//! needs AWS-LC and is behind the `quic` feature, so server packages that
//! only read the catalog do not build it.

#[cfg(feature = "quic")]
pub mod quic;

pub mod plans;
