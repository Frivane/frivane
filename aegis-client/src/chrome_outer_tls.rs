//! Client-facing compatibility seam for the shared Chrome-class TLS backend.
//! The implementation lives in core so relay → LiveKit uses exactly the same
//! profile and explicit-root WebPKI verification without a dependency cycle.

pub use aegis_core::chrome_outer_tls::{ChromeOuterConnector, ChromeTlsStream};

#[cfg(test)]
#[path = "chrome_outer_tls_tests.rs"]
mod tests;
