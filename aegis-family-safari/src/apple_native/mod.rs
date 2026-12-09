//! Skeleton of the "apple-native" outer TLS backend: the pure logic only.
//!
//! Design: `docs/browsers/safari-apple-native-backend-design.md`. TCP and TLS
//! come from Network.framework (`nw_connection`), so the ClientHello is the
//! OS stack's, which is Safari's. This module holds everything that does not
//! touch FFI: the connection state machine ([`state`]), bounded receive and
//! send buffers ([`buffer`]), the preflight policy ([`policy`]) and the
//! certificate decision guard ([`verify`]). The experimental FFI bridge lives in
//! `tools/macos/aegis-network-extension/src/apple_native/`, whose independent
//! workspace already owns `block2`, `dispatch2` and `objc2`.
//!
//! Compiled only on Apple targets with the `apple-native` feature, which is
//! off by default; no qualified profile selects the experimental bridge.

pub mod buffer;
pub mod policy;
pub mod state;
pub mod verify;

#[cfg(test)]
#[path = "buffer_tests.rs"]
mod buffer_tests;
#[cfg(test)]
#[path = "policy_tests.rs"]
mod policy_tests;
#[cfg(test)]
#[path = "state_tests.rs"]
mod state_tests;
#[cfg(test)]
#[path = "verify_tests.rs"]
mod verify_tests;
