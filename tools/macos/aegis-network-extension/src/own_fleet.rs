//! Held fleet admission and private App Group state for the macOS roles.
pub use aegis_client::own_fleet::held::{HeldError, HeldFleet, HeldTransport, PreparedFleet};
pub use aegis_core::own_fleet::{
    network::{Inventory, NetworkOwner, Protocol},
    opener::{AttemptEvidence, AttemptFailure, OpenError, Opened},
};

#[cfg(all(target_os = "macos", feature = "apple"))]
mod record;
#[cfg(all(target_os = "macos", feature = "apple"))]
pub(crate) mod store;
#[cfg(all(test, target_os = "macos", feature = "apple"))]
mod store_tests;

#[cfg(all(target_os = "macos", feature = "apple"))]
pub(crate) mod capture;

#[cfg(all(target_os = "macos", feature = "apple"))]
pub mod exchange;
#[cfg(all(target_os = "macos", feature = "apple"))]
pub(crate) mod provider;

#[cfg(all(test, target_os = "macos", feature = "apple"))]
mod provider_tests;

#[cfg(all(test, target_os = "macos", feature = "apple"))]
mod identity_switch_tests;
