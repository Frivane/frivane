//! The authenticated browser-profile catalog: content-addressed IDs, the
//! embedded release entries with their Chrome 157 anchor, signed selection and
//! prospective field attestation. `build.rs` validates every embedded entry
//! against its own H2 fixture. Each browser family joins through its own
//! feature; `chromium` carries the anchor and is required.

#[cfg(not(feature = "chromium"))]
compile_error!("the browser catalog needs the chromium family: it carries the Chrome 157 anchor");

use aegis_family_chromium::chrome::{ChromeProfile, PREFACE_HEX, PROFILE_TEXT};

mod attestation;
mod catalog;
mod id;

pub(crate) use attestation::*;
pub use catalog::*;
pub use id::*;

#[cfg(test)]
#[path = "catalog_tests.rs"]
mod catalog_tests;

#[cfg(feature = "browser-family-firefox")]
pub mod firefox_lab;
