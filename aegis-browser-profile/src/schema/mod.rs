//! The family-neutral browser profile (interface v1 with v1.1, v1.1a and
//! v1.1b). Lists keep wire order unless a field says otherwise.

use serde::Deserialize;

pub mod http2;
pub mod identity;
pub mod quic;
pub mod tls;

pub use http2::*;
pub use identity::*;
pub use quic::*;
pub use tls::*;

use crate::family::Family;

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserProfile {
    pub family: Family,
    /// 1 only for the Chrome 157 anchor; new entries are 2.
    pub schema: u32,
    /// Full browser version (part of the catalog ID).
    pub version: String,
    /// Chromium version of Edge or Opera. `None` does NOT mean "equal to
    /// `version`" (v1.1b): without a value the engine version is unknown and
    /// `not_captured` names `chromium_full_version`.
    pub engine_version: Option<String>,
    pub engine_version_source: Option<EngineVersionSource>,
    pub measured_on: String,
    /// Explicit; for schema 1 it is derived (`["h3"]`), never written.
    pub not_captured: Vec<String>,
    /// v1.1: an entry may parse and get an ID without entering the release
    /// catalog.
    pub qualified: bool,
    pub identity: IdentityProfile,
    /// TCP.
    pub tls: TlsProfile,
    pub quic: QuicProfile,
    pub http2: Http2Profile,
}

/// Where an engine version came from (v1.1b, Edge and Opera).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
pub enum EngineVersionSource {
    #[serde(rename = "wire")]
    Wire,
    /// Written `bundle-not-wire` by the Opera entry; `bundle_not_wire` is
    /// accepted too.
    #[serde(rename = "bundle-not-wire", alias = "bundle_not_wire")]
    BundleNotWire,
}

impl BrowserProfile {
    pub fn is_not_captured(&self, field: &str) -> bool {
        self.not_captured.iter().any(|name| name == field)
    }
}
