//! Embedded, independently validated Chrome transport profiles.
//!
//! TCP TLS, QUIC and HTTP/2 resolve an authenticated catalog identity.
//! This crate is a facade with the previous names: the catalog lives in
//! `aegis-browser-catalog`, the Chrome schema and data in
//! `aegis-family-chromium`, shared code points in `aegis-browser-profile`.
//! The checked-in profile and fixtures stay in this directory.

pub use aegis_browser_catalog::{
    active_browser_profile_id, browser_profile_content_id, browser_profile_content_id_with_fixture,
    chrome_stable, user_agent, BrowserProfileId,
};
pub use aegis_browser_profile::{cipher_id, group_id, KNOWN_SIGNATURE_ALGORITHMS};
pub use aegis_family_chromium::chrome::{
    tls_alpn_provenance, ChromeProfile, HeadersPriority, Http2Profile, Http2Setting,
    OpaqueExtension, QuicProfile, QuicTransport, TlsAlpnProvenance, TlsProfile, UserAgent,
    MAX_PROFILE_TEXT,
};

mod selection;
pub use selection::profile_for_selection;
