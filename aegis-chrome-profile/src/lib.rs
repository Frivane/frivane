//! Embedded, independently validated Chrome transport profiles.
//!
//! TCP TLS, QUIC and HTTP/2 resolve an authenticated catalog identity.
//! `build.rs` validates every embedded profile against its own H2 fixture;
//! bad fields or mismatched prefaces fail the build. The release catalog
//! currently includes only `chrome-stable.toml`.

use std::sync::OnceLock;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

mod preface;

const PROFILE_TEXT: &str = include_str!("../chrome-stable.toml");
const PREFACE_HEX: &str = include_str!("../fixtures/h2-connection-preface.hex");
pub(crate) const LEGACY_CHROME_PROFILE_ID: &str =
    "chrome-157.0.8103.38-65346153a95738beffbae2032c42ee63c7c316e8c6df85cf3021a08ed914c9f9";

/// Only this checked-in entry ships. A future entry needs its own measured
/// source and independent H2 fixture before it can join the binary catalog.
pub(crate) const EMBEDDED_PROFILES: &[(&str, &str, &str, &str)] = &[(
    "chrome-stable.toml",
    PROFILE_TEXT,
    "fixtures/h2-connection-preface.hex",
    PREFACE_HEX,
)];

pub(crate) struct CatalogEntry {
    id: String,
    profile: ChromeProfile,
}

pub(crate) fn parse_catalog(entries: &[(&str, &str)]) -> Result<Vec<CatalogEntry>, String> {
    if entries.is_empty() || entries.len() > 8 {
        return Err("browser catalog entry count invalid".into());
    }
    let mut catalog: Vec<CatalogEntry> = Vec::with_capacity(entries.len());
    for (text, preface_hex) in entries {
        let profile = ChromeProfile::parse_with_fixture(text, preface_hex)?;
        if !profile.quic.transport.has_complete_recipe() {
            return Err("browser catalog entry lacks complete QUIC recipe".into());
        }
        let id = content_id_for(text, &profile);
        if catalog
            .iter()
            .any(|known| known.id == id || known.profile.measured_chrome == profile.measured_chrome)
        {
            return Err("duplicate browser catalog identity or version".into());
        }
        catalog.push(CatalogEntry { id, profile });
    }
    if catalog[0].id != LEGACY_CHROME_PROFILE_ID {
        return Err("legacy Chrome 157 catalog anchor changed".into());
    }
    Ok(catalog)
}

/// Successor metadata is checked structurally here, but no independent
/// receipt verifier is wired into this release build. Every successor refuses.
#[derive(Clone, Copy)]
pub(crate) struct FutureProfileReleaseEvidence<'a> {
    pub profile_id: &'a str,
    pub not_captured: &'a [&'a str],
    pub h3_receipt_sha256: Option<&'a str>,
    pub d6_receipt_sha256: Option<&'a str>,
}

fn is_sha256(value: Option<&str>) -> bool {
    value.is_some_and(|digest| {
        digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
    })
}

/// Prospective digest-only field claims. These are not a release verdict:
/// installed acceptance applies to the final artifact in a separate gate.
/// No private source receipt or capture enters this crate.
#[derive(Clone, Copy)]
pub(crate) struct IndependentFieldAttestation<'a> {
    pub profile_id: &'a str,
    pub source_commit: &'a str,
    pub browser_executable_sha256: &'a str,
    pub tls_receipt_sha256: &'a str,
    pub quic_receipt_sha256: &'a str,
    pub h2_receipt_sha256: &'a str,
    pub h3_receipt_sha256: &'a str,
    pub d6_receipt_sha256: &'a str,
}

#[derive(Clone, Copy)]
pub(crate) struct SignedFieldAttestation<'a> {
    pub claims: IndependentFieldAttestation<'a>,
    pub signature: &'a [u8],
}

/// Exact in-memory bytes supplied by a separate, trusted receipt reviewer.
/// This type has no filesystem path or production constructor.
#[derive(Clone, Copy)]
struct FieldReceiptBytes<'a> {
    h3: &'a [u8],
    d6: &'a [u8],
}

const MAX_FIELD_RECEIPT_BYTES: usize = 64 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct H3FieldReceipt {
    schema: String,
    profile_id: String,
    source_commit: String,
    browser_executable_sha256: String,
    h2_fixture_sha256: String,
    qualified: bool,
    one_rtt: bool,
    qpack: bool,
    post: bool,
    no_leak: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct D6FieldReceipt {
    schema: String,
    profile_id: String,
    source_commit: String,
    browser_executable_sha256: String,
    h2_fixture_sha256: String,
    qualified: bool,
    dtls: bool,
    ice: bool,
    rtp: bool,
    vp8: bool,
    aead_media: bool,
    no_leak: bool,
}

fn is_lower_commit(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        && value.bytes().any(|byte| byte != b'0')
}

fn parse_bounded_canonical<T>(raw: &[u8]) -> Result<T, String>
where
    T: for<'de> Deserialize<'de> + Serialize,
{
    if raw.is_empty() || raw.len() > MAX_FIELD_RECEIPT_BYTES {
        return Err("Chrome field receipt size invalid".into());
    }
    let parsed: T =
        serde_json::from_slice(raw).map_err(|_| "Chrome field receipt JSON invalid".to_string())?;
    if serde_json::to_vec(&parsed).map_err(|_| "Chrome field receipt encode failed")? != raw {
        return Err("Chrome field receipt is not canonical".into());
    }
    Ok(parsed)
}

fn verify_field_receipts(
    claims: &IndependentFieldAttestation<'_>,
    fixture: &str,
    bytes: FieldReceiptBytes<'_>,
) -> Result<(), String> {
    let h3: H3FieldReceipt = parse_bounded_canonical(bytes.h3)?;
    let d6: D6FieldReceipt = parse_bounded_canonical(bytes.d6)?;
    let fixture_sha = format!("{:x}", Sha256::digest(fixture.as_bytes()));
    if format!("{:x}", Sha256::digest(bytes.h3)) != claims.h3_receipt_sha256
        || format!("{:x}", Sha256::digest(bytes.d6)) != claims.d6_receipt_sha256
    {
        return Err("Chrome field receipt bytes differ from signed digest".into());
    }
    if h3.schema != "aegis.chrome.h3.field-receipt.v1"
        || d6.schema != "aegis.chrome.d6.field-receipt.v1"
        || h3.profile_id != claims.profile_id
        || d6.profile_id != claims.profile_id
        || h3.source_commit != claims.source_commit
        || d6.source_commit != claims.source_commit
        || h3.browser_executable_sha256 != claims.browser_executable_sha256
        || d6.browser_executable_sha256 != claims.browser_executable_sha256
        || h3.h2_fixture_sha256 != fixture_sha
        || d6.h2_fixture_sha256 != fixture_sha
        || !h3.qualified
        || !h3.one_rtt
        || !h3.qpack
        || !h3.post
        || !h3.no_leak
        || !d6.qualified
        || !d6.dtls
        || !d6.ice
        || !d6.rtp
        || !d6.vp8
        || !d6.aead_media
        || !d6.no_leak
    {
        return Err("Chrome field receipt content or provenance refused".into());
    }
    Ok(())
}

fn is_lower_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn attestation_payload(
    claims: &IndependentFieldAttestation<'_>,
    h2_fixture: &str,
) -> Result<Vec<u8>, String> {
    if !is_lower_commit(claims.source_commit)
        || claims.profile_id.len() > 128
        || !claims.profile_id.starts_with("chrome-")
        || !claims
            .profile_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
        || ![
            claims.browser_executable_sha256,
            claims.tls_receipt_sha256,
            claims.quic_receipt_sha256,
            claims.h2_receipt_sha256,
            claims.h3_receipt_sha256,
            claims.d6_receipt_sha256,
        ]
        .into_iter()
        .all(is_lower_sha256)
    {
        return Err("Chrome independent attestation claims invalid".into());
    }
    let fixture_sha = Sha256::digest(h2_fixture.as_bytes());
    Ok(format!(
        "aegis.chrome-profile.field-attestation.v2\nprofile_id={}\nsource_commit={}\nchrome_executable={}\nh2_fixture={:x}\ntls_receipt={}\nquic_receipt={}\nh2_receipt={}\nh3_receipt={}\nd6_receipt={}\n",
        claims.profile_id,
        claims.source_commit,
        claims.browser_executable_sha256,
        fixture_sha,
        claims.tls_receipt_sha256,
        claims.quic_receipt_sha256,
        claims.h2_receipt_sha256,
        claims.h3_receipt_sha256,
        claims.d6_receipt_sha256,
    )
    .into_bytes())
}

fn verify_independent_attestation(
    claims: &IndependentFieldAttestation<'_>,
    h2_fixture: &str,
    trusted_public_key: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    if trusted_public_key.len() != 32 || signature.len() != 64 {
        return Err("Chrome independent attestation key or signature invalid".into());
    }
    let payload = attestation_payload(claims, h2_fixture)?;
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, trusted_public_key)
        .verify(&payload, signature)
        .map_err(|_| "Chrome independent attestation signature refused".into())
}

/// Checks a prospective field candidate against a separately pinned reviewer
/// key. The production release wrapper below supplies no key or attestation.
/// A field candidate still needs independent installed/no-leak acceptance on
/// its exact final binary before a release can be called complete.
fn parse_catalog_with_field_attestation(
    entries: &[(&str, &str)],
    future_evidence: &[FutureProfileReleaseEvidence<'_>],
    attestations: &[SignedFieldAttestation<'_>],
    receipts: &[FieldReceiptBytes<'_>],
    expected_source_commit: &str,
    trusted_public_key: Option<&[u8; 32]>,
) -> Result<Vec<CatalogEntry>, String> {
    let catalog = parse_catalog(entries)?;
    if future_evidence.len() != catalog.len() - 1 {
        return Err("future Chrome release evidence missing".into());
    }
    if attestations.len() != future_evidence.len() {
        return Err("future Chrome independent attestation missing".into());
    }
    if receipts.len() != future_evidence.len() {
        return Err("future Chrome field receipt bytes missing".into());
    }
    for (((entry, evidence), (attestation, (_, fixture))), receipt_bytes) in catalog
        .iter()
        .skip(1)
        .zip(future_evidence)
        .zip(attestations.iter().zip(entries.iter().skip(1)))
        .zip(receipts)
    {
        if entry.id != evidence.profile_id || entry.id != attestation.claims.profile_id {
            return Err("future Chrome release evidence identity mismatch".into());
        }
        if !is_lower_commit(expected_source_commit)
            || attestation.claims.source_commit != expected_source_commit
        {
            return Err("future Chrome source differs from independent release pin".into());
        }
        if !evidence.not_captured.is_empty() {
            return Err("future Chrome profile still inherits unmeasured fields".into());
        }
        if !is_sha256(evidence.h3_receipt_sha256) {
            return Err("future Chrome H3 acceptance missing".into());
        }
        if !is_sha256(evidence.d6_receipt_sha256) {
            return Err("future Chrome D6 acceptance missing".into());
        }
        if evidence.h3_receipt_sha256 != Some(attestation.claims.h3_receipt_sha256)
            || evidence.d6_receipt_sha256 != Some(attestation.claims.d6_receipt_sha256)
        {
            return Err("future Chrome attestation differs from field evidence".into());
        }
        let key = trusted_public_key.ok_or("future Chrome independent reviewer key missing")?;
        verify_independent_attestation(&attestation.claims, fixture, key, attestation.signature)?;
        verify_field_receipts(&attestation.claims, fixture, *receipt_bytes)?;
    }
    Ok(catalog)
}

pub(crate) fn parse_release_catalog(
    entries: &[(&str, &str)],
    future_evidence: &[FutureProfileReleaseEvidence<'_>],
) -> Result<Vec<CatalogEntry>, String> {
    parse_catalog_with_field_attestation(entries, future_evidence, &[], &[], "", None)
}

fn catalog() -> &'static [CatalogEntry] {
    static CATALOG: OnceLock<Vec<CatalogEntry>> = OnceLock::new();
    CATALOG.get_or_init(|| {
        let entries = EMBEDDED_PROFILES
            .iter()
            .map(|(_, text, _, fixture)| (*text, *fixture))
            .collect::<Vec<_>>();
        parse_release_catalog(&entries, &[])
            .expect("embedded Chrome release catalog failed validation")
    })
}

/// A measured Chrome profile is a small checked-in document. Anything larger
/// is refused before the TOML parser allocates it.
pub const MAX_PROFILE_TEXT: usize = 64 * 1024;
const MAX_PROFILE_NESTING: usize = 8;

/// The checked-in Chrome stable profile. Panics if the file failed validation;
/// `build.rs` rejects that file before this can run in a normal build.
pub fn chrome_stable() -> &'static ChromeProfile {
    &catalog()[0].profile
}

/// The only measured browser identity this build can admit. The full version
/// comes from the checked-in capture; the current binary has no second entry.
pub fn active_browser_profile_id() -> &'static str {
    catalog()[0].id.as_str()
}

/// Bind both the measured full browser version and exact transport-profile
/// bytes. H2 preface bytes are checked against those same TOML fields at build
/// time. WebRTC/DTLS is separate and is not admitted by this catalog yet.
pub fn browser_profile_content_id(text: &str) -> Result<String, String> {
    let parsed = ChromeProfile::parse(text)?;
    Ok(content_id_for(text, &parsed))
}

/// Compute a candidate profile ID after validating its own measured H2
/// connection preface and complete QUIC recipe. This does not add the ID to
/// the embedded catalog or make it selectable by a signed release bundle.
/// The caller must supply the independently measured fixture for these exact
/// profile bytes; the fixed Chrome 157 fixture is not assumed.
pub fn browser_profile_content_id_with_fixture(
    text: &str,
    fixture: &str,
) -> Result<String, String> {
    let parsed = ChromeProfile::parse_with_fixture(text, fixture)?;
    if !parsed.quic.transport.has_complete_recipe() {
        return Err("browser profile lacks complete QUIC recipe".into());
    }
    Ok(content_id_for(text, &parsed))
}

fn content_id_for(text: &str, parsed: &ChromeProfile) -> String {
    let digest = Sha256::digest(text.as_bytes());
    let mut result = format!("chrome-{}-", parsed.measured_chrome);
    for byte in digest {
        use std::fmt::Write;
        write!(&mut result, "{byte:02x}").expect("write to String");
    }
    result
}

/// A build-supported transport profile identity for signed selection.
/// An unrecognized identity never falls back to the current Chrome profile.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BrowserProfileId(String);

impl BrowserProfileId {
    pub fn parse(value: &str) -> Option<Self> {
        Self::parse_in_catalog(value, catalog())
    }

    fn parse_in_catalog(value: &str, entries: &[CatalogEntry]) -> Option<Self> {
        entries
            .iter()
            .any(|entry| entry.id == value)
            .then(|| Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn profile(&self) -> &'static ChromeProfile {
        self.profile_in_catalog(catalog())
            .expect("BrowserProfileId constructed from the embedded catalog")
    }

    fn profile_in_catalog<'a>(&self, entries: &'a [CatalogEntry]) -> Option<&'a ChromeProfile> {
        entries
            .iter()
            .find(|entry| entry.id == self.0)
            .map(|entry| &entry.profile)
    }
}

/// Resolve the authenticated selection for a wire builder. Older bundles
/// carry no ID and keep the only measured entry. An explicit unknown ID must
/// fail before any connector or packet builder can silently use Chrome 157.
pub fn profile_for_selection(
    selected_id: Option<&str>,
) -> Result<&'static ChromeProfile, &'static str> {
    match selected_id {
        None => Ok(chrome_stable()),
        Some(id) => BrowserProfileId::parse(id)
            .map(|selected| selected.profile())
            .ok_or("unsupported browser profile identity"),
    }
}

impl Serialize for BrowserProfileId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for BrowserProfileId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value).ok_or_else(|| {
            <D::Error as serde::de::Error>::custom("unsupported browser profile identity")
        })
    }
}

/// User-Agent for the host OS, taken from the profile.
pub fn user_agent() -> &'static str {
    let profile = chrome_stable();
    if cfg!(target_os = "windows") {
        profile.user_agent.windows.as_str()
    } else if cfg!(target_os = "macos") {
        profile.user_agent.macos.as_str()
    } else {
        profile.user_agent.linux.as_str()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChromeProfile {
    pub schema: u32,
    pub measured_chrome: String,
    pub measured_on: String,
    pub user_agent: UserAgent,
    pub tls: TlsProfile,
    pub quic: QuicProfile,
    pub http2: Http2Profile,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserAgent {
    pub major: u32,
    pub windows: String,
    pub macos: String,
    pub linux: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsProfile {
    pub grease: bool,
    pub permute_extensions: bool,
    pub ech_grease: bool,
    pub ocsp_stapling: bool,
    pub signed_cert_timestamps: bool,
    pub alps_new_codepoint: bool,
    pub tls13_ciphers: Vec<String>,
    pub tls12_ciphers: Vec<String>,
    pub groups: Vec<String>,
    pub signature_algorithms: Vec<u16>,
    pub cert_compression: Vec<String>,
    /// Fixed legacy-carrier offer; it is not a standalone Chrome observation.
    pub alpn_http11: Vec<String>,
    /// Fixed gRPC-carrier offer; it is not a standalone Chrome observation.
    pub alpn_h2: Vec<String>,
    /// The TCP ClientHello offer bound to the browser field capture.
    pub alpn_h2_http11: Vec<String>,
    /// Measured extensions with no native AWS-LC builder, in profile order.
    pub opaque_extensions: Vec<OpaqueExtension>,
}

/// The source of an ALPN field's claim. An installed carrier still needs its
/// own exact-wire and no-leak acceptance after selecting a signed profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsAlpnProvenance {
    BrowserObserved,
    CarrierPolicy,
}

pub fn tls_alpn_provenance(field: &str) -> Option<TlsAlpnProvenance> {
    match field {
        "alpn_h2_http11" => Some(TlsAlpnProvenance::BrowserObserved),
        "alpn_http11" | "alpn_h2" => Some(TlsAlpnProvenance::CarrierPolicy),
        _ => None,
    }
}

impl TlsProfile {
    pub fn carrier_http11_offer(&self) -> Option<&[String]> {
        matches!(self.alpn_http11.as_slice(), [protocol] if protocol == "http/1.1")
            .then_some(self.alpn_http11.as_slice())
    }

    pub fn carrier_h2_offer(&self) -> Option<&[String]> {
        matches!(self.alpn_h2.as_slice(), [protocol] if protocol == "h2")
            .then_some(self.alpn_h2.as_slice())
    }
}

/// One measured ClientHello extension sent verbatim: its code point and the
/// exact extension body Chrome sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpaqueExtension {
    pub id: u16,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuicProfile {
    pub grease: bool,
    pub permute_extensions: bool,
    pub ech_grease: bool,
    pub ocsp_stapling: bool,
    pub signed_cert_timestamps: bool,
    pub alps_new_codepoint: bool,
    pub tls13_ciphers: Vec<String>,
    pub groups: Vec<String>,
    pub signature_algorithms: Vec<u16>,
    pub cert_compression: Vec<String>,
    pub alpn: Vec<String>,
    pub transport: QuicTransport,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct QuicTransport {
    #[serde(default)]
    pub apply: bool,
    #[serde(default)]
    pub initial_max_data: Option<u64>,
    #[serde(default)]
    pub initial_max_stream_data: Option<u64>,
    #[serde(default)]
    pub initial_max_streams_bidi: Option<u64>,
    #[serde(default)]
    pub initial_max_streams_uni: Option<u64>,
    #[serde(default)]
    pub max_idle_timeout_ms: Option<u64>,
    #[serde(default)]
    pub max_ack_delay_ms: Option<u64>,
    /// Explicit, content-addressed endpoint and extra-parameter recipe for
    /// future profiles. The checked-in Chrome 157 text predates these fields;
    /// only those exact legacy bytes receive its measured recipe below.
    #[serde(default)]
    pub max_datagram_frame_size: Option<u64>,
    #[serde(default)]
    pub version_information: Option<bool>,
    #[serde(default)]
    pub version_information_grease: Option<bool>,
    /// Empty string explicitly means that this parameter is absent.
    #[serde(default)]
    pub google_connection_options: Option<String>,
    #[serde(default)]
    pub grease_quic_bit: Option<bool>,
    #[serde(default)]
    pub source_connection_id_length: Option<u8>,
    #[serde(default)]
    pub retain_active_connection_id_limit: Option<bool>,
    #[serde(default)]
    pub retain_min_ack_delay: Option<bool>,
    #[serde(default)]
    pub retain_google_initial_rtt: Option<bool>,
    /// Makes an absent `max_ack_delay_ms` an explicit measured decision.
    #[serde(default)]
    pub max_ack_delay_present: Option<bool>,
}

impl QuicTransport {
    fn legacy_chrome_157_recipe(&mut self) {
        self.max_datagram_frame_size = Some(65_536);
        self.version_information = Some(true);
        self.version_information_grease = Some(true);
        self.google_connection_options = Some("ORIGNOIP".to_owned());
        self.grease_quic_bit = Some(false);
        self.source_connection_id_length = Some(0);
        self.retain_active_connection_id_limit = Some(false);
        self.retain_min_ack_delay = Some(false);
        self.retain_google_initial_rtt = Some(true);
        self.max_ack_delay_present = Some(false);
    }

    /// Structural completeness is not field qualification. Production must
    /// independently authenticate the catalog ID before using these values.
    pub fn has_complete_recipe(&self) -> bool {
        self.apply
            && self.initial_max_data.is_some()
            && self.initial_max_stream_data.is_some()
            && self.initial_max_streams_bidi.is_some()
            && self.initial_max_streams_uni.is_some()
            && self.max_idle_timeout_ms.is_some()
            && self.max_datagram_frame_size.is_some()
            && self.version_information.is_some()
            && self.version_information_grease.is_some()
            && self.google_connection_options.is_some()
            && self.grease_quic_bit.is_some()
            && self.source_connection_id_length.is_some()
            && self.retain_active_connection_id_limit.is_some()
            && self.retain_min_ack_delay.is_some()
            && self.retain_google_initial_rtt.is_some()
            && self.max_ack_delay_present.is_some()
            && self.max_ack_delay_present != Some(self.max_ack_delay_ms.is_none())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Http2Profile {
    pub connection_window_increment: u32,
    pub pseudo_header_order: Vec<String>,
    pub header_order: Vec<String>,
    pub headers_priority: Option<HeadersPriority>,
    pub settings: Vec<Http2Setting>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeadersPriority {
    pub exclusive: bool,
    pub dependency: u32,
    pub weight: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Http2Setting {
    pub id: u16,
    pub value: u32,
}

/// Nesting of tables and arrays outside comments and quoted strings.
/// The checked-in profile stays at depth 1. toml 0.8 still builds a
/// 64-deep inline array, so the bound is applied before `toml::from_str`.
fn profile_nesting(text: &str) -> usize {
    let bytes = text.as_bytes();
    let mut index = 0;
    let mut depth = 0usize;
    let mut max_depth = 0usize;
    while index < bytes.len() {
        match bytes[index] {
            b'"' => {
                index += 1;
                while index < bytes.len() {
                    match bytes[index] {
                        b'\\' => {
                            index += 1;
                            if index < bytes.len() {
                                index += 1;
                            }
                        }
                        b'"' => {
                            index += 1;
                            break;
                        }
                        _ => index += 1,
                    }
                }
            }
            b'\'' => {
                index += 1;
                while index < bytes.len() && bytes[index] != b'\'' {
                    index += 1;
                }
                if index < bytes.len() {
                    index += 1;
                }
            }
            b'#' => {
                while index < bytes.len() && bytes[index] != b'\n' {
                    index += 1;
                }
            }
            b'[' | b'{' => {
                depth = depth.saturating_add(1);
                max_depth = max_depth.max(depth);
                index += 1;
            }
            b']' | b'}' => {
                depth = depth.saturating_sub(1);
                index += 1;
            }
            _ => index += 1,
        }
    }
    max_depth
}

impl ChromeProfile {
    pub fn parse(text: &str) -> Result<Self, String> {
        Self::parse_with_fixture(text, PREFACE_HEX)
    }

    pub(crate) fn parse_with_fixture(text: &str, preface_hex: &str) -> Result<Self, String> {
        if text.len() > MAX_PROFILE_TEXT {
            return Err("chrome profile exceeds the size bound".into());
        }
        if profile_nesting(text) > MAX_PROFILE_NESTING {
            return Err("chrome profile exceeds the nesting bound".into());
        }
        let raw: RawProfile = toml::from_str(text).map_err(|err| err.to_string())?;
        if raw.schema != 1 {
            return Err(format!("unsupported chrome profile schema {}", raw.schema));
        }
        if raw.measured_on.is_empty() {
            return Err("measured_on is required".into());
        }
        let version = raw.measured_chrome.split('.').collect::<Vec<_>>();
        if version.len() != 4
            || version.iter().any(|part| {
                part.is_empty()
                    || !part.bytes().all(|byte| byte.is_ascii_digit())
                    || (part.len() > 1 && part.starts_with('0'))
                    || part.parse::<u32>().is_err()
            })
            || version[0].parse::<u32>().ok() != Some(raw.user_agent.major)
        {
            return Err(
                "measured_chrome must be a canonical full Chrome version matching the user agent"
                    .into(),
            );
        }
        let user_agent = validate_user_agent(raw.user_agent)?;
        let tls = validate_tls(raw.tls)?;
        let quic = validate_quic(raw.quic)?;
        let http2 = validate_http2(raw.http2)?;
        let mut profile = Self {
            schema: raw.schema,
            measured_chrome: raw.measured_chrome,
            measured_on: raw.measured_on,
            user_agent,
            tls,
            quic,
            http2,
        };
        // Preserve the signed ID of the original Chrome 157 TOML exactly.
        // A changed file cannot silently inherit its omitted TP/endpoint
        // fields: future catalog entries must spell out a full recipe.
        if text == PROFILE_TEXT {
            profile.quic.transport.legacy_chrome_157_recipe();
        }
        let encoded = profile.http2_preface();
        let preface_hex = preface_hex.trim();
        if preface_hex.len() != encoded.len() * 2 {
            return Err("HTTP/2 preface fixture length does not match the profile".into());
        }
        let fixture = decode_hex(preface_hex)?;
        if encoded != fixture {
            return Err(
                "HTTP/2 preface fixture does not match the profile settings and window".into(),
            );
        }
        Ok(profile)
    }

    pub fn http2_preface(&self) -> Vec<u8> {
        let settings: Vec<(u16, u32)> = self
            .http2
            .settings
            .iter()
            .map(|setting| (setting.id, setting.value))
            .collect();
        preface::connection_preface(&settings, self.http2.connection_window_increment)
    }
}

impl TlsProfile {
    pub fn tls13_cipher_string(&self) -> String {
        self.tls13_ciphers.join(":")
    }

    pub fn tls12_cipher_string(&self) -> String {
        self.tls12_ciphers.join(":")
    }

    pub fn groups_string(&self) -> String {
        self.groups.join(":")
    }

    pub fn wire(&self, protocols: &[String]) -> Vec<Vec<u8>> {
        protocols
            .iter()
            .map(|protocol| protocol.as_bytes().to_vec())
            .collect()
    }
}

impl QuicProfile {
    pub fn tls13_cipher_string(&self) -> String {
        self.tls13_ciphers.join(":")
    }

    pub fn groups_string(&self) -> String {
        self.groups.join(":")
    }

    pub fn alpn_wire(&self) -> Vec<Vec<u8>> {
        self.alpn
            .iter()
            .map(|protocol| protocol.as_bytes().to_vec())
            .collect()
    }
}

fn validate_user_agent(raw: RawUserAgent) -> Result<UserAgent, String> {
    for (label, value) in [
        ("windows", raw.windows.as_str()),
        ("macos", raw.macos.as_str()),
        ("linux", raw.linux.as_str()),
    ] {
        let token = format!("Chrome/{}.0.0.0", raw.major);
        if !value.contains(&token) || !value.contains("AppleWebKit/537.36") {
            return Err(format!("{label} user agent is not Chrome/{}", raw.major));
        }
    }
    if raw.major < 131 {
        return Err("user agent major predates the X25519MLKEM768 ClientHello".into());
    }
    Ok(UserAgent {
        major: raw.major,
        windows: raw.windows,
        macos: raw.macos,
        linux: raw.linux,
    })
}

fn validate_tls(raw: RawTls) -> Result<TlsProfile, String> {
    require_nonempty("tls13_ciphers", &raw.tls13_ciphers)?;
    require_nonempty("tls12_ciphers", &raw.tls12_ciphers)?;
    require_nonempty("groups", &raw.groups)?;
    for name in raw.tls13_ciphers.iter().chain(raw.tls12_ciphers.iter()) {
        cipher_id(name)?;
    }
    for name in &raw.groups {
        group_id(name)?;
    }
    if raw.cert_compression.iter().any(|name| name != "brotli") {
        return Err("only brotli certificate compression is implemented".into());
    }
    let profile = TlsProfile {
        grease: raw.grease,
        permute_extensions: raw.permute_extensions,
        ech_grease: raw.ech_grease,
        ocsp_stapling: raw.ocsp_stapling,
        signed_cert_timestamps: raw.signed_cert_timestamps,
        alps_new_codepoint: raw.alps_new_codepoint,
        tls13_ciphers: raw.tls13_ciphers,
        tls12_ciphers: raw.tls12_ciphers,
        groups: raw.groups,
        signature_algorithms: parse_sigalgs(&raw.signature_algorithms)?,
        cert_compression: raw.cert_compression,
        alpn_http11: require_nonempty("alpn_http11", &raw.alpn_http11)?,
        alpn_h2: require_nonempty("alpn_h2", &raw.alpn_h2)?,
        alpn_h2_http11: require_nonempty("alpn_h2_http11", &raw.alpn_h2_http11)?,
        opaque_extensions: parse_opaque_extensions(&raw.opaque_extensions)?,
    };
    if profile.carrier_http11_offer().is_none() || profile.carrier_h2_offer().is_none() {
        return Err("carrier-specific TLS ALPN policy is unsupported".into());
    }
    Ok(profile)
}

/// Extension code points AWS-LC builds itself. A custom extension with one of
/// these types is refused by `SSL_CTX_add_client_custom_ext`, and sending a
/// second copy would make the ClientHello invalid.
const NATIVE_EXTENSIONS: &[u16] = &[
    0, 5, 10, 11, 13, 14, 16, 18, 21, 23, 27, 28, 34, 35, 41, 42, 43, 44, 45, 47, 50, 51, 57,
    13172, 17513, 17613, 30032, 0xfd00, 0xfe0d, 0xff01, 0xffa5,
];
const MAX_OPAQUE_EXTENSIONS: usize = 4;
const MAX_OPAQUE_EXTENSION_BODY: usize = 1024;

fn parse_opaque_extensions(raw: &[RawOpaqueExtension]) -> Result<Vec<OpaqueExtension>, String> {
    if raw.len() > MAX_OPAQUE_EXTENSIONS {
        return Err("too many opaque TLS extensions".into());
    }
    let mut parsed: Vec<OpaqueExtension> = Vec::with_capacity(raw.len());
    for item in raw {
        let id = item
            .id
            .strip_prefix("0x")
            .filter(|hex| hex.len() == 4)
            .and_then(|hex| u16::from_str_radix(hex, 16).ok())
            .ok_or_else(|| format!("opaque extension id {} is not 0xNNNN", item.id))?;
        let [hi, lo] = id.to_be_bytes();
        if hi == lo && (hi & 0x0f) == 0x0a {
            return Err(format!("opaque extension {} is GREASE", item.id));
        }
        if NATIVE_EXTENSIONS.contains(&id) {
            return Err(format!(
                "opaque extension {} is built by the TLS stack",
                item.id
            ));
        }
        if parsed.iter().any(|known| known.id == id) {
            return Err(format!("duplicate opaque extension {}", item.id));
        }
        let body = decode_hex(&item.body)
            .map_err(|_| format!("opaque extension {} body is not hex", item.id))?;
        if body.len() > MAX_OPAQUE_EXTENSION_BODY {
            return Err(format!("opaque extension {} body is too long", item.id));
        }
        parsed.push(OpaqueExtension { id, body });
    }
    Ok(parsed)
}

fn validate_quic(raw: RawQuic) -> Result<QuicProfile, String> {
    require_nonempty("quic tls13_ciphers", &raw.tls13_ciphers)?;
    require_nonempty("quic groups", &raw.groups)?;
    for name in &raw.tls13_ciphers {
        cipher_id(name)?;
    }
    for name in &raw.groups {
        group_id(name)?;
    }
    if raw.cert_compression.iter().any(|name| name != "brotli") {
        return Err("only brotli certificate compression is implemented".into());
    }
    if raw.alpn != ["h3"] {
        return Err("quic alpn must be h3".into());
    }
    validate_transport_recipe(&raw.transport)?;
    Ok(QuicProfile {
        grease: raw.grease,
        permute_extensions: raw.permute_extensions,
        ech_grease: raw.ech_grease,
        ocsp_stapling: raw.ocsp_stapling,
        signed_cert_timestamps: raw.signed_cert_timestamps,
        alps_new_codepoint: raw.alps_new_codepoint,
        tls13_ciphers: raw.tls13_ciphers,
        groups: raw.groups,
        signature_algorithms: parse_sigalgs(&raw.signature_algorithms)?,
        cert_compression: raw.cert_compression,
        alpn: raw.alpn,
        transport: raw.transport,
    })
}

fn validate_transport_recipe(transport: &QuicTransport) -> Result<(), String> {
    let has_any = transport.max_datagram_frame_size.is_some()
        || transport.version_information.is_some()
        || transport.version_information_grease.is_some()
        || transport.google_connection_options.is_some()
        || transport.grease_quic_bit.is_some()
        || transport.source_connection_id_length.is_some()
        || transport.retain_active_connection_id_limit.is_some()
        || transport.retain_min_ack_delay.is_some()
        || transport.retain_google_initial_rtt.is_some()
        || transport.max_ack_delay_present.is_some();
    if !has_any {
        return Ok(());
    }
    if !transport.has_complete_recipe() {
        return Err("incomplete QUIC transport and endpoint recipe".into());
    }
    let datagram = transport.max_datagram_frame_size.expect("complete recipe");
    if datagram > 65_536 {
        return Err("QUIC datagram recipe exceeds the vendored stack bound".into());
    }
    let cid_len = transport
        .source_connection_id_length
        .expect("complete recipe");
    if cid_len != 0 && !(8..=20).contains(&cid_len) {
        return Err("QUIC source CID length must be zero or 8..20".into());
    }
    if transport.version_information_grease == Some(true)
        && transport.version_information != Some(true)
    {
        return Err("QUIC version grease requires version_information".into());
    }
    if transport.max_ack_delay_present == Some(transport.max_ack_delay_ms.is_none()) {
        return Err("QUIC max_ack_delay presence contradicts its measured value".into());
    }
    let options = transport
        .google_connection_options
        .as_ref()
        .expect("complete recipe");
    if options.len() > 32
        || !options.len().is_multiple_of(4)
        || !options
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
    {
        return Err("invalid QUIC connection-options recipe".into());
    }
    Ok(())
}

fn validate_http2(raw: RawHttp2) -> Result<Http2Profile, String> {
    if raw.settings.is_empty() {
        return Err("http2 settings are empty".into());
    }
    let mut seen = Vec::new();
    for setting in &raw.settings {
        if !matches!(setting.id, 1..=6) {
            return Err(format!(
                "HTTP/2 setting id {} is not emitted by the client builder",
                setting.id
            ));
        }
        if seen.contains(&setting.id) {
            return Err(format!("duplicate HTTP/2 setting id {}", setting.id));
        }
        seen.push(setting.id);
        if setting.id == 2 && setting.value > 1 {
            return Err("ENABLE_PUSH must be 0 or 1".into());
        }
    }
    if raw.pseudo_header_order
        != [":method", ":authority", ":scheme", ":path"]
            .map(str::to_string)
            .to_vec()
    {
        return Err(
            "pseudo-header order is applied by the vendored h2 patch and must stay :method, :authority, :scheme, :path"
                .into(),
        );
    }
    if raw.header_order.is_empty() {
        return Err("http2 header_order is empty".into());
    }
    // The Chrome-like h2 builder always passes this to the vendored h2, which
    // then sets the PRIORITY flag; a missing table is not a default.
    let Some(priority) = &raw.headers_priority else {
        return Err("http2.headers_priority is required".into());
    };
    if priority.dependency > 0x7fff_ffff {
        return Err("HEADERS priority dependency does not fit in 31 bits".into());
    }
    let settings = raw
        .settings
        .into_iter()
        .map(|setting| Http2Setting {
            id: setting.id,
            value: setting.value,
        })
        .collect();
    Ok(Http2Profile {
        connection_window_increment: raw.connection_window_increment,
        pseudo_header_order: raw.pseudo_header_order,
        header_order: raw.header_order,
        headers_priority: raw.headers_priority,
        settings,
    })
}

fn require_nonempty(label: &str, values: &[String]) -> Result<Vec<String>, String> {
    if values.is_empty() || values.iter().any(String::is_empty) {
        return Err(format!("{label} is empty"));
    }
    Ok(values.to_vec())
}

/// TLS SignatureScheme code points the TCP (AWS-LC) and QUIC stacks accept in
/// `SSL_CTX_set_verify_algorithm_prefs`. A code outside this list made every
/// TLS dial fail at its first use instead of failing the build.
pub const KNOWN_SIGNATURE_ALGORITHMS: &[u16] = &[
    0x0201, // rsa_pkcs1_sha1
    0x0203, // ecdsa_sha1
    0x0401, // rsa_pkcs1_sha256
    0x0403, // ecdsa_secp256r1_sha256
    0x0501, // rsa_pkcs1_sha384
    0x0503, // ecdsa_secp384r1_sha384
    0x0601, // rsa_pkcs1_sha512
    0x0603, // ecdsa_secp521r1_sha512
    0x0804, // rsa_pss_rsae_sha256
    0x0805, // rsa_pss_rsae_sha384
    0x0806, // rsa_pss_rsae_sha512
    0x0807, // ed25519
    0x0904, // mldsa44
    0x0905, // mldsa65
    0x0906, // mldsa87
];

fn parse_sigalgs(values: &[String]) -> Result<Vec<u16>, String> {
    if values.is_empty() {
        return Err("signature algorithms are empty".into());
    }
    values
        .iter()
        .map(|value| {
            let hex = value
                .strip_prefix("0x")
                .ok_or_else(|| format!("signature algorithm {value} is not 0xNNNN"))?;
            let id = u16::from_str_radix(hex, 16)
                .map_err(|_| format!("signature algorithm {value} is not 0xNNNN"))?;
            let [hi, lo] = id.to_be_bytes();
            if hi == lo && (hi & 0x0f) == 0x0a {
                return Err(format!("signature algorithm {value} is GREASE"));
            }
            if !KNOWN_SIGNATURE_ALGORITHMS.contains(&id) {
                return Err(format!("unknown signature algorithm {value}"));
            }
            Ok(id)
        })
        .collect()
}

pub fn cipher_id(name: &str) -> Result<u16, String> {
    Ok(match name {
        "TLS_AES_128_GCM_SHA256" => 0x1301,
        "TLS_AES_256_GCM_SHA384" => 0x1302,
        "TLS_CHACHA20_POLY1305_SHA256" => 0x1303,
        "ECDHE-ECDSA-AES128-GCM-SHA256" => 0xc02b,
        "ECDHE-RSA-AES128-GCM-SHA256" => 0xc02f,
        "ECDHE-ECDSA-AES256-GCM-SHA384" => 0xc02c,
        "ECDHE-RSA-AES256-GCM-SHA384" => 0xc030,
        "ECDHE-ECDSA-CHACHA20-POLY1305" => 0xcca9,
        "ECDHE-RSA-CHACHA20-POLY1305" => 0xcca8,
        "ECDHE-RSA-AES128-SHA" => 0xc013,
        "ECDHE-RSA-AES256-SHA" => 0xc014,
        "AES128-GCM-SHA256" => 0x009c,
        "AES256-GCM-SHA384" => 0x009d,
        "AES128-SHA" => 0x002f,
        "AES256-SHA" => 0x0035,
        other => return Err(format!("unknown cipher {other}")),
    })
}

pub fn group_id(name: &str) -> Result<u16, String> {
    Ok(match name {
        "X25519MLKEM768" => 0x11ec,
        "X25519" => 0x001d,
        "P-256" => 0x0017,
        "P-384" => 0x0018,
        "P-521" => 0x0019,
        other => return Err(format!("unknown group {other}")),
    })
}

fn decode_hex(text: &str) -> Result<Vec<u8>, String> {
    let text = text.trim();
    if !text.len().is_multiple_of(2) {
        return Err("preface fixture hex has an odd length".into());
    }
    (0..text.len())
        .step_by(2)
        .map(|index| {
            u8::from_str_radix(&text[index..index + 2], 16)
                .map_err(|_| "preface fixture is not hex".to_string())
        })
        .collect()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProfile {
    schema: u32,
    measured_chrome: String,
    measured_on: String,
    user_agent: RawUserAgent,
    tls: RawTls,
    quic: RawQuic,
    http2: RawHttp2,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUserAgent {
    major: u32,
    windows: String,
    macos: String,
    linux: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTls {
    grease: bool,
    permute_extensions: bool,
    ech_grease: bool,
    ocsp_stapling: bool,
    signed_cert_timestamps: bool,
    alps_new_codepoint: bool,
    tls13_ciphers: Vec<String>,
    tls12_ciphers: Vec<String>,
    groups: Vec<String>,
    signature_algorithms: Vec<String>,
    cert_compression: Vec<String>,
    alpn_http11: Vec<String>,
    alpn_h2: Vec<String>,
    alpn_h2_http11: Vec<String>,
    #[serde(default)]
    opaque_extensions: Vec<RawOpaqueExtension>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOpaqueExtension {
    id: String,
    body: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawQuic {
    grease: bool,
    permute_extensions: bool,
    ech_grease: bool,
    ocsp_stapling: bool,
    signed_cert_timestamps: bool,
    alps_new_codepoint: bool,
    tls13_ciphers: Vec<String>,
    groups: Vec<String>,
    signature_algorithms: Vec<String>,
    cert_compression: Vec<String>,
    alpn: Vec<String>,
    #[serde(default)]
    transport: QuicTransport,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHttp2 {
    connection_window_increment: u32,
    pseudo_header_order: Vec<String>,
    header_order: Vec<String>,
    #[serde(default)]
    headers_priority: Option<HeadersPriority>,
    settings: Vec<RawSetting>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSetting {
    id: u16,
    value: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_observed_and_carrier_policy_alpn_have_distinct_provenance() {
        assert_eq!(
            tls_alpn_provenance("alpn_h2_http11"),
            Some(TlsAlpnProvenance::BrowserObserved)
        );
        for field in ["alpn_http11", "alpn_h2"] {
            assert_eq!(
                tls_alpn_provenance(field),
                Some(TlsAlpnProvenance::CarrierPolicy)
            );
        }
        assert_eq!(tls_alpn_provenance("alpn"), None);
        assert!(chrome_stable().tls.carrier_http11_offer().is_some());
        assert!(chrome_stable().tls.carrier_h2_offer().is_some());
        assert_eq!(
            browser_profile_content_id(PROFILE_TEXT).unwrap(),
            LEGACY_CHROME_PROFILE_ID
        );
    }

    #[test]
    fn prospective_profile_refuses_nonstandard_standalone_carrier_offers() {
        for (old, changed) in [
            ("alpn_http11 = [\"http/1.1\"]", "alpn_http11 = [\"h2\"]"),
            ("alpn_h2 = [\"h2\"]", "alpn_h2 = [\"h2\", \"http/1.1\"]"),
        ] {
            let text = PROFILE_TEXT.replacen(old, changed, 1);
            assert_ne!(text, PROFILE_TEXT);
            assert!(ChromeProfile::parse(&text).is_err());
        }
        let mut altered = chrome_stable().clone();
        altered.tls.alpn_h2 = vec!["h2".into(), "http/1.1".into()];
        assert!(altered.tls.carrier_h2_offer().is_none());
    }

    fn synthetic_second_entry() -> (String, String) {
        // Deliberately artificial: this exercises catalog selection without
        // claiming a second browser capture or shipping a new identity.
        let text = PROFILE_TEXT
            .replace("157.0.8103.38", "999.0.0.0")
            .replace("major = 157", "major = 999")
            .replace("Chrome/157.0.0.0", "Chrome/999.0.0.0")
            .replace(
                "connection_window_increment = 15663105",
                "connection_window_increment = 15663106",
            )
            .replace(
                "max_idle_timeout_ms = 30000",
                concat!(
                    "max_idle_timeout_ms = 30000\n",
                    "max_datagram_frame_size = 65536\n",
                    "version_information = true\n",
                    "version_information_grease = true\n",
                    "google_connection_options = \"ORIGNOIP\"\n",
                    "grease_quic_bit = false\n",
                    "source_connection_id_length = 0\n",
                    "retain_active_connection_id_limit = false\n",
                    "retain_min_ack_delay = false\n",
                    "retain_google_initial_rtt = true\n",
                    "max_ack_delay_present = false",
                ),
            );
        let mut preface = chrome_stable().http2_preface();
        let end = preface.len();
        preface[end - 1] = preface[end - 1].wrapping_add(1);
        let fixture = preface.iter().map(|byte| format!("{byte:02x}")).collect();
        (text, fixture)
    }

    #[test]
    fn synthetic_catalog_selects_distinct_entry_without_shipping_it() {
        let (second, second_fixture) = synthetic_second_entry();
        let catalog = parse_catalog(&[(PROFILE_TEXT, PREFACE_HEX), (&second, &second_fixture)])
            .expect("two valid embedded entries");
        let second_id = browser_profile_content_id_with_fixture(&second, &second_fixture).unwrap();
        let selected = BrowserProfileId::parse_in_catalog(&second_id, &catalog).unwrap();
        let profile = selected.profile_in_catalog(&catalog).unwrap();
        assert_eq!(profile.measured_chrome, "999.0.0.0");
        assert_eq!(profile.user_agent.major, 999);
        assert_eq!(profile.http2.connection_window_increment, 15663106);
        assert_ne!(profile.http2_preface(), chrome_stable().http2_preface());
        assert!(BrowserProfileId::parse(&second_id).is_none());
        assert!(profile_for_selection(Some(&second_id)).is_err());
    }

    #[test]
    fn future_catalog_entry_refuses_an_inherited_chrome_157_quic_recipe() {
        // A version-only refresh must not inherit the missing endpoint and
        // transport fields that are filled in only for exact legacy bytes.
        let next = PROFILE_TEXT
            .replace("157.0.8103.38", "158.0.8127.18")
            .replace("major = 157", "major = 158")
            .replace("Chrome/157.0.0.0", concat!("Chrome/158", ".0.0.0"));
        assert!(parse_catalog(&[(PROFILE_TEXT, PREFACE_HEX), (&next, PREFACE_HEX)]).is_err());
    }

    #[test]
    fn release_catalog_refuses_future_candidate_with_inherited_fields() {
        let (second, fixture) = synthetic_second_entry();
        let id = browser_profile_content_id_with_fixture(&second, &fixture).unwrap();
        let h3 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let d6 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let entry = FutureProfileReleaseEvidence {
            profile_id: &id,
            not_captured: &[
                "inherited_unmeasured_chrome_157_fields",
                "completed_h3",
                "webrtc_dtls_ice_rtp",
            ],
            h3_receipt_sha256: Some(h3),
            d6_receipt_sha256: Some(d6),
        };
        assert!(parse_catalog(&[(PROFILE_TEXT, PREFACE_HEX), (&second, &fixture)]).is_ok());
        assert!(parse_release_catalog(
            &[(PROFILE_TEXT, PREFACE_HEX), (&second, &fixture)],
            &[entry]
        )
        .is_err());
    }

    #[test]
    fn release_catalog_refuses_future_candidate_without_h3_or_d6() {
        let (second, fixture) = synthetic_second_entry();
        let id = browser_profile_content_id_with_fixture(&second, &fixture).unwrap();
        let entries = [(PROFILE_TEXT, PREFACE_HEX), (&second, fixture.as_str())];
        let h3 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let d6 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        for (h3_receipt, d6_receipt) in [(None, None), (Some(h3), None), (None, Some(d6))] {
            let evidence = FutureProfileReleaseEvidence {
                profile_id: &id,
                not_captured: &[],
                h3_receipt_sha256: h3_receipt,
                d6_receipt_sha256: d6_receipt,
            };
            assert!(parse_release_catalog(&entries, &[evidence]).is_err());
        }
        assert!(parse_release_catalog(&entries, &[]).is_err());
    }

    #[test]
    fn forged_digest_shaped_evidence_cannot_admit_a_successor() {
        let (second, fixture) = synthetic_second_entry();
        let id = browser_profile_content_id_with_fixture(&second, &fixture).unwrap();
        let forged = FutureProfileReleaseEvidence {
            profile_id: &id,
            not_captured: &[],
            h3_receipt_sha256: Some(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ),
            d6_receipt_sha256: Some(
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            ),
        };
        assert!(parse_release_catalog(
            &[(PROFILE_TEXT, PREFACE_HEX), (&second, &fixture)],
            &[forged],
        )
        .is_err());
    }

    #[test]
    fn independent_field_attestation_binds_profile_fixture_and_all_field_receipts() {
        use ring::signature::{Ed25519KeyPair, KeyPair};

        let (second, fixture) = synthetic_second_entry();
        let id = browser_profile_content_id_with_fixture(&second, &fixture).unwrap();
        let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let attestation = IndependentFieldAttestation {
            profile_id: &id,
            source_commit: "1111111111111111111111111111111111111111",
            browser_executable_sha256: &"a".repeat(64),
            tls_receipt_sha256: &"b".repeat(64),
            quic_receipt_sha256: &"c".repeat(64),
            h2_receipt_sha256: &"d".repeat(64),
            h3_receipt_sha256: &"e".repeat(64),
            d6_receipt_sha256: &"f".repeat(64),
        };
        let payload = attestation_payload(&attestation, &fixture).unwrap();
        let signature = key.sign(&payload);
        assert!(verify_independent_attestation(
            &attestation,
            &fixture,
            key.public_key().as_ref(),
            signature.as_ref()
        )
        .is_ok());
        let h3 = attestation.h3_receipt_sha256;
        let d6 = attestation.d6_receipt_sha256;
        let evidence = FutureProfileReleaseEvidence {
            profile_id: &id,
            not_captured: &[],
            h3_receipt_sha256: Some(h3),
            d6_receipt_sha256: Some(d6),
        };
        let trusted_key: &[u8; 32] = key.public_key().as_ref().try_into().unwrap();
        let signed = SignedFieldAttestation {
            claims: attestation,
            signature: signature.as_ref(),
        };
        assert!(parse_release_catalog(
            &[(PROFILE_TEXT, PREFACE_HEX), (&second, &fixture)],
            &[evidence],
        )
        .is_err());
        // A signature over digest-shaped strings cannot establish that H3
        // POST and D6 media actually passed on the claimed source/browser.
        assert!(parse_catalog_with_field_attestation(
            &[(PROFILE_TEXT, PREFACE_HEX), (&second, &fixture)],
            &[evidence],
            &[signed],
            &[],
            "1111111111111111111111111111111111111111",
            Some(trusted_key),
        )
        .is_err());
        assert!(verify_independent_attestation(
            &signed.claims,
            &format!("{fixture}00"),
            key.public_key().as_ref(),
            signature.as_ref()
        )
        .is_err());
        let foreign = Ed25519KeyPair::from_seed_unchecked(&[8; 32]).unwrap();
        assert!(verify_independent_attestation(
            &signed.claims,
            &fixture,
            foreign.public_key().as_ref(),
            signature.as_ref()
        )
        .is_err());
        let tampered = IndependentFieldAttestation {
            browser_executable_sha256: &"2".repeat(64),
            ..signed.claims
        };
        assert!(verify_independent_attestation(
            &tampered,
            &fixture,
            key.public_key().as_ref(),
            signature.as_ref()
        )
        .is_err());
    }

    fn synthetic_receipt_candidate(
        mutate: impl FnOnce(&mut H3FieldReceipt, &mut D6FieldReceipt),
        missing_h3: bool,
        tamper_h3_after_sign: bool,
        foreign_reviewer: bool,
        inherited_field: bool,
    ) -> bool {
        synthetic_receipt_candidate_with_source(
            "1111111111111111111111111111111111111111",
            mutate,
            missing_h3,
            tamper_h3_after_sign,
            foreign_reviewer,
            inherited_field,
        )
    }

    fn synthetic_receipt_candidate_with_source(
        source_commit: &str,
        mutate: impl FnOnce(&mut H3FieldReceipt, &mut D6FieldReceipt),
        missing_h3: bool,
        tamper_h3_after_sign: bool,
        foreign_reviewer: bool,
        inherited_field: bool,
    ) -> bool {
        use ring::signature::{Ed25519KeyPair, KeyPair};

        let (second, fixture) = synthetic_second_entry();
        let id = browser_profile_content_id_with_fixture(&second, &fixture).unwrap();
        let browser_sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let fixture_sha = format!("{:x}", Sha256::digest(fixture.as_bytes()));
        let mut h3 = H3FieldReceipt {
            schema: "aegis.chrome.h3.field-receipt.v1".into(),
            profile_id: id.clone(),
            source_commit: source_commit.into(),
            browser_executable_sha256: browser_sha.into(),
            h2_fixture_sha256: fixture_sha.clone(),
            qualified: true,
            one_rtt: true,
            qpack: true,
            post: true,
            no_leak: true,
        };
        let mut d6 = D6FieldReceipt {
            schema: "aegis.chrome.d6.field-receipt.v1".into(),
            profile_id: id.clone(),
            source_commit: source_commit.into(),
            browser_executable_sha256: browser_sha.into(),
            h2_fixture_sha256: fixture_sha,
            qualified: true,
            dtls: true,
            ice: true,
            rtp: true,
            vp8: true,
            aead_media: true,
            no_leak: true,
        };
        mutate(&mut h3, &mut d6);
        let mut h3_bytes = serde_json::to_vec(&h3).unwrap();
        let d6_bytes = serde_json::to_vec(&d6).unwrap();
        let h3_sha = format!("{:x}", Sha256::digest(&h3_bytes));
        let d6_sha = format!("{:x}", Sha256::digest(&d6_bytes));
        let claims = IndependentFieldAttestation {
            profile_id: &id,
            source_commit,
            browser_executable_sha256: browser_sha,
            tls_receipt_sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            quic_receipt_sha256: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
            h2_receipt_sha256: "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            h3_receipt_sha256: &h3_sha,
            d6_receipt_sha256: &d6_sha,
        };
        let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let signature = key.sign(&attestation_payload(&claims, &fixture).unwrap());
        let foreign = Ed25519KeyPair::from_seed_unchecked(&[8; 32]).unwrap();
        let trusted_key: &[u8; 32] = if foreign_reviewer {
            foreign.public_key().as_ref().try_into().unwrap()
        } else {
            key.public_key().as_ref().try_into().unwrap()
        };
        if tamper_h3_after_sign {
            h3_bytes.push(b' ');
        }
        let evidence = FutureProfileReleaseEvidence {
            profile_id: &id,
            not_captured: if inherited_field { &["d6_media"] } else { &[] },
            h3_receipt_sha256: Some(&h3_sha),
            d6_receipt_sha256: Some(&d6_sha),
        };
        let signed = SignedFieldAttestation {
            claims,
            signature: signature.as_ref(),
        };
        parse_catalog_with_field_attestation(
            &[(PROFILE_TEXT, PREFACE_HEX), (&second, &fixture)],
            &[evidence],
            &[signed],
            &[FieldReceiptBytes {
                h3: if missing_h3 { &[] } else { &h3_bytes },
                d6: &d6_bytes,
            }],
            "1111111111111111111111111111111111111111",
            Some(trusted_key),
        )
        .is_ok()
    }

    #[test]
    fn future_field_receipts_require_exact_qualified_content_and_provenance() {
        let clean = |_: &mut H3FieldReceipt, _: &mut D6FieldReceipt| {};
        assert!(synthetic_receipt_candidate(
            clean, false, false, false, false
        ));
        assert!(!synthetic_receipt_candidate(
            clean, true, false, false, false
        ));
        assert!(!synthetic_receipt_candidate(
            clean, false, true, false, false
        ));
        assert!(!synthetic_receipt_candidate(
            clean, false, false, true, false
        ));
        assert!(!synthetic_receipt_candidate(
            clean, false, false, false, true
        ));
        assert!(!synthetic_receipt_candidate(
            |h3, _| h3.qualified = false,
            false,
            false,
            false,
            false,
        ));
        assert!(!synthetic_receipt_candidate(
            |_, d6| d6.qualified = false,
            false,
            false,
            false,
            false,
        ));
        assert!(!synthetic_receipt_candidate(
            |h3, _| h3.source_commit = "2".repeat(40),
            false,
            false,
            false,
            false,
        ));
        assert!(!synthetic_receipt_candidate(
            |_, d6| d6.browser_executable_sha256 = "2".repeat(64),
            false,
            false,
            false,
            false,
        ));
        assert!(!synthetic_receipt_candidate(
            |h3, _| h3.h2_fixture_sha256 = "2".repeat(64),
            false,
            false,
            false,
            false,
        ));
        assert!(!synthetic_receipt_candidate(
            |h3, _| h3.post = false,
            false,
            false,
            false,
            false,
        ));
        assert!(!synthetic_receipt_candidate(
            |_, d6| d6.aead_media = false,
            false,
            false,
            false,
            false,
        ));
    }

    #[test]
    fn signed_stale_source_receipts_cannot_admit_current_candidate() {
        let clean = |_: &mut H3FieldReceipt, _: &mut D6FieldReceipt| {};
        // Both receipts and the signature consistently name a past source.
        // The expected current source comes from a separate release pin.
        assert!(!synthetic_receipt_candidate_with_source(
            "2222222222222222222222222222222222222222",
            clean,
            false,
            false,
            false,
            false,
        ));
    }

    #[test]
    fn field_receipt_parser_refuses_oversize_duplicate_unknown_and_noncanonical_bytes() {
        assert!(parse_bounded_canonical::<H3FieldReceipt>(&vec![b' '; 65537]).is_err());
        assert!(parse_bounded_canonical::<H3FieldReceipt>(b"{}").is_err());
        let valid = H3FieldReceipt {
            schema: "aegis.chrome.h3.field-receipt.v1".into(),
            profile_id: "chrome-test".into(),
            source_commit: "1".repeat(40),
            browser_executable_sha256: "a".repeat(64),
            h2_fixture_sha256: "b".repeat(64),
            qualified: true,
            one_rtt: true,
            qpack: true,
            post: true,
            no_leak: true,
        };
        let canonical = serde_json::to_vec(&valid).unwrap();
        assert!(parse_bounded_canonical::<H3FieldReceipt>(&canonical).is_ok());
        let mut duplicate = canonical.clone();
        duplicate.pop();
        duplicate.extend_from_slice(br#","schema":"other"}"#);
        assert!(parse_bounded_canonical::<H3FieldReceipt>(&duplicate).is_err());
        let mut unknown = canonical.clone();
        unknown.pop();
        unknown.extend_from_slice(br#","unexpected":true}"#);
        assert!(parse_bounded_canonical::<H3FieldReceipt>(&unknown).is_err());
        let mut padded = vec![b' '];
        padded.extend_from_slice(&canonical);
        assert!(parse_bounded_canonical::<H3FieldReceipt>(&padded).is_err());
        assert!(!synthetic_receipt_candidate(
            |h3, _| h3.schema = "unknown".into(),
            false,
            false,
            false,
            false,
        ));
    }

    #[test]
    fn catalog_rejects_wrong_fixture_and_duplicate_version_or_id() {
        let (second, second_fixture) = synthetic_second_entry();
        assert!(
            parse_catalog(&[(&second, &second_fixture), (PROFILE_TEXT, PREFACE_HEX)]).is_err(),
            "a second version in slot zero would silently rebind legacy no-ID clients"
        );
        assert!(parse_catalog(&[(PROFILE_TEXT, PREFACE_HEX), (&second, PREFACE_HEX)]).is_err());
        assert!(
            parse_catalog(&[(PROFILE_TEXT, PREFACE_HEX), (PROFILE_TEXT, PREFACE_HEX)]).is_err()
        );
        let same_version = PROFILE_TEXT.replace("grease = true", "grease = false");
        assert!(
            parse_catalog(&[(PROFILE_TEXT, PREFACE_HEX), (&same_version, PREFACE_HEX)]).is_err()
        );
        assert!(parse_catalog(&[(PROFILE_TEXT, PREFACE_HEX), (&second, &second_fixture)]).is_ok());
    }

    #[test]
    fn noncanonical_version_alias_cannot_evade_duplicate_version_refusal() {
        for alias_version in [
            "0157.0.8103.38",
            "157.00.8103.38",
            "157.0.08103.38",
            "157.0.8103.038",
            "157.0.8103.4294967296",
            "+157.0.8103.38",
            "157.+0.8103.38",
            "157.0.+8103.38",
            "157.0.8103.+38",
        ] {
            let alias = PROFILE_TEXT.replacen(
                "measured_chrome = \"157.0.8103.38\"",
                &format!("measured_chrome = \"{alias_version}\""),
                1,
            );
            assert_ne!(alias, PROFILE_TEXT);
            assert!(
                ChromeProfile::parse(&alias).is_err(),
                "accepted {alias_version}"
            );
            assert!(
                parse_catalog(&[(PROFILE_TEXT, PREFACE_HEX), (&alias, PREFACE_HEX)]).is_err(),
                "accepted duplicate alias {alias_version}"
            );
        }
    }

    #[test]
    fn browser_catalog_admits_only_the_measured_entry() {
        let measured = chrome_stable().measured_chrome.as_str();
        let id = browser_profile_content_id(PROFILE_TEXT).unwrap();
        let selected = BrowserProfileId::parse(&id).expect("measured entry");
        assert_eq!(selected.as_str(), id);
        assert_eq!(selected.profile().measured_chrome, measured);
        assert!(std::ptr::eq(selected.profile(), chrome_stable()));
        assert!(BrowserProfileId::parse("chrome-999.0.0.0").is_none());
        assert!(BrowserProfileId::parse(&id.replacen("chrome-", "firefox-", 1)).is_none());
        let changed_wire = PROFILE_TEXT.replacen("grease = true", "grease = false", 1);
        let changed_id = browser_profile_content_id(&changed_wire).unwrap();
        assert_ne!(id, changed_id, "same version with different wire bytes");
        assert!(BrowserProfileId::parse(&changed_id).is_none());
    }

    #[test]
    fn selected_profile_refuses_an_unmeasured_version_before_a_builder() {
        let active = active_browser_profile_id();
        assert!(std::ptr::eq(
            profile_for_selection(Some(active)).unwrap(),
            chrome_stable()
        ));
        assert!(std::ptr::eq(
            profile_for_selection(None).unwrap(),
            chrome_stable()
        ));
        assert!(profile_for_selection(Some("chrome-158.0.8127.18-unqualified")).is_err());
    }

    #[test]
    fn measured_version_requires_four_components_and_matches_the_user_agent() {
        let captured = chrome_stable().measured_chrome.as_str();
        let wrong_major = format!("{}.0.0.0", chrome_stable().user_agent.major + 1);
        let segments = captured.split('.').collect::<Vec<_>>();
        let incomplete = segments[..3].join(".");
        let nonnumeric = format!("{}.x", incomplete);
        for bad in [
            segments[0],
            incomplete.as_str(),
            nonnumeric.as_str(),
            wrong_major.as_str(),
        ] {
            let text = PROFILE_TEXT.replacen(
                &format!("measured_chrome = \"{captured}\""),
                &format!("measured_chrome = \"{bad}\""),
                1,
            );
            assert_ne!(text, PROFILE_TEXT);
            assert!(ChromeProfile::parse(&text).is_err(), "accepted {bad}");
        }
    }

    #[test]
    fn checked_in_profile_parses_and_matches_the_preface_fixture() {
        let profile = ChromeProfile::parse(PROFILE_TEXT).unwrap();
        assert_eq!(profile.schema, 1);
        assert_eq!(profile.tls.signature_algorithms[0], 0x0904);
        assert!(!profile.quic.grease);
        assert!(!profile.quic.ocsp_stapling);
        assert!(!profile.quic.signed_cert_timestamps);
        assert_eq!(profile.http2.connection_window_increment, 15_663_105);
        assert_eq!(
            profile.http2_preface(),
            decode_hex(PREFACE_HEX.trim()).unwrap()
        );
    }

    #[test]
    fn unknown_cipher_group_and_grease_signature_are_rejected() {
        let cipher = PROFILE_TEXT.replacen("\"TLS_AES_128_GCM_SHA256\"", "\"TLS_NOT_A_CIPHER\"", 1);
        assert!(
            ChromeProfile::parse(&cipher)
                .unwrap_err()
                .contains("unknown cipher"),
            "bad cipher"
        );
        let group = PROFILE_TEXT.replacen("\"P-384\"", "\"X448\"", 1);
        assert!(
            ChromeProfile::parse(&group)
                .unwrap_err()
                .contains("unknown group"),
            "bad group"
        );
        let grease = PROFILE_TEXT.replacen("\"0x0403\"", "\"0x0a0a\"", 1);
        assert!(
            ChromeProfile::parse(&grease)
                .unwrap_err()
                .contains("GREASE"),
            "GREASE signature"
        );
    }

    /// A signature code point neither stack knows used to pass the build and
    /// fail the first TLS dial. Both the TCP and the QUIC lists are checked.
    #[test]
    fn unknown_signature_algorithm_is_rejected() {
        for (section, known) in [("[tls]", "\"0x0904\""), ("[quic]", "\"0x0201\"")] {
            let start = PROFILE_TEXT.find(section).expect("section");
            let at = start + PROFILE_TEXT[start..].find(known).expect("known scheme");
            let mut text = PROFILE_TEXT.to_string();
            text.replace_range(at..at + known.len(), "\"0x0999\"");
            assert!(
                ChromeProfile::parse(&text)
                    .unwrap_err()
                    .contains("unknown signature algorithm 0x0999"),
                "{section} accepted an unknown signature algorithm"
            );
        }
    }

    #[test]
    fn empty_cipher_list_is_rejected() {
        let mut text = PROFILE_TEXT.to_string();
        text = text.replace(
            "tls13_ciphers = [\"TLS_AES_128_GCM_SHA256\", \"TLS_AES_256_GCM_SHA384\", \"TLS_CHACHA20_POLY1305_SHA256\"]",
            "tls13_ciphers = []",
        );
        assert!(ChromeProfile::parse(&text).is_err());
    }

    /// A misspelled key must fail, not fall back to a serde default. Every
    /// table is covered, including the optional QUIC transport block and the
    /// HEADERS priority, whose absence or typo would otherwise be silent.
    #[test]
    fn unknown_keys_are_rejected_in_every_table() {
        let edits = [
            ("schema = 1\n", "schema = 1\nschemaa = 1\n"),
            ("major = 157\n", "major = 157\nmajorr = 157\n"),
            ("[tls]\n", "[tls]\ngreese = true\n"),
            ("[quic]\n", "[quic]\nalpn_h3 = [\"h3\"]\n"),
            ("apply = true\n", "apply = true\ninitial_max_dta = 1\n"),
            ("exclusive = true\n", "exclusive = true\nwieght = 1\n"),
            ("[http2]\n", "[http2]\nwindow_increment = 1\n"),
            ("id = 1\n", "id = 1\nvaleu = 1\n"),
        ];
        for (from, to) in edits {
            assert_eq!(
                PROFILE_TEXT.matches(from).count(),
                1,
                "fixture anchor {from:?}"
            );
            let text = PROFILE_TEXT.replacen(from, to, 1);
            assert!(
                ChromeProfile::parse(&text).is_err(),
                "unknown key accepted: {to:?}"
            );
        }
        let table = "[http2.headers_priority]\n";
        let start = PROFILE_TEXT.find(table).expect("priority table");
        let end = start + PROFILE_TEXT[start..].find("\n\n").expect("table end") + 2;
        let without = format!("{}{}", &PROFILE_TEXT[..start], &PROFILE_TEXT[end..]);
        assert!(
            ChromeProfile::parse(&without).is_err(),
            "a profile without the HEADERS priority h2 sends was accepted"
        );
    }

    /// Chrome 157 QUIC Initial transport parameters, 2026-11-06.
    /// initial_max_data 15728640, each stream data limit 6291456, 100 bidi
    /// streams, 103 uni streams, idle timeout 30000 ms. max_ack_delay absent.
    #[test]
    fn quic_transport_matches_the_chrome_initial_capture() {
        let transport = &chrome_stable().quic.transport;
        assert!(transport.apply);
        assert!(transport.has_complete_recipe());
        assert_eq!(transport.max_datagram_frame_size, Some(65_536));
        assert_eq!(transport.version_information, Some(true));
        assert_eq!(transport.version_information_grease, Some(true));
        assert_eq!(
            transport.google_connection_options.as_deref(),
            Some("ORIGNOIP")
        );
        assert_eq!(transport.grease_quic_bit, Some(false));
        assert_eq!(transport.source_connection_id_length, Some(0));
        assert_eq!(transport.retain_active_connection_id_limit, Some(false));
        assert_eq!(transport.retain_min_ack_delay, Some(false));
        assert_eq!(transport.retain_google_initial_rtt, Some(true));
        assert_eq!(transport.max_ack_delay_present, Some(false));
        assert_eq!(transport.initial_max_data, Some(15_728_640));
        assert_eq!(transport.initial_max_stream_data, Some(6_291_456));
        assert_eq!(transport.initial_max_streams_bidi, Some(100));
        assert_eq!(transport.initial_max_streams_uni, Some(103));
        assert_eq!(transport.max_idle_timeout_ms, Some(30_000));
        assert_eq!(transport.max_ack_delay_ms, None);
    }

    #[test]
    fn legacy_recipe_is_bound_to_exact_signed_chrome_157_text() {
        assert_eq!(
            active_browser_profile_id(),
            "chrome-157.0.8103.38-65346153a95738beffbae2032c42ee63c7c316e8c6df85cf3021a08ed914c9f9"
        );
        let altered =
            PROFILE_TEXT.replace("initial_max_data = 15728640", "initial_max_data = 8388608");
        let parsed = ChromeProfile::parse(&altered).expect("candidate syntax remains inspectable");
        assert!(!parsed.quic.transport.has_complete_recipe());
    }

    #[test]
    fn synthetic_future_version_requires_explicit_complete_quic_recipe() {
        let future = PROFILE_TEXT
            .replace("157.0.8103.38", "999.0.0.0")
            .replace("major = 157", "major = 999")
            .replace("Chrome/157.0.0.0", "Chrome/999.0.0.0");
        let recipe = "max_datagram_frame_size = 1200\nversion_information = false\nversion_information_grease = false\ngoogle_connection_options = \"\"\ngrease_quic_bit = true\nsource_connection_id_length = 8\nretain_active_connection_id_limit = true\nretain_min_ack_delay = true\nretain_google_initial_rtt = false\nmax_ack_delay_present = false\n";
        let future = future.replace("[quic.transport]\n", &format!("[quic.transport]\n{recipe}"));
        let parsed = ChromeProfile::parse(&future).expect("synthetic complete recipe");
        assert!(parsed.quic.transport.has_complete_recipe());
        assert_eq!(parsed.quic.transport.max_datagram_frame_size, Some(1200));
        assert_eq!(parsed.quic.transport.source_connection_id_length, Some(8));
        assert!(BrowserProfileId::parse(&browser_profile_content_id(&future).unwrap()).is_none());
        let incomplete = future.replace("source_connection_id_length = 8\n", "");
        assert!(ChromeProfile::parse(&incomplete).is_err());
        let implicit_absence = future.replace("max_ack_delay_present = false\n", "");
        assert!(ChromeProfile::parse(&implicit_absence).is_err());
        let invalid_cid = future.replace(
            "source_connection_id_length = 8",
            "source_connection_id_length = 1",
        );
        assert!(ChromeProfile::parse(&invalid_cid).is_err());
    }

    /// Wire weight octet of the same fetch POST. The netlog printed 220.
    #[test]
    fn headers_priority_matches_the_chrome_fetch_post_capture() {
        let priority = chrome_stable()
            .http2
            .headers_priority
            .clone()
            .expect("priority");
        assert!(priority.exclusive);
        assert_eq!(priority.dependency, 0);
        assert_eq!(priority.weight, 219);
    }

    /// Ordinary header order of a Chrome 157 fetch POST, 2026-11-06.
    /// Headless file page, `fetch` POST to example.com, QUIC disabled.
    /// The list is the netlog HEADERS frame. Editing the profile does not
    /// move it.
    #[test]
    fn ordinary_header_order_matches_the_chrome_fetch_post_capture() {
        const CAPTURED: [&str; 14] = [
            "content-length",
            "sec-ch-ua-platform",
            "user-agent",
            "sec-ch-ua",
            "content-type",
            "sec-ch-ua-mobile",
            "accept",
            "origin",
            "sec-fetch-site",
            "sec-fetch-mode",
            "sec-fetch-dest",
            "accept-encoding",
            "accept-language",
            "priority",
        ];
        let order: Vec<&str> = chrome_stable()
            .http2
            .header_order
            .iter()
            .map(String::as_str)
            .collect();
        assert_eq!(order, CAPTURED);
    }

    /// The opaque extensions are measured data: every captured Chrome 157
    /// TCP hello carries each one with exactly the profile's body.
    #[test]
    fn opaque_extensions_match_every_captured_chrome_hello() {
        let opaque = &chrome_stable().tls.opaque_extensions;
        assert_eq!(
            opaque.iter().map(|ext| ext.id).collect::<Vec<_>>(),
            [0x12e0, 0xca34]
        );
        let fixture = concat!(
            include_str!("../fixtures/chrome-157-tcp-clienthellos.hex"),
            include_str!("../fixtures/chrome-157-tcp-clienthellos-sni.hex"),
        );
        let hellos: Vec<Vec<u8>> = fixture
            .lines()
            .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
            .map(|line| decode_hex(line).unwrap())
            .collect();
        assert!(hellos.len() >= 4, "fixture holds several live hellos");
        let mut positions = std::collections::BTreeSet::new();
        for record in &hellos {
            let extensions = record_extensions(record);
            for ext in opaque {
                let at = extensions
                    .iter()
                    .position(|(kind, body)| *kind == ext.id && body == &ext.body)
                    .unwrap_or_else(|| panic!("hello lacks {:#06x} with the profile body", ext.id));
                positions.insert((ext.id, at));
            }
        }
        // Chrome permutes these two like every other extension.
        assert!(positions.len() > opaque.len(), "positions did not vary");
    }

    /// Extensions of one ClientHello record, in wire order.
    fn record_extensions(record: &[u8]) -> Vec<(u16, Vec<u8>)> {
        let body = &record[5 + 4..];
        let mut at = 2 + 32;
        at += 1 + body[at] as usize;
        at += 2 + u16::from_be_bytes([body[at], body[at + 1]]) as usize;
        at += 1 + body[at] as usize;
        let end = at + 2 + u16::from_be_bytes([body[at], body[at + 1]]) as usize;
        at += 2;
        let mut out = Vec::new();
        while at < end {
            let kind = u16::from_be_bytes([body[at], body[at + 1]]);
            let len = u16::from_be_bytes([body[at + 2], body[at + 3]]) as usize;
            out.push((kind, body[at + 4..at + 4 + len].to_vec()));
            at += 4 + len;
        }
        assert_eq!(at, end);
        out
    }

    #[test]
    fn malformed_opaque_extensions_are_rejected() {
        let anchor = "id = \"0x12e0\"\nbody = \"0000\"\n";
        assert_eq!(PROFILE_TEXT.matches(anchor).count(), 1);
        for (replacement, reason) in [
            ("id = \"0x0a0a\"\nbody = \"0000\"\n", "GREASE"),
            (
                "id = \"0x002b\"\nbody = \"0000\"\n",
                "built by the TLS stack",
            ),
            ("id = \"0xca34\"\nbody = \"0000\"\n", "duplicate"),
            ("id = \"12e0\"\nbody = \"0000\"\n", "0xNNNN"),
            ("id = \"0x12e0\"\nbody = \"000\"\n", "not hex"),
            (
                "id = \"0x12e0\"\nbody = \"0000\"\nkind = 1\n",
                "unknown field",
            ),
        ] {
            let text = PROFILE_TEXT.replacen(anchor, replacement, 1);
            let error = ChromeProfile::parse(&text).unwrap_err();
            assert!(error.contains(reason), "{replacement:?}: {error}");
        }
        let long = format!("id = \"0x12e0\"\nbody = \"{}\"\n", "00".repeat(1025));
        assert!(
            ChromeProfile::parse(&PROFILE_TEXT.replacen(anchor, &long, 1))
                .unwrap_err()
                .contains("too long")
        );
    }

    #[test]
    fn oversized_chrome_profile_is_refused_before_parse() {
        let text = "x".repeat(MAX_PROFILE_TEXT + 1);
        let err = ChromeProfile::parse(&text).unwrap_err();
        assert!(err.contains("size"), "{err}");
    }

    #[test]
    fn deeply_nested_chrome_profile_is_refused_before_parse() {
        // toml 0.8.23 accepts this 64-deep inline array. The profile parser
        // must not.
        let text = format!("a = {}0{}", "[".repeat(64), "]".repeat(64));
        assert!(text.len() <= MAX_PROFILE_TEXT);
        let err = ChromeProfile::parse(&text).unwrap_err();
        assert!(err.contains("nesting"), "{err}");
    }

    #[test]
    fn checked_in_chrome_profile_stays_inside_the_parser_bounds() {
        assert!(PROFILE_TEXT.len() <= MAX_PROFILE_TEXT);
        assert!(profile_nesting(PROFILE_TEXT) <= MAX_PROFILE_NESTING);
        assert!(ChromeProfile::parse(PROFILE_TEXT).is_ok());
    }
}

#[cfg(test)]
mod parser_fuzz;
