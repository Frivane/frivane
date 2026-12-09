//! TOML parsing and field validation of a Chrome profile.

use serde::Deserialize;

use aegis_browser_profile::{cipher_id, decode_hex, group_id, parse_sigalgs, preface};

use super::*;

/// A measured Chrome profile is a small checked-in document. Anything larger
/// is refused before the TOML parser allocates it.
pub const MAX_PROFILE_TEXT: usize = 64 * 1024;
pub(crate) const MAX_PROFILE_NESTING: usize = 8;

/// Nesting of tables and arrays outside comments and quoted strings.
/// The checked-in profile stays at depth 1. toml 0.8 still builds a
/// 64-deep inline array, so the bound is applied before `toml::from_str`.
pub(crate) fn profile_nesting(text: &str) -> usize {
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

    pub fn parse_with_fixture(text: &str, preface_hex: &str) -> Result<Self, String> {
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
        // Clippy 1.97.1 ICEs while evaluating this named static slice in a
        // binary comparison. PartialEq keeps the same byte equality.
        if text.eq(PROFILE_TEXT) {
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

pub(crate) fn validate_user_agent(raw: RawUserAgent) -> Result<UserAgent, String> {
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

pub(crate) fn validate_tls(raw: RawTls) -> Result<TlsProfile, String> {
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
pub(crate) const NATIVE_EXTENSIONS: &[u16] = &[
    0, 5, 10, 11, 13, 14, 16, 18, 21, 23, 27, 28, 34, 35, 41, 42, 43, 44, 45, 47, 50, 51, 57,
    13172, 17513, 17613, 30032, 0xfd00, 0xfe0d, 0xff01, 0xffa5,
];
pub(crate) const MAX_OPAQUE_EXTENSIONS: usize = 4;
pub(crate) const MAX_OPAQUE_EXTENSION_BODY: usize = 1024;

pub(crate) fn parse_opaque_extensions(
    raw: &[RawOpaqueExtension],
) -> Result<Vec<OpaqueExtension>, String> {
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

pub(crate) fn validate_quic(raw: RawQuic) -> Result<QuicProfile, String> {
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

pub(crate) fn validate_transport_recipe(transport: &QuicTransport) -> Result<(), String> {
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

pub(crate) fn validate_http2(raw: RawHttp2) -> Result<Http2Profile, String> {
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

pub(crate) fn require_nonempty(label: &str, values: &[String]) -> Result<Vec<String>, String> {
    if values.is_empty() || values.iter().any(String::is_empty) {
        return Err(format!("{label} is empty"));
    }
    Ok(values.to_vec())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawProfile {
    pub(crate) schema: u32,
    pub(crate) measured_chrome: String,
    pub(crate) measured_on: String,
    pub(crate) user_agent: RawUserAgent,
    pub(crate) tls: RawTls,
    pub(crate) quic: RawQuic,
    pub(crate) http2: RawHttp2,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawUserAgent {
    pub(crate) major: u32,
    pub(crate) windows: String,
    pub(crate) macos: String,
    pub(crate) linux: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawTls {
    pub(crate) grease: bool,
    pub(crate) permute_extensions: bool,
    pub(crate) ech_grease: bool,
    pub(crate) ocsp_stapling: bool,
    pub(crate) signed_cert_timestamps: bool,
    pub(crate) alps_new_codepoint: bool,
    pub(crate) tls13_ciphers: Vec<String>,
    pub(crate) tls12_ciphers: Vec<String>,
    pub(crate) groups: Vec<String>,
    pub(crate) signature_algorithms: Vec<String>,
    pub(crate) cert_compression: Vec<String>,
    pub(crate) alpn_http11: Vec<String>,
    pub(crate) alpn_h2: Vec<String>,
    pub(crate) alpn_h2_http11: Vec<String>,
    #[serde(default)]
    pub(crate) opaque_extensions: Vec<RawOpaqueExtension>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawOpaqueExtension {
    pub(crate) id: String,
    pub(crate) body: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawQuic {
    pub(crate) grease: bool,
    pub(crate) permute_extensions: bool,
    pub(crate) ech_grease: bool,
    pub(crate) ocsp_stapling: bool,
    pub(crate) signed_cert_timestamps: bool,
    pub(crate) alps_new_codepoint: bool,
    pub(crate) tls13_ciphers: Vec<String>,
    pub(crate) groups: Vec<String>,
    pub(crate) signature_algorithms: Vec<String>,
    pub(crate) cert_compression: Vec<String>,
    pub(crate) alpn: Vec<String>,
    #[serde(default)]
    pub(crate) transport: QuicTransport,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawHttp2 {
    pub(crate) connection_window_increment: u32,
    pub(crate) pseudo_header_order: Vec<String>,
    pub(crate) header_order: Vec<String>,
    #[serde(default)]
    pub(crate) headers_priority: Option<HeadersPriority>,
    pub(crate) settings: Vec<RawSetting>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawSetting {
    pub(crate) id: u16,
    pub(crate) value: u32,
}
