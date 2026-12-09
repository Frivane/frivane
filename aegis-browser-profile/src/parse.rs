//! Schema 2 parser shared by every family (step E2): TOML keys are the
//! `BrowserProfile` field names, enums are snake_case strings or one-key
//! tables, unknown keys are errors. This checks what is family-neutral (code
//! points, version form, internal consistency); stack limits stay in
//! `limits` and family rules in each family's `FamilyRules::validate`.
//! Chrome 157 stays schema 1 and is parsed by `aegis-family-chromium`.

use serde::{Deserialize, Deserializer};

use crate::codepoints::{decode_hex, family_cipher_id, group_id, KNOWN_SIGNATURE_ALGORITHMS};
use crate::family::{Family, ProfileError};
use crate::schema::{
    BrowserProfile, CipherSupport, EchGreasePlan, EchLen, ExtSlot, ExtensionOrder, TlsHello,
    TpOrder,
};

/// Same bound as the Chrome schema 1 parser.
pub const MAX_PROFILE_TEXT: usize = 64 * 1024;
/// The AWS-LC family setters take 1..=32 entries.
const MAX_LIST: usize = 32;

fn err(message: impl Into<String>) -> ProfileError {
    ProfileError(message.into())
}

/// Parses and checks one schema 2 entry from its exact TOML bytes.
pub fn parse_profile(text: &str) -> Result<BrowserProfile, ProfileError> {
    if text.len() > MAX_PROFILE_TEXT {
        return Err(err("browser profile is larger than 64 KiB"));
    }
    let profile: BrowserProfile =
        toml::from_str(text).map_err(|e| err(format!("browser profile TOML: {e}")))?;
    check_profile(&profile)?;
    Ok(profile)
}

fn check_profile(p: &BrowserProfile) -> Result<(), ProfileError> {
    if p.schema != 2 {
        return Err(err("parse_profile reads schema 2 only"));
    }
    check_version(p.family, &p.version)?;
    check_date(&p.measured_on)?;
    if has_repeat(&p.not_captured) || p.not_captured.iter().any(String::is_empty) {
        return Err(err("not_captured has an empty or repeated name"));
    }
    match (&p.engine_version, p.engine_version_source) {
        (None, None) => {}
        (Some(engine), Some(_)) if matches!(p.family, Family::Edge | Family::Opera) => {
            check_version(Family::Chrome, engine)?;
        }
        _ => {
            return Err(err(
                "engine_version needs engine_version_source and only Edge or Opera has one",
            ))
        }
    }
    check_identity(p)?;
    check_hello(p, &p.tls.hello, false)?;
    check_hello(p, &p.quic.hello, true)?;
    check_quic(p)?;
    check_http2(p)
}

/// Canonical decimal: Chromium families exactly 4 parts, Firefox and Safari
/// 2 or 3, no leading zeros.
fn check_version(family: Family, version: &str) -> Result<(), ProfileError> {
    let parts: Vec<&str> = version.split('.').collect();
    let count_ok = match family {
        Family::Chrome | Family::Edge | Family::Opera => parts.len() == 4,
        Family::Firefox | Family::Safari => (2..=3).contains(&parts.len()),
    };
    let canonical = parts.iter().all(|part| {
        !part.is_empty()
            && part.bytes().all(|b| b.is_ascii_digit())
            && (part.len() == 1 || !part.starts_with('0'))
    });
    if count_ok && canonical {
        Ok(())
    } else {
        Err(err(format!(
            "version {version} is not canonical for {family:?}"
        )))
    }
}

fn check_date(date: &str) -> Result<(), ProfileError> {
    let b = date.as_bytes();
    let shape = b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit());
    if shape {
        Ok(())
    } else {
        Err(err("measured_on must be YYYY-MM-DD"))
    }
}

fn has_repeat<T: PartialEq>(items: &[T]) -> bool {
    items
        .iter()
        .enumerate()
        .any(|(index, item)| items[..index].contains(item))
}

fn check_identity(p: &BrowserProfile) -> Result<(), ProfileError> {
    let agents = &p.identity.user_agents;
    for (index, ua) in agents.iter().enumerate() {
        if ua.value.trim().is_empty() {
            return Err(err("empty user agent"));
        }
        if agents[..index]
            .iter()
            .any(|seen| seen.os == ua.os && seen.form == ua.form)
        {
            return Err(err("two user agents for one OS and window form"));
        }
    }
    if p.identity.brands.iter().any(|b| b.name.is_empty()) {
        return Err(err("sec-ch-ua brand without a name"));
    }
    Ok(())
}

fn check_hello(p: &BrowserProfile, h: &TlsHello, quic: bool) -> Result<(), ProfileError> {
    let side = if quic { "quic.hello" } else { "tls.hello" };
    let fail = |what: &str| err(format!("{side}: {what}"));
    if h.tls13_ciphers.is_empty() || has_repeat(&h.tls13_ciphers) {
        return Err(fail("tls13_ciphers empty or repeated"));
    }
    for name in &h.tls13_ciphers {
        let (id, _) = family_cipher_id(name).map_err(|e| fail(&e))?;
        if id >> 8 != 0x13 {
            return Err(fail("a TLS 1.2 suite in tls13_ciphers"));
        }
    }
    if quic && !h.tls12_ciphers.is_empty() {
        return Err(fail("QUIC carries no TLS 1.2 suites"));
    }
    let names: Vec<&String> = h.tls12_ciphers.iter().map(|c| &c.name).collect();
    if has_repeat(&names) {
        return Err(fail("repeated tls12 cipher"));
    }
    for entry in &h.tls12_ciphers {
        let (id, advertise_only) = family_cipher_id(&entry.name).map_err(|e| fail(&e))?;
        if id >> 8 == 0x13 {
            return Err(fail("a TLS 1.3 suite in tls12_ciphers"));
        }
        if advertise_only && entry.support != CipherSupport::AdvertiseOnly {
            return Err(fail("3DES suites are advertise_only"));
        }
    }
    check_groups(h, &fail)?;
    if h.x25519_shared_with_hybrid.is_none() && !p.is_not_captured("x25519_shared_with_hybrid") {
        return Err(fail(
            "x25519_shared_with_hybrid missing without not_captured",
        ));
    }
    check_sigalgs(&h.signature_algorithms, false).map_err(|e| fail(&e))?;
    if let Some(wire) = &h.signature_algorithms_wire {
        check_sigalgs(wire, true).map_err(|e| fail(&e))?;
    }
    if !h.delegated_credentials.is_empty() {
        check_sigalgs(&h.delegated_credentials, false).map_err(|e| fail(&e))?;
    }
    if h.grease.extensions != 0 && h.grease.extensions != 2 {
        return Err(fail("grease.extensions is 0 or 2"));
    }
    check_extension_order(&h.extension_order).map_err(|e| fail(&e))?;
    check_ech(&h.ech_grease).map_err(|e| fail(&e))?;
    if h.alpn.is_empty() || has_repeat(&h.alpn) {
        return Err(fail("alpn empty or repeated"));
    }
    if has_repeat(&h.cert_compression) {
        return Err(fail("repeated cert_compression"));
    }
    let ids: Vec<u16> = h.opaque_extensions.iter().map(|e| e.id).collect();
    if has_repeat(&ids) {
        return Err(fail("repeated opaque extension"));
    }
    if h.record_size_limit
        .is_some_and(|limit| !(64..=16385).contains(&limit))
    {
        return Err(fail("record_size_limit outside 64..=16385"));
    }
    Ok(())
}

fn check_groups(h: &TlsHello, fail: &dyn Fn(&str) -> ProfileError) -> Result<(), ProfileError> {
    if h.groups.is_empty() || has_repeat(&h.groups) {
        return Err(fail("groups empty or repeated"));
    }
    for name in h.groups.iter().chain(&h.advertise_only_groups) {
        group_id(name).map_err(|e| fail(&e))?;
    }
    if h.key_shares.is_empty() || h.key_shares.len() > 3 || has_repeat(&h.key_shares) {
        return Err(fail("key_shares must name 1 to 3 distinct groups"));
    }
    if h.key_shares.iter().any(|share| !h.groups.contains(share)) {
        return Err(fail("a key share outside supported_groups"));
    }
    Ok(())
}

fn check_sigalgs(list: &[u16], repeats: bool) -> Result<(), String> {
    if list.is_empty() || list.len() > MAX_LIST {
        return Err("signature list must have 1 to 32 entries".into());
    }
    if !repeats && has_repeat(list) {
        return Err("repeated signature algorithm".into());
    }
    match list
        .iter()
        .find(|id| !KNOWN_SIGNATURE_ALGORITHMS.contains(id))
    {
        Some(id) => Err(format!("unknown signature algorithm 0x{id:04x}")),
        None => Ok(()),
    }
}

fn check_extension_order(order: &ExtensionOrder) -> Result<(), String> {
    match order {
        ExtensionOrder::StackDefault | ExtensionOrder::Permute => Ok(()),
        ExtensionOrder::Fixed(slots) => {
            let ids: Vec<u16> = slots
                .iter()
                .filter_map(|slot| match slot {
                    ExtSlot::Id(id) => Some(*id),
                    ExtSlot::Grease => None,
                })
                .collect();
            if ids.is_empty() || ids.len() > MAX_LIST || has_repeat(&ids) {
                return Err("fixed extension order needs 1 to 32 distinct types".into());
            }
            Ok(())
        }
        ExtensionOrder::PermuteWithFixedTail(tail) => {
            if tail.is_empty() || tail.len() > MAX_LIST || has_repeat(tail) {
                return Err("fixed tail needs 1 to 32 distinct types".into());
            }
            Ok(())
        }
    }
}

fn check_ech(ech: &EchGreasePlan) -> Result<(), String> {
    let EchGreasePlan::Explicit { payload_len, .. } = ech else {
        return Ok(());
    };
    let lengths: Vec<u16> = match payload_len {
        EchLen::OneOf(list) => list.clone(),
        EchLen::Fixed(len) => vec![*len],
        EchLen::BySni {
            with_sni,
            without_sni,
        } => vec![*with_sni, *without_sni],
    };
    if lengths.is_empty() || lengths.contains(&0) {
        return Err("ECH GREASE payload length must be positive".into());
    }
    Ok(())
}

fn check_quic(p: &BrowserProfile) -> Result<(), ProfileError> {
    let tp = &p.quic.transport;
    let mut ids: Vec<u64> = tp.extra.iter().map(|(id, _)| *id).collect();
    ids.extend(tp.extra_tail.iter().map(|(id, _)| *id));
    if has_repeat(&ids) {
        return Err(err("quic.transport: repeated extra parameter"));
    }
    if let TpOrder::RotateAmong { ids, starts } = &tp.order {
        if ids.is_empty() || has_repeat(ids) {
            return Err(err("quic.transport: rotate_among needs distinct ids"));
        }
        if starts.is_empty() || starts.iter().any(|start| usize::from(*start) >= ids.len()) {
            return Err(err("quic.transport: rotation start outside the cycle"));
        }
    }
    if let Some(version) = &tp.version_information {
        if version.available.is_empty() || has_repeat(&version.available) {
            return Err(err("quic.transport: version_information.available"));
        }
    }
    if p.quic.initial.datagram_size < 1200 {
        return Err(err("quic.initial: datagram_size below 1200"));
    }
    Ok(())
}

fn check_http2(p: &BrowserProfile) -> Result<(), ProfileError> {
    let h = &p.http2;
    if has_repeat(&h.pseudo_header_order) {
        return Err(err("http2: pseudo_header_order repeats a field"));
    }
    let settings: Vec<u16> = h.settings.iter().map(|(id, _)| *id).collect();
    if has_repeat(&settings) {
        return Err(err("http2: repeated SETTINGS id"));
    }
    if h.first_stream_id.is_multiple_of(2) {
        return Err(err("http2: client streams are odd"));
    }
    let kinds: Vec<_> = h.requests.iter().map(|shape| shape.kind).collect();
    if has_repeat(&kinds) {
        return Err(err("http2: one shape per request kind"));
    }
    if h.requests.iter().any(|shape| shape.header_order.is_empty()) {
        return Err(err("http2: request shape without a header order"));
    }
    Ok(())
}

/// Serde helper: a lower-case hex string as bytes.
pub(crate) fn hex_body<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
    let text = String::deserialize(d)?;
    if text.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(serde::de::Error::custom("hex body must be lower case"));
    }
    decode_hex(&text).map_err(serde::de::Error::custom)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TpEntry {
    id: u64,
    #[serde(deserialize_with = "hex_body")]
    body: Vec<u8>,
}

/// Serde helper: `[{ id, body = "hex" }]` as `(id, bytes)` pairs.
pub(crate) fn tp_entries<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<(u64, Vec<u8>)>, D::Error> {
    Ok(Vec::<TpEntry>::deserialize(d)?
        .into_iter()
        .map(|entry| (entry.id, entry.body))
        .collect())
}
