//! Prospective field evidence, independent attestation and receipt checks
//! for a successor catalog entry. The release build supplies none.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::*;

/// Successor metadata is checked structurally here, but no independent
/// receipt verifier is wired into this release build. Every successor refuses.
#[derive(Clone, Copy)]
pub(crate) struct FutureProfileReleaseEvidence<'a> {
    pub profile_id: &'a str,
    pub not_captured: &'a [&'a str],
    pub h3_receipt_sha256: Option<&'a str>,
    pub d6_receipt_sha256: Option<&'a str>,
}

pub(crate) fn is_sha256(value: Option<&str>) -> bool {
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
pub(crate) struct FieldReceiptBytes<'a> {
    pub(crate) h3: &'a [u8],
    pub(crate) d6: &'a [u8],
}

pub(crate) const MAX_FIELD_RECEIPT_BYTES: usize = 64 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct H3FieldReceipt {
    pub(crate) schema: String,
    pub(crate) profile_id: String,
    pub(crate) source_commit: String,
    pub(crate) browser_executable_sha256: String,
    pub(crate) h2_fixture_sha256: String,
    pub(crate) qualified: bool,
    pub(crate) one_rtt: bool,
    pub(crate) qpack: bool,
    pub(crate) post: bool,
    pub(crate) no_leak: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct D6FieldReceipt {
    pub(crate) schema: String,
    pub(crate) profile_id: String,
    pub(crate) source_commit: String,
    pub(crate) browser_executable_sha256: String,
    pub(crate) h2_fixture_sha256: String,
    pub(crate) qualified: bool,
    pub(crate) dtls: bool,
    pub(crate) ice: bool,
    pub(crate) rtp: bool,
    pub(crate) vp8: bool,
    pub(crate) aead_media: bool,
    pub(crate) no_leak: bool,
}

pub(crate) fn is_lower_commit(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        && value.bytes().any(|byte| byte != b'0')
}

pub(crate) fn parse_bounded_canonical<T>(raw: &[u8]) -> Result<T, String>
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

pub(crate) fn verify_field_receipts(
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

pub(crate) fn is_lower_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(crate) fn attestation_payload(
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

pub(crate) fn verify_independent_attestation(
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
pub(crate) fn parse_catalog_with_field_attestation(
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
