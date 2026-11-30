//! t33 — только структурный synthetic macOS reference, не grant сети.
//! Digest пары reference/provenance обязателен; прежний review привязан к rev1.
use crate::{Error, Result};
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReferenceScope {
    StructuralSyntheticMacOs,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnrollmentAuthorization {
    Pending,
    CoordinatorHandoffAfterConditionalReview,
    IndependentFixClosure,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReferenceBinding {
    pub reference_sha256: &'static str,
    pub provenance_sha256: &'static str,
    pub sha256sums_sha256: &'static str,
    pub parent_review_sha256: &'static str,
    pub enrollment_authorization_sha256: Option<&'static str>,
    pub authorization: EnrollmentAuthorization,
    pub scope: ReferenceScope,
    pub reviewed_runs: &'static [&'static str],
}

pub const PENDING_T33: ReferenceBinding = ReferenceBinding {
    reference_sha256: "e51afcfbd68b0e089b2f68a68f11e5f06604f80eceab98b0b28123d7e4a37efd",
    provenance_sha256: "ef6c62667ebf5213c7f1577c4c51d22ab4087bf62d83ea9803f9fd074531bcae",
    sha256sums_sha256: "2603bb0f683bd4484129aa34207b0dc759253234a5b1a9ccc35fa9152811484b",
    parent_review_sha256: "b135d630d473b6660e592590c6e31e2cbde0658a1a2a7b796134dff33b8ef05f",
    enrollment_authorization_sha256: None,
    authorization: EnrollmentAuthorization::Pending,
    scope: ReferenceScope::StructuralSyntheticMacOs,
    reviewed_runs: &["r1", "r2", "r4"],
};

/// Координатор явно разрешил rev2 после опубликованных fixes (task §§45–53).
/// Это НЕ вымышленное повторное independent review; его исходный digest выше.
pub const ACCEPTED_T33_R2: ReferenceBinding = ReferenceBinding {
    enrollment_authorization_sha256: Some(
        "abb18454207dcddd278510eb89fd667206777949fef4c42d04250acdf036894c",
    ),
    authorization: EnrollmentAuthorization::CoordinatorHandoffAfterConditionalReview,
    ..PENDING_T33
};

/// Пополняется только reviewed source-порцией, не runtime JSON.
/// Даже запись здесь не может открыть with_admitted_reference/network caller.
pub const ACCEPTED_REFERENCES: &[ReferenceBinding] = &[ACCEPTED_T33_R2];

pub fn structural_reference(
    reference: &[u8],
    provenance: &[u8],
    sums: &[u8],
    authorization: &[u8],
) -> Result<&'static ReferenceBinding> {
    if reference.is_empty()
        || reference.len() > 2 * 1024 * 1024
        || provenance.is_empty()
        || provenance.len() > 128 * 1024
        || sums.is_empty()
        || sums.len() > 128 * 1024
        || authorization.is_empty()
        || authorization.len() > 128 * 1024
    {
        return Err(Error::Configuration);
    }
    let reference = format!("{:x}", Sha256::digest(reference));
    let provenance = format!("{:x}", Sha256::digest(provenance));
    let sums = format!("{:x}", Sha256::digest(sums));
    let authorization = format!("{:x}", Sha256::digest(authorization));
    binding_for_digests(&reference, &provenance, &sums, &authorization)
}

fn binding_for_digests(
    reference: &str,
    provenance: &str,
    sums: &str,
    authorization: &str,
) -> Result<&'static ReferenceBinding> {
    ACCEPTED_REFERENCES
        .iter()
        .find(|entry| {
            entry.reference_sha256 == reference
                && entry.provenance_sha256 == provenance
                && entry.sha256sums_sha256 == sums
                && authorization_matches(entry, authorization)
        })
        .ok_or(Error::Configuration)
}

fn authorization_matches(entry: &ReferenceBinding, digest: &str) -> bool {
    entry.authorization != EnrollmentAuthorization::Pending
        && entry
            .enrollment_authorization_sha256
            .is_some_and(|expected| {
                expected == digest
                    && expected.len() == 64
                    && expected
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    && expected.bytes().any(|b| b != b'0')
            })
}

/// Пять negotiated extensions сравниваются как set (ID+URI), не line order.
pub const ANSWER_EXTENSIONS: &[(u8, &str)] = &[
    (
        4,
        "http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01",
    ),
    (9, "urn:ietf:params:rtp-hdrext:sdes:mid"),
    (10, "urn:ietf:params:rtp-hdrext:sdes:rtp-stream-id"),
    (11, "urn:ietf:params:rtp-hdrext:sdes:repaired-rtp-stream-id"),
    (
        13,
        "https://aomediacodec.github.io/av1-rtp-spec/#dependency-descriptor-rtp-header-extension",
    ),
];

pub fn validate_answer_extensions(actual: &[(u8, &str)]) -> Result<()> {
    if actual.len() != ANSWER_EXTENSIONS.len()
        || ANSWER_EXTENSIONS
            .iter()
            .any(|expected| actual.iter().filter(|row| *row == expected).count() != 1)
    {
        return Err(Error::Configuration);
    }
    Ok(())
}

/// Конкретный macOS answer set, не capability advertisement кодеков AEGIS.
pub const MACOS_ANSWER_PAYLOADS: &[u8] =
    &[96, 108, 114, 45, 98, 118, 49, 115, 109, 97, 50, 119, 99, 46];

pub fn validate_answer_payloads(actual: &[u8]) -> Result<()> {
    if actual.len() != MACOS_ANSWER_PAYLOADS.len() {
        return Err(Error::Configuration);
    }
    let mut sorted = actual.to_vec();
    sorted.sort_unstable();
    let mut expected = MACOS_ANSWER_PAYLOADS.to_vec();
    expected.sort_unstable();
    if sorted != expected {
        return Err(Error::Configuration);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_pair_or_self_declared_accept_never_enrolls() {
        assert!(structural_reference(
            b"ACCEPT",
            b"qualified=true",
            b"sha256sums",
            b"self-declared"
        )
        .is_err());
        assert!(structural_reference(b"", b"provenance", b"sums", b"closure").is_err());
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/d6-t33-structural-r2.json"))
                .unwrap();
        assert_eq!(fixture["reference_sha256"], PENDING_T33.reference_sha256);
        assert_eq!(fixture["provenance_sha256"], PENDING_T33.provenance_sha256);
        assert_eq!(fixture["sha256sums_sha256"], PENDING_T33.sha256sums_sha256);
        assert_eq!(PENDING_T33.scope, ReferenceScope::StructuralSyntheticMacOs);
        let mut constructed = false;
        assert!(crate::sfu_simulcast::with_admitted_reference(
            None,
            Some(PENDING_T33.reference_sha256),
            || constructed = true
        )
        .is_err());
        assert!(!constructed);
    }

    #[test]
    fn pending_record_cannot_be_enrolled_by_merely_copying_it_into_a_roster() {
        let digest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        assert!(!authorization_matches(&PENDING_T33, digest));
        let synthetic_source_entry = ReferenceBinding {
            enrollment_authorization_sha256: Some(digest),
            authorization: EnrollmentAuthorization::IndependentFixClosure,
            ..PENDING_T33
        };
        assert!(authorization_matches(&synthetic_source_entry, digest));
        assert!(!authorization_matches(
            &synthetic_source_entry,
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        ));
        assert!(ACCEPTED_REFERENCES
            .iter()
            .all(|row| row.enrollment_authorization_sha256.is_some()));
    }

    #[test]
    fn corrected_pair_is_accepted_only_as_structural_data_with_coordinator_authorization() {
        let row = ACCEPTED_T33_R2;
        let auth = row.enrollment_authorization_sha256.unwrap();
        assert_eq!(
            binding_for_digests(
                row.reference_sha256,
                row.provenance_sha256,
                row.sha256sums_sha256,
                auth
            )
            .unwrap()
            .scope,
            ReferenceScope::StructuralSyntheticMacOs
        );
        assert_eq!(row.reviewed_runs, ["r1", "r2", "r4"]);
        assert!(binding_for_digests(
            row.reference_sha256,
            "343a0760dcdab69412c51420011f43e65c8416a422bde30708a5d269178e298b",
            row.sha256sums_sha256,
            auth
        )
        .is_err());
        assert!(binding_for_digests(
            row.reference_sha256,
            row.provenance_sha256,
            row.sha256sums_sha256,
            "self-declared"
        )
        .is_err());
    }

    #[test]
    fn answer_extmap_order_is_not_a_fingerprint_but_duplicates_and_vla_refuse() {
        let mut changed = ANSWER_EXTENSIONS.to_vec();
        changed.reverse();
        validate_answer_extensions(&changed).unwrap();
        changed[0] = ANSWER_EXTENSIONS[0];
        assert!(validate_answer_extensions(&changed).is_err());
        let mut pts = MACOS_ANSWER_PAYLOADS.to_vec();
        pts.reverse();
        validate_answer_payloads(&pts).unwrap();
        pts[0] = 96;
        assert!(validate_answer_payloads(&pts).is_err());
        changed = ANSWER_EXTENSIONS.to_vec();
        changed.push((
            14,
            "http://www.webrtc.org/experiments/rtp-hdrext/video-layers-allocation00",
        ));
        assert!(validate_answer_extensions(&changed).is_err());
    }
}
