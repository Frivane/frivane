//! Catalog, identity, selection and attestation tests.

use super::*;
use aegis_family_chromium::chrome::*;
use sha2::{Digest, Sha256};

#[test]
fn embedded_catalog_and_family_share_data_allocations() {
    assert!(std::ptr::eq(EMBEDDED_PROFILES[0].1, PROFILE_TEXT));
    assert!(std::ptr::eq(EMBEDDED_PROFILES[0].3, PREFACE_HEX));
}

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
        h3_receipt_sha256: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        d6_receipt_sha256: Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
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
    assert!(parse_catalog(&[(PROFILE_TEXT, PREFACE_HEX), (PROFILE_TEXT, PREFACE_HEX)]).is_err());
    let same_version = PROFILE_TEXT.replace("grease = true", "grease = false");
    assert!(parse_catalog(&[(PROFILE_TEXT, PREFACE_HEX), (&same_version, PREFACE_HEX)]).is_err());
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
fn legacy_recipe_is_bound_to_exact_signed_chrome_157_text() {
    assert_eq!(
        active_browser_profile_id(),
        "chrome-157.0.8103.38-65346153a95738beffbae2032c42ee63c7c316e8c6df85cf3021a08ed914c9f9"
    );
    let altered = PROFILE_TEXT.replace("initial_max_data = 15728640", "initial_max_data = 8388608");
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
