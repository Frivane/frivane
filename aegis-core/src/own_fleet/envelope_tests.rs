use super::envelope::{issue, prepare, Error as EnvelopeError, MAX_ENVELOPE_BYTES};
use super::tests::{manifest, signed, trust};
use super::{Error, SignedManifest};
use sha2::{Digest, Sha256};

fn armor(bytes: &[u8], expires: u64) -> String {
    let mut text = format!(
        "-----BEGIN DATA PACKAGE-----\nVersion: 1\nExpires: {expires}\nSHA256: {}\n\n",
        hex::encode(Sha256::digest(bytes))
    );
    for chunk in bytes.chunks(32) {
        text.push_str(&hex::encode(chunk));
        text.push('\n');
    }
    text.push_str("-----END DATA PACKAGE-----\n");
    text
}

#[test]
fn envelope_roundtrip_preserves_signed_bytes_and_selects_new_first_server() {
    let bytes = signed(manifest());
    let text = issue(&bytes, &trust(), 100).unwrap();
    assert_eq!(text, armor(&bytes, 200));
    assert!(text.is_ascii());
    for text in [
        text.clone(),
        text.replace('\n', "\r\n"),
        text.trim_end().into(),
    ] {
        let next = prepare(text.as_bytes(), &trust(), 101, None).unwrap();
        assert_eq!(next.document(), bytes);
        assert_eq!(next.fleet().checkpoint().unwrap().revision, 1);
        assert_eq!(next.selected().id, "first");
    }
}

#[test]
fn corruption_truncation_unsupported_version_and_ambiguous_frames_are_rejected() {
    let text = armor(&signed(manifest()), 200);
    let bad_checksum = text.replacen("SHA256: ", &format!("SHA256: {}", "0".repeat(64)), 1);
    assert!(matches!(
        prepare(bad_checksum.as_bytes(), &trust(), 100, None),
        Err(EnvelopeError::Format)
    ));
    let checksum_start = text.find("SHA256: ").unwrap() + 8;
    let mut corrupt = text.clone().into_bytes();
    corrupt[checksum_start] = if corrupt[checksum_start] == b'0' {
        b'1'
    } else {
        b'0'
    };
    assert!(matches!(
        prepare(&corrupt, &trust(), 100, None),
        Err(EnvelopeError::Checksum)
    ));
    for bad in [
        text.replacen("Version: 1", "Version: 2", 1),
        text.replacen("Expires: 200", "Expires: 201", 1),
        text.replacen("Expires: 200", "Expires: 0200", 1),
        text[..text.len() - 12].into(),
        format!("message\n{text}"),
        format!("{text}{text}"),
        text.replacen("\n\n", "\n\n ", 1),
        "x".repeat(MAX_ENVELOPE_BYTES + 1),
    ] {
        assert!(prepare(bad.as_bytes(), &trust(), 100, None).is_err());
    }
}

#[test]
fn checksum_cannot_authorize_signature_expiry_or_revision_changes() {
    let old = trust().verify(&signed(manifest()), 100, None).unwrap();
    let mut body = manifest();
    body.revision = 2;
    body.servers[0].relay = "192.0.2.99:443".parse().unwrap();
    let bytes = signed(body);
    let text = issue(&bytes, &trust(), 110).unwrap();
    let next = prepare(text.as_bytes(), &trust(), 110, old.checkpoint()).unwrap();
    assert_eq!(next.selected().relay.to_string(), "192.0.2.99:443");
    assert!(matches!(
        prepare(
            armor(&signed(manifest()), 200).as_bytes(),
            &trust(),
            111,
            next.fleet().checkpoint()
        ),
        Err(EnvelopeError::Fleet(Error::Rollback))
    ));
    assert!(matches!(
        prepare(text.as_bytes(), &trust(), 200, old.checkpoint()),
        Err(EnvelopeError::Fleet(Error::Time))
    ));
    let mut tampered: SignedManifest = serde_json::from_slice(&bytes).unwrap();
    tampered.manifest.revision = 3;
    let forged = armor(&serde_json::to_vec(&tampered).unwrap(), 200);
    assert!(matches!(
        prepare(forged.as_bytes(), &trust(), 110, old.checkpoint()),
        Err(EnvelopeError::Fleet(Error::Signature))
    ));
    let mut foreign = trust();
    foreign.signing_key = [0; 32];
    assert!(matches!(
        prepare(text.as_bytes(), &foreign, 110, old.checkpoint()),
        Err(EnvelopeError::Fleet(Error::Signature))
    ));
    assert!(issue(&bytes, &trust(), 200).is_err());
}

#[test]
fn expired_old_generation_can_be_replaced_without_relaxing_new_expiry() {
    let old = trust().verify(&signed(manifest()), 100, None).unwrap();
    let mut body = manifest();
    body.revision = 2;
    body.issued_at_unix_secs = 300;
    body.expires_at_unix_secs = 400;
    let text = issue(&signed(body), &trust(), 300).unwrap();
    assert!(prepare(text.as_bytes(), &trust(), 300, old.checkpoint()).is_ok());
    assert!(prepare(text.as_bytes(), &trust(), 299, old.checkpoint()).is_err());
    assert!(prepare(text.as_bytes(), &trust(), 400, old.checkpoint()).is_err());
}

#[test]
fn envelope_uses_neutral_boundaries_and_rejects_the_identifying_old_frame() {
    let bytes = signed(manifest());
    let text = issue(&bytes, &trust(), 100).unwrap();
    assert!(text.starts_with("-----BEGIN DATA PACKAGE-----\n"));
    assert!(text.ends_with("-----END DATA PACKAGE-----\n"));
    let old = armor(&bytes, 200).replace("DATA PACKAGE", "AEGIS FLEET ENVELOPE");
    assert!(matches!(
        prepare(old.as_bytes(), &trust(), 100, None),
        Err(EnvelopeError::Format)
    ));
}
