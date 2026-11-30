//! A relay that cannot answer the Chrome-class outer ClientHello.
//!
//! Chrome, and so the enrolled carriers' Chrome-class outer TLS, offers no
//! Ed25519 server signature (signature scheme 0x0807). A relay whose outer
//! certificate key is Ed25519 therefore cannot complete that handshake: a
//! rustls relay answers the ClientHello with `handshake_failure` before any
//! certificate, and another relay may present the Ed25519 leaf, which the
//! client refuses. Over TCP either is terminal: the relay, not the path, is
//! incompatible, and no other ClientHello is tried. Enrolled QUIC keeps only
//! the second: a close before the peer is authenticated is forgeable on path
//! and is a carrier failure there. The repair is on the relay:
//! an outer leaf with an ECDSA P-256 (or RSA) key. The pinned CA may stay
//! Ed25519, so bundles and device profiles are unchanged.

/// Authenticated ECH rejection from AWS-LC, with the retry list returned
/// after the outer handshake. Display never includes the bytes.
#[derive(Debug)]
pub struct AuthenticatedEchRetry {
    pub retry_configs: Option<Vec<u8>>,
}

impl std::fmt::Display for AuthenticatedEchRetry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("relay rejected encrypted client hello")
    }
}

impl std::error::Error for AuthenticatedEchRetry {}

/// The stable machine-readable code, also the runtime event `relay_error_kind`.
pub const RELAY_OUTER_KEY_NOT_CHROME_COMPATIBLE: &str = "relay_outer_key_not_chrome_compatible";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayOuterKeyNotChromeCompatible {
    /// The relay presented an outer certificate whose key is Ed25519.
    Ed25519Leaf,
    /// The relay refused the Chrome-class ClientHello with `handshake_failure`
    /// before presenting a certificate, as a rustls relay with an Ed25519 key
    /// does. The key type is inferred, not observed.
    HandshakeFailureBeforeCertificate,
}

impl std::fmt::Display for RelayOuterKeyNotChromeCompatible {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let observed = match self {
            Self::Ed25519Leaf => "the relay presented an Ed25519 outer certificate",
            Self::HandshakeFailureBeforeCertificate => {
                "the relay refused the Chrome-class ClientHello with handshake_failure \
                 before any certificate, as a relay with an Ed25519 outer key does"
            }
        };
        write!(
            f,
            "{RELAY_OUTER_KEY_NOT_CHROME_COMPATIBLE}: {observed}; Chrome-class TLS offers \
             no Ed25519 server signature. Issue the relay an ECDSA P-256 outer leaf under \
             the same CA"
        )
    }
}

impl std::error::Error for RelayOuterKeyNotChromeCompatible {}

/// The refusal anywhere in an error's source chain, including inside an
/// `io::Error` payload.
pub fn find(error: &(dyn std::error::Error + 'static)) -> Option<RelayOuterKeyNotChromeCompatible> {
    let mut current = Some(error);
    while let Some(cause) = current {
        if let Some(refusal) = cause.downcast_ref::<RelayOuterKeyNotChromeCompatible>() {
            return Some(*refusal);
        }
        if let Some(refusal) = cause
            .downcast_ref::<std::io::Error>()
            .and_then(|io| io.get_ref())
            .and_then(|inner| inner.downcast_ref::<RelayOuterKeyNotChromeCompatible>())
        {
            return Some(*refusal);
        }
        current = cause.source();
    }
    None
}

/// Whether a DER certificate's SubjectPublicKeyInfo algorithm is id-Ed25519
/// (1.3.101.112). Anything this bounded walker cannot read is `false`; the
/// certificate verifier is what rejects malformed input.
pub fn certificate_key_is_ed25519(der: &[u8]) -> bool {
    fn tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
        let (&tag, rest) = input.split_first()?;
        let (&first, mut rest) = rest.split_first()?;
        let length = if first < 0x80 {
            usize::from(first)
        } else {
            let octets = usize::from(first & 0x7f);
            if octets == 0 || octets > 4 || rest.len() < octets {
                return None;
            }
            let mut length = 0usize;
            for &byte in &rest[..octets] {
                length = (length << 8) | usize::from(byte);
            }
            rest = &rest[octets..];
            length
        };
        (rest.len() >= length).then(|| (tag, &rest[..length], &rest[length..]))
    }
    (|| {
        let (0x30, certificate, _) = tlv(der)? else {
            return None;
        };
        let (0x30, tbs, _) = tlv(certificate)? else {
            return None;
        };
        let mut fields = tbs;
        let (tag, _, rest) = tlv(fields)?;
        if tag == 0xa0 {
            fields = rest; // explicit version
        }
        // serialNumber, signature, issuer, validity, subject
        for _ in 0..5 {
            fields = tlv(fields)?.2;
        }
        let (0x30, spki, _) = tlv(fields)? else {
            return None;
        };
        let (0x30, algorithm, _) = tlv(spki)? else {
            return None;
        };
        let (0x06, oid, _) = tlv(algorithm)? else {
            return None;
        };
        Some(oid == [0x2b, 0x65, 0x70])
    })()
    .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusal_names_its_code_and_the_repair_and_is_found_through_io() {
        for refusal in [
            RelayOuterKeyNotChromeCompatible::Ed25519Leaf,
            RelayOuterKeyNotChromeCompatible::HandshakeFailureBeforeCertificate,
        ] {
            let text = refusal.to_string();
            assert!(text.starts_with(RELAY_OUTER_KEY_NOT_CHROME_COMPATIBLE));
            assert!(text.contains("ECDSA P-256"));
            let io = std::io::Error::new(std::io::ErrorKind::InvalidData, refusal);
            assert_eq!(find(&io), Some(refusal));
        }
        let other = std::io::Error::new(std::io::ErrorKind::InvalidData, "other");
        assert_eq!(find(&other), None);
    }

    #[test]
    fn ed25519_leaf_keys_are_recognized_and_others_are_not() {
        let names = vec!["relay.test".to_string()];
        let ed25519 = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let ecdsa = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = ca.self_signed(&ca_key).unwrap();
        let ed_leaf = rcgen::CertificateParams::new(names.clone())
            .unwrap()
            .signed_by(&ed25519, &ca, &ca_key)
            .unwrap();
        let ecdsa_leaf = rcgen::CertificateParams::new(names)
            .unwrap()
            .signed_by(&ecdsa, &ca, &ca_key)
            .unwrap();
        assert!(certificate_key_is_ed25519(ed_leaf.der()));
        assert!(certificate_key_is_ed25519(ca.der()));
        // An Ed25519 signature on an ECDSA key is not an Ed25519 key.
        assert!(!certificate_key_is_ed25519(ecdsa_leaf.der()));
        for malformed in [&[][..], &[0x30, 0x81], &ecdsa_leaf.der()[..40]] {
            assert!(!certificate_key_is_ed25519(malformed));
        }
    }
}
