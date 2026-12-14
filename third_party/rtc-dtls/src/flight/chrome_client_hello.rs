//! Chrome 157 DTLS ClientHello.
//!
//! The captured hello (namespace `aegis-cursor2-t33`, Chrome for Testing
//! 157.0.8103.38 against LiveKit 1.13.9) is a DTLS 1.0 record carrying a
//! DTLS 1.2 ClientHello that also offers DTLS 1.3. LiveKit selects DTLS 1.2
//! (`TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`); this stack never completes the
//! hybrid exchange. The X25519MLKEM768 share is still a real ML-KEM-768
//! encapsulation key plus X25519 from AWS-LC: peers such as pion with ML-KEM
//! decode it, and random bytes fail the FIPS 203 modulus check (a non-Chrome
//! tell). Random and the key shares are fresh per handshake; a
//! HelloVerifyRequest resend keeps the same shares, as Chrome does. The fixture
//! comparison blanks random, cookie and key-share public keys.

use super::*;
use crate::cipher_suite::CipherSuiteId;
use crate::compression_methods::default_compression_methods;
use crate::config::HandshakeConfig;
use crate::content::Content;
use crate::curve::named_curve::NamedCurve;
use crate::extension::extension_supported_point_formats::*;
use crate::extension::extension_use_extended_master_secret::ExtensionUseExtendedMasterSecret;
use crate::extension::extension_use_srtp::{ExtensionUseSrtp, SrtpProtectionProfile};
use crate::extension::renegotiation_info::ExtensionRenegotiationInfo;
use crate::extension::*;
use crate::handshake::handshake_message_client_hello::HandshakeMessageClientHello;
use crate::handshake::*;
use crate::record_layer::RecordLayer;
use crate::record_layer::record_layer_header::{PROTOCOL_VERSION1_0, PROTOCOL_VERSION1_2};
use crate::state::State;
use shared::error::{Error, Result};

const CHROME_GROUPS: &[u8] = &[0x00, 0x08, 0x11, 0xec, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18];
const CHROME_VERSIONS: &[u8] = &[0x04, 0xfe, 0xfc, 0xfe, 0xfd];
const CHROME_PSK_MODES: &[u8] = &[0x01, 0x01];
const CHROME_SIGNATURES: &[u8] = &[
    0x00, 0x12, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01, 0x08, 0x06,
    0x06, 0x01, 0x02, 0x01,
];
const HYBRID_GROUP: u16 = 0x11ec;
const X25519_GROUP: u16 = 0x001d;
const MLKEM768_PUBLIC: usize = 1184;
const X25519_PUBLIC: usize = 32;
const HYBRID_SHARE: usize = MLKEM768_PUBLIC + X25519_PUBLIC;

fn chrome_cipher_suites() -> Vec<CipherSuiteId> {
    vec![
        CipherSuiteId::Tls_Aes_128_Gcm_Sha256,
        CipherSuiteId::Tls_Aes_256_Gcm_Sha256,
        CipherSuiteId::Tls_Chacha20_Poly1305_Sha256,
        CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Gcm_Sha256,
        CipherSuiteId::Tls_Ecdhe_Rsa_With_Aes_128_Gcm_Sha256,
        CipherSuiteId::Tls_Ecdhe_Ecdsa_With_ChaCha20_Poly1305_Sha256,
        CipherSuiteId::Tls_Ecdhe_Rsa_With_ChaCha20_Poly1305_Sha256,
        CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Cbc_Sha,
        CipherSuiteId::Tls_Ecdhe_Rsa_With_Aes_128_Cbc_Sha,
        CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_256_Cbc_Sha,
        CipherSuiteId::Tls_Ecdhe_Rsa_With_Aes_256_Cbc_Sha,
        CipherSuiteId::Tls_Rsa_With_Aes_128_Gcm_Sha256,
        CipherSuiteId::Tls_Rsa_With_Aes_128_Cbc_Sha,
        CipherSuiteId::Tls_Rsa_With_Aes_256_Cbc_Sha,
    ]
}

fn opaque(extension_type: u16, data: &[u8]) -> Extension {
    Extension::Opaque {
        extension_type,
        data: data.to_vec(),
    }
}

/// Key share extension body: X25519MLKEM768 (ML-KEM-768 encapsulation key,
/// then X25519) and a separate X25519 share. The hybrid share comes whole from
/// AWS-LC through rustls; only its public part leaves this function, because
/// this stack negotiates DTLS 1.2 and never decapsulates.
fn chrome_key_share(cfg: &HandshakeConfig) -> Result<Vec<u8>> {
    let hybrid = rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768
        .start()
        .map_err(|error| Error::Crypto(error.to_string()))?;
    let hybrid_share = hybrid.pub_key();
    let x25519 = NamedCurve::X25519.generate_keypair_with_crypto(cfg.provider().crypto())?;
    if hybrid_share.len() != HYBRID_SHARE || x25519.public_key.len() != X25519_PUBLIC {
        return Err(Error::ErrInvalidNamedCurve);
    }
    let mut body = Vec::with_capacity(2 + 4 + HYBRID_SHARE + 4 + X25519_PUBLIC);
    let shares_len = (4 + HYBRID_SHARE + 4 + X25519_PUBLIC) as u16;
    body.extend_from_slice(&shares_len.to_be_bytes());
    body.extend_from_slice(&HYBRID_GROUP.to_be_bytes());
    body.extend_from_slice(&(HYBRID_SHARE as u16).to_be_bytes());
    body.extend_from_slice(hybrid_share);
    body.extend_from_slice(&X25519_GROUP.to_be_bytes());
    body.extend_from_slice(&(X25519_PUBLIC as u16).to_be_bytes());
    body.extend_from_slice(&x25519.public_key);
    Ok(body)
}

/// Uses the handshake's key shares when flight 1 has made them; otherwise
/// (tests that build a lone hello) fresh ones.
pub(crate) fn chrome_client_hello(
    state: &State,
    cfg: &HandshakeConfig,
) -> Result<HandshakeMessageClientHello> {
    let fresh;
    let key_share = match state.chrome_key_share.as_deref() {
        Some(share) => share,
        None => {
            fresh = chrome_key_share(cfg)?;
            fresh.as_slice()
        }
    };
    Ok(HandshakeMessageClientHello {
        version: PROTOCOL_VERSION1_2,
        random: state.local_random.clone(),
        cookie: state.cookie.clone(),
        cipher_suites: chrome_cipher_suites(),
        compression_methods: default_compression_methods(),
        extensions: vec![
            opaque(0x000a, CHROME_GROUPS),
            Extension::SupportedPointFormats(ExtensionSupportedPointFormats {
                point_formats: vec![ELLIPTIC_CURVE_POINT_FORMAT_UNCOMPRESSED],
            }),
            Extension::RenegotiationInfo(ExtensionRenegotiationInfo {
                renegotiated_connection: 0,
            }),
            Extension::UseSrtp(ExtensionUseSrtp {
                protection_profiles: vec![
                    SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_80,
                    SrtpProtectionProfile::Srtp_Aead_Aes_256_Gcm,
                    SrtpProtectionProfile::Srtp_Aead_Aes_128_Gcm,
                ],
            }),
            opaque(0x002b, CHROME_VERSIONS),
            opaque(0x002d, CHROME_PSK_MODES),
            opaque(0x000d, CHROME_SIGNATURES),
            opaque(0x0033, key_share),
            Extension::UseExtendedMasterSecret(ExtensionUseExtendedMasterSecret {
                supported: true,
            }),
        ],
    })
}

/// Flight 1 clears `chrome_key_share`, so a new handshake gets new shares; the
/// flight 3 resend after a HelloVerifyRequest reuses them.
pub(crate) fn chrome_client_hello_packet(
    state: &mut State,
    cfg: &HandshakeConfig,
) -> Result<Packet> {
    if state.chrome_key_share.is_none() {
        state.chrome_key_share = Some(chrome_key_share(cfg)?);
    }
    Ok(Packet {
        record: RecordLayer::new(
            PROTOCOL_VERSION1_0,
            0,
            Content::Handshake(Handshake::new(HandshakeMessage::ClientHello(
                chrome_client_hello(state, cfg)?,
            ))),
        ),
        should_encrypt: false,
        reset_local_sequence_number: false,
    })
}

/// Pick the first offered group this stack can do ECDHE with.
pub(crate) fn apply_supported_groups(data: &[u8], local: &[NamedCurve], state: &mut State) -> bool {
    if data.len() < 2 {
        return false;
    }
    let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    if !list_len.is_multiple_of(2) || data.len() < 2 + list_len {
        return false;
    }
    let mut index = 2;
    while index + 2 <= 2 + list_len {
        let curve = NamedCurve::from(u16::from_be_bytes([data[index], data[index + 1]]));
        if curve != NamedCurve::Unsupported && local.contains(&curve) {
            state.named_curve = curve;
            return true;
        }
        index += 2;
    }
    false
}

/// Blank random, cookie and key-share public keys. Lengths and group ids stay.
pub(crate) fn normalize_chrome_client_hello(body: &[u8]) -> Result<Vec<u8>> {
    if body.len() < 35 {
        return Err(Error::ErrBufferTooSmall);
    }
    let mut out = body.to_vec();
    out[2..34].fill(0);
    let session_len = out[34] as usize;
    let cookie_at = 35 + session_len;
    if cookie_at >= out.len() {
        return Err(Error::ErrBufferTooSmall);
    }
    let cookie_len = out[cookie_at] as usize;
    let cookie_body = cookie_at + 1;
    if cookie_body + cookie_len > out.len() {
        return Err(Error::ErrBufferTooSmall);
    }
    out[cookie_body..cookie_body + cookie_len].fill(0);
    let mut pos = cookie_body + cookie_len;
    if pos + 2 > out.len() {
        return Err(Error::ErrBufferTooSmall);
    }
    let suite_len = u16::from_be_bytes([out[pos], out[pos + 1]]) as usize;
    pos += 2 + suite_len;
    if pos >= out.len() {
        return Err(Error::ErrBufferTooSmall);
    }
    let comp_len = out[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > out.len() {
        return Err(Error::ErrBufferTooSmall);
    }
    let ext_len = u16::from_be_bytes([out[pos], out[pos + 1]]) as usize;
    let ext_end = pos + 2 + ext_len;
    if ext_end != out.len() {
        return Err(Error::ErrBufferTooSmall);
    }
    pos += 2;
    while pos + 4 <= ext_end {
        let extension_type = u16::from_be_bytes([out[pos], out[pos + 1]]);
        let extension_len = u16::from_be_bytes([out[pos + 2], out[pos + 3]]) as usize;
        let data = pos + 4;
        if data + extension_len > ext_end {
            return Err(Error::ErrBufferTooSmall);
        }
        if extension_type == 0x0033 {
            blank_key_share(&mut out[data..data + extension_len])?;
        }
        pos = data + extension_len;
    }
    Ok(out)
}

fn blank_key_share(data: &mut [u8]) -> Result<()> {
    if data.len() < 2 {
        return Err(Error::ErrBufferTooSmall);
    }
    let shares = u16::from_be_bytes([data[0], data[1]]) as usize;
    if data.len() != 2 + shares {
        return Err(Error::ErrBufferTooSmall);
    }
    let mut cursor = 2;
    while cursor + 4 <= 2 + shares {
        let key_len = u16::from_be_bytes([data[cursor + 2], data[cursor + 3]]) as usize;
        let key = cursor + 4;
        if key + key_len > 2 + shares {
            return Err(Error::ErrBufferTooSmall);
        }
        data[key..key + key_len].fill(0);
        cursor = key + key_len;
    }
    if cursor != 2 + shares {
        return Err(Error::ErrBufferTooSmall);
    }
    Ok(())
}

#[cfg(test)]
mod test {
    use super::super::Flight;
    use super::super::flight1::Flight1;
    use super::super::flight3::Flight3;
    use super::*;
    use crate::config::ConfigBuilder;
    use crate::conn::DTLSConn;
    use crate::handshake::handshake_cache::HandshakeCache;
    use std::sync::Arc;

    #[test]
    fn chrome_157_client_hello_matches_the_captured_fixture() {
        let provider = crypto::default_provider().expect("crypto provider");
        let cfg = ConfigBuilder::default()
            .with_crypto_provider(Arc::clone(&provider))
            .build(true, None)
            .expect("client config");
        let mut state = State::new(provider, true);
        let packets = Flight1
            .generate(&mut state, &HandshakeCache::new(), &cfg)
            .expect("flight 1");
        assert_eq!(packets.len(), 1);
        assert_eq!(
            packets[0].record.record_layer_header.protocol_version,
            PROTOCOL_VERSION1_0
        );
        let Content::Handshake(handshake) = &packets[0].record.content else {
            panic!("client hello record");
        };
        let mut body = Vec::new();
        handshake
            .handshake_message
            .marshal(&mut body)
            .expect("marshal");
        let normalized = normalize_chrome_client_hello(&body).expect("normalize");
        let fixture =
            include_bytes!("../../../../aegis-webrtc/fixtures/chrome-157-dtls-clienthello.bin");
        assert_eq!(normalized.len(), 1413, "captured ClientHello is 1413 bytes");
        assert_eq!(normalized, fixture.as_slice());
        let fragments = DTLSConn::fragment_handshake(1200, handshake).expect("fragment");
        assert_eq!(fragments.len(), 2);
        assert_eq!(fragments[0].len(), 12 + 1175);
        assert_eq!(fragments[1].len(), 12 + (1413 - 1175));
    }

    fn client_config(provider: &Arc<dyn crypto::RTCCryptoProvider>) -> HandshakeConfig {
        ConfigBuilder::default()
            .with_crypto_provider(Arc::clone(provider))
            .build(true, None)
            .expect("client config")
    }

    /// The key_share extension body of the single ClientHello in `packets`.
    fn sent_key_share(packets: &[Packet]) -> Vec<u8> {
        assert_eq!(packets.len(), 1);
        let Content::Handshake(handshake) = &packets[0].record.content else {
            panic!("client hello record");
        };
        let HandshakeMessage::ClientHello(hello) = &handshake.handshake_message else {
            panic!("client hello");
        };
        hello
            .extensions
            .iter()
            .find_map(|extension| match extension {
                Extension::Opaque {
                    extension_type: 0x0033,
                    data,
                } => Some(data.clone()),
                _ => None,
            })
            .expect("key_share extension")
    }

    /// (X25519MLKEM768 share, X25519 share) from a key_share extension body.
    fn split_shares(body: &[u8]) -> (&[u8], &[u8]) {
        assert_eq!(body.len(), 2 + 4 + HYBRID_SHARE + 4 + X25519_PUBLIC);
        assert_eq!(&body[2..6], &[0x11, 0xec, 0x04, 0xc0]);
        let hybrid = &body[6..6 + HYBRID_SHARE];
        let tail = &body[6 + HYBRID_SHARE..];
        assert_eq!(&tail[..4], &[0x00, 0x1d, 0x00, 0x20]);
        (hybrid, &tail[4..])
    }

    /// FIPS 203 section 7.2 encapsulation-key check: ByteEncode12(ByteDecode12(t))
    /// must equal t, i.e. each 12-bit coefficient of the encoded vector is below
    /// q = 3329. The last 32 bytes are the seed rho.
    fn mlkem768_ek_modulus_ok(ek: &[u8]) -> bool {
        ek.len() == MLKEM768_PUBLIC
            && ek[..MLKEM768_PUBLIC - 32].chunks_exact(3).all(|b| {
                let low = u16::from(b[0]) | (u16::from(b[1] & 0x0f) << 8);
                let high = u16::from(b[1] >> 4) | (u16::from(b[2]) << 4);
                low < 3329 && high < 3329
            })
    }

    #[test]
    fn mlkem768_key_passes_the_fips203_modulus_check() {
        let provider = crypto::default_provider().expect("crypto provider");
        let cfg = client_config(&provider);
        let body = chrome_key_share(&cfg).expect("key share");
        let (hybrid, _) = split_shares(&body);
        assert!(mlkem768_ek_modulus_ok(&hybrid[..MLKEM768_PUBLIC]));
        // The former random fill: coefficients of 0xfff are above q.
        assert!(!mlkem768_ek_modulus_ok(&[0xff; MLKEM768_PUBLIC]));
    }

    #[test]
    fn hybrid_share_is_accepted_by_aws_lc_encapsulation() {
        let provider = crypto::default_provider().expect("crypto provider");
        let cfg = client_config(&provider);
        let body = chrome_key_share(&cfg).expect("key share");
        let (hybrid, x25519) = split_shares(&body);
        // AWS-LC, acting as the server, encapsulates to the ML-KEM key and
        // completes X25519 against the hybrid share.
        let completed = rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768
            .start_and_complete(hybrid)
            .expect("AWS-LC accepts the hybrid share");
        assert_eq!(completed.pub_key.len(), 1088 + X25519_PUBLIC);
        assert_ne!(&hybrid[MLKEM768_PUBLIC..], x25519);
    }

    #[test]
    fn key_shares_are_fresh_per_handshake() {
        let provider = crypto::default_provider().expect("crypto provider");
        let cfg = client_config(&provider);
        let cache = HandshakeCache::new();
        let mut state = State::new(Arc::clone(&provider), true);
        let first = sent_key_share(&Flight1.generate(&mut state, &cache, &cfg).expect("flight 1"));
        let next = sent_key_share(&Flight1.generate(&mut state, &cache, &cfg).expect("flight 1"));
        let (first_hybrid, first_x25519) = split_shares(&first);
        let (next_hybrid, next_x25519) = split_shares(&next);
        assert_ne!(first_hybrid[..MLKEM768_PUBLIC], next_hybrid[..MLKEM768_PUBLIC]);
        assert_ne!(first_hybrid[MLKEM768_PUBLIC..], next_hybrid[MLKEM768_PUBLIC..]);
        assert_ne!(first_x25519, next_x25519);
        assert!(mlkem768_ek_modulus_ok(&next_hybrid[..MLKEM768_PUBLIC]));
    }

    #[test]
    fn hello_verify_request_resend_keeps_key_shares() {
        let provider = crypto::default_provider().expect("crypto provider");
        let cfg = client_config(&provider);
        let cache = HandshakeCache::new();
        let mut state = State::new(Arc::clone(&provider), true);
        let first = sent_key_share(&Flight1.generate(&mut state, &cache, &cfg).expect("flight 1"));
        state.cookie = vec![0x5a; 20];
        let resent = sent_key_share(&Flight3.generate(&mut state, &cache, &cfg).expect("flight 3"));
        assert_eq!(first, resent, "HelloVerifyRequest resend keeps the key shares");
    }
}
