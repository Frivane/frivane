//! TLS code points accepted by the profile and the hex helper.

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

pub fn parse_sigalgs(values: &[String]) -> Result<Vec<u16>, String> {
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

/// Cipher names of the family profiles (v1.1a) beyond `cipher_id`. The three
/// 3DES suites are only valid as `CipherSupport::AdvertiseOnly`; `cipher_id`,
/// which the Chrome schema 1 parser uses, keeps refusing all five.
pub fn family_cipher_id(name: &str) -> Result<(u16, bool), String> {
    // (code point, advertise-only required)
    Ok(match name {
        "ECDHE-ECDSA-AES256-SHA" => (0xc00a, false),
        "ECDHE-ECDSA-AES128-SHA" => (0xc009, false),
        "ECDHE-ECDSA-DES-CBC3-SHA" => (0xc008, true),
        "ECDHE-RSA-DES-CBC3-SHA" => (0xc012, true),
        "DES-CBC3-SHA" => (0x000a, true),
        other => (cipher_id(other)?, false),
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

pub fn decode_hex(text: &str) -> Result<Vec<u8>, String> {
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
