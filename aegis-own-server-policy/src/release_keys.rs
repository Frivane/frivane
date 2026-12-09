//! Owner-reviewed PUBLIC data only. Never put PKCS8, seeds or test keys here.
use crate::ReleaseKey;

/// One reviewed edit: each public key and SHA256(raw 32-byte public key) together.
/// First entry is the default key; removing an entry revokes it in NEW binaries.
/// An empty list keeps package authority and macOS release signing closed.
pub const RELEASE_KEYS: &[ReleaseKey<'static>] = &[ReleaseKey {
    public: [
        0x9c, 0x5f, 0xf7, 0xe7, 0xba, 0x20, 0xf9, 0x2e, 0x79, 0x4c, 0x8b, 0xbf, 0x31, 0x39, 0xe8,
        0xb9, 0xda, 0x17, 0x69, 0x68, 0xeb, 0x5c, 0x98, 0x81, 0xbc, 0x68, 0x51, 0xc2, 0x7e, 0xd8,
        0x7b, 0xdd,
    ],
    // Решение владельца: закрепить независимо созданный открытый ML-DSA-65
    // ключ здесь, вместе с Ed25519. Секретный ключ сюда не попадает.
    mldsa65: None,
    fingerprint: "1b16de3ea75bb78aa15ab39ea0727194bf99d59cf1c721c45c9c57b41171e0fa",
}];
