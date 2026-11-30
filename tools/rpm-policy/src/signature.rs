//! OpenPGP проверяет изолированный gpg, а связь полного подключа с закреплённым ключом — Rust.
use crate::{command, Error, Result};
use std::fs;
use std::process::Command;
use std::time::Duration;

/// Данные только из уже аутентифицированного административного контекста.
/// SHA keyring закрепляет в том числе пакеты отзыва и сроков подключей.
pub struct TrustAnchor {
    primary: String,
    keyring_sha256: String,
    not_after: u64,
}
impl TrustAnchor {
    pub fn from_authenticated_manifest(
        primary: &str,
        keyring_sha256: &str,
        not_after: u64,
    ) -> Result<Self> {
        if primary.len() != 40
            || keyring_sha256.len() != 64
            || !primary
                .bytes()
                .chain(keyring_sha256.bytes())
                .all(|b| b.is_ascii_hexdigit())
        {
            return Err(Error::Signature);
        }
        Ok(Self {
            primary: primary.to_ascii_lowercase(),
            keyring_sha256: keyring_sha256.to_ascii_lowercase(),
            not_after,
        })
    }
    pub fn alma98_snapshot() -> Self {
        Self {
            primary: crate::boot::ALMA_PRIMARY.into(),
            keyring_sha256: "6c88866a2bb070efc1fa0c6a289c20f7d2080f61c43c34ed10942a496dd8875b"
                .into(),
            not_after: 1797292800,
        }
    }
    fn check(&self, bytes: &[u8]) -> Result<()> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| Error::Signature)?
            .as_secs();
        if now > self.not_after || crate::sha256(bytes) != self.keyring_sha256 {
            return Err(Error::Signature);
        }
        Ok(())
    }
}

#[derive(Debug)]
pub struct VerifiedSigner {
    primary: String,
    signing: String,
    class: String,
}
impl VerifiedSigner {
    pub fn primary(&self) -> &str {
        &self.primary
    }
    pub fn signing(&self) -> &str {
        &self.signing
    }
    pub fn binary_signature(&self) -> bool {
        self.class == "00"
    }
}

pub fn status_proof(status: &[u8], pinned_primary: &str) -> Result<VerifiedSigner> {
    if pinned_primary.len() != 40 || !pinned_primary.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(Error::Signature);
    }
    let text = std::str::from_utf8(status).map_err(|_| Error::Signature)?;
    let mut result = None;
    for line in text.lines() {
        let words: Vec<_> = line.split_whitespace().collect();
        if words.first() != Some(&"[GNUPG:]") {
            return Err(Error::Signature);
        }
        let kind = *words.get(1).ok_or(Error::Signature)?;
        if matches!(
            kind,
            "BADSIG"
                | "ERRSIG"
                | "REVKEYSIG"
                | "EXPKEYSIG"
                | "EXPSIG"
                | "KEYEXPIRED"
                | "SIGEXPIRED"
                | "NO_PUBKEY"
                | "FAILURE"
                | "ERROR"
        ) {
            return Err(Error::Signature);
        }
        if kind != "VALIDSIG" {
            if !matches!(
                kind,
                "NEWSIG"
                    | "KEY_CONSIDERED"
                    | "GOODSIG"
                    | "SIG_ID"
                    | "TRUST_UNDEFINED"
                    | "TRUST_FULLY"
                    | "TRUST_ULTIMATE"
            ) {
                return Err(Error::Signature);
            }
            continue;
        }
        if words.len() != 12 || result.is_some() {
            return Err(Error::Signature);
        }
        let signing = words[2];
        let primary = words[11];
        // Версия подписи 4, RSA, SHA256/384/512, бинарная подпись.
        if words[6] != "4"
            || words[8] != "1"
            || !matches!(words[9], "8" | "9" | "10")
            || !matches!(words[10], "00" | "01")
            || !primary.eq_ignore_ascii_case(pinned_primary)
            || signing.len() != 40
            || !signing.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(Error::Signature);
        }
        result = Some(VerifiedSigner {
            primary: primary.to_ascii_lowercase(),
            signing: signing.to_ascii_lowercase(),
            class: words[10].into(),
        });
    }
    result.ok_or(Error::Signature)
}

pub fn verify(
    signature: &[u8],
    signed: &[u8],
    keyring: &[u8],
    anchor: &TrustAnchor,
) -> Result<VerifiedSigner> {
    if signature.is_empty()
        || signature.len() > 65536
        || signed.len() > 16 << 20
        || keyring.is_empty()
        || keyring.len() > 4 << 20
    {
        return Err(Error::Limit);
    }
    anchor.check(keyring)?;
    let temp = tempfile::tempdir()?;
    let sig = temp.path().join("signature");
    let data = temp.path().join("data");
    let keys = temp.path().join("keys.gpg");
    fs::write(&sig, signature)?;
    fs::write(&data, signed)?;
    fs::write(&keys, keyring)?;
    let status = command::run(
        Command::new("/usr/bin/gpg")
            .arg("--no-options")
            .arg("--batch")
            .arg("--no-default-keyring")
            .arg("--no-auto-key-retrieve")
            .arg("--no-auto-key-import")
            .arg("--homedir")
            .arg(temp.path())
            .arg("--status-fd=1")
            .arg("--keyring")
            .arg(&keys)
            .arg("--verify")
            .arg(&sig)
            .arg(&data),
        32768,
        Duration::from_secs(10),
    )
    .map_err(|_| Error::Signature)?;
    status_proof(&status, &anchor.primary)
}
