use russh::keys::{decode_secret_key, Algorithm, EcdsaCurve, PrivateKey};

use crate::error::{ErrorCode, ProvisionError};
use crate::text::Lang;

const OPENSSH_BEGIN: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";

/// The OpenSSH format, which `ssh-keygen` writes by default. ssh-key reads
/// the PEM as a stream and decrypts into a zeroizing buffer. russh's
/// `decode_secret_key` first gathers the whole base64 body into a plain
/// String and decodes it into a plain Vec, and drops both unwiped: the lab
/// memory scan found the key text left in the caller after the call.
fn decode_openssh(secret: &str, passphrase: Option<&str>) -> Result<PrivateKey, ErrorCode> {
    let key = PrivateKey::from_openssh(secret.trim()).map_err(|_| ErrorCode::KeyInvalid)?;
    if !key.is_encrypted() {
        return Ok(key);
    }
    let passphrase = passphrase.ok_or(ErrorCode::KeyEncrypted)?;
    key.decrypt(passphrase)
        .map_err(|_| ErrorCode::KeyPassphrase)
}

pub fn accept_identity(
    secret: &str,
    passphrase: Option<&str>,
    lang: Lang,
) -> Result<(), ProvisionError> {
    decode_identity(secret, passphrase, lang).map(|_| ())
}

pub fn decode_identity(
    secret: &str,
    passphrase: Option<&str>,
    lang: Lang,
) -> Result<PrivateKey, ProvisionError> {
    if secret.len() > 256 * 1024 || secret.trim().is_empty() {
        return Err(ProvisionError::new(ErrorCode::KeyInvalid, "", lang));
    }
    let key = if secret.trim_start().starts_with(OPENSSH_BEGIN) {
        decode_openssh(secret, passphrase).map_err(|code| ProvisionError::new(code, "", lang))?
    } else {
        match decode_secret_key(secret, passphrase) {
            Ok(key) => key,
            Err(russh::keys::Error::KeyIsEncrypted) => {
                return Err(ProvisionError::new(ErrorCode::KeyEncrypted, "", lang));
            }
            Err(_) if passphrase.is_some() => {
                return Err(ProvisionError::new(ErrorCode::KeyPassphrase, "", lang));
            }
            Err(_) => return Err(ProvisionError::new(ErrorCode::KeyInvalid, "", lang)),
        }
    };
    let supported = match key.algorithm() {
        Algorithm::Ed25519 => true,
        Algorithm::Ecdsa { curve } => {
            matches!(
                curve,
                EcdsaCurve::NistP256 | EcdsaCurve::NistP384 | EcdsaCurve::NistP521
            )
        }
        Algorithm::Rsa { .. } => true,
        _ => false,
    };
    if supported {
        Ok(key)
    } else {
        Err(ProvisionError::new(
            ErrorCode::KeyUnsupported,
            format!("{:?}", key.algorithm()),
            lang,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn tool(name: &str) -> bool {
        Command::new(name).arg("-version").output().is_ok()
            || Command::new(name).arg("-h").output().is_ok()
    }

    #[test]
    fn openssh_pkcs8_and_passphrase_keys() {
        if !tool("ssh-keygen") || !tool("openssl") {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let ed = dir.path().join("ed");
        let status = Command::new("ssh-keygen")
            .args(["-t", "ed25519", "-f"])
            .arg(&ed)
            .args(["-N", "", "-q"])
            .status()
            .unwrap();
        assert!(status.success());
        let pem = std::fs::read_to_string(&ed).unwrap();
        assert!(decode_identity(&pem, None, Lang::En).is_ok());

        let ec = dir.path().join("ec");
        assert!(Command::new("ssh-keygen")
            .args(["-t", "ecdsa", "-b", "256", "-f"])
            .arg(&ec)
            .args(["-N", "", "-q"])
            .status()
            .unwrap()
            .success());
        assert!(decode_identity(&std::fs::read_to_string(&ec).unwrap(), None, Lang::En).is_ok());

        let rsa = dir.path().join("rsa");
        assert!(Command::new("ssh-keygen")
            .args(["-t", "rsa", "-b", "2048", "-f"])
            .arg(&rsa)
            .args(["-N", "", "-q"])
            .status()
            .unwrap()
            .success());
        assert!(decode_identity(&std::fs::read_to_string(&rsa).unwrap(), None, Lang::En).is_ok());

        let locked = dir.path().join("locked");
        assert!(Command::new("ssh-keygen")
            .args(["-t", "ed25519", "-f"])
            .arg(&locked)
            .args(["-N", "phrase-ok", "-q"])
            .status()
            .unwrap()
            .success());
        let locked_pem = std::fs::read_to_string(&locked).unwrap();
        assert_eq!(
            decode_identity(&locked_pem, None, Lang::En)
                .unwrap_err()
                .code,
            ErrorCode::KeyEncrypted
        );
        assert_eq!(
            decode_identity(&locked_pem, Some("wrong"), Lang::En)
                .unwrap_err()
                .code,
            ErrorCode::KeyPassphrase
        );
        assert!(decode_identity(&locked_pem, Some("phrase-ok"), Lang::En).is_ok());

        let pkcs8 = dir.path().join("p8.pem");
        if Command::new("openssl")
            .args(["genpkey", "-algorithm", "ED25519", "-out"])
            .arg(&pkcs8)
            .status()
            .is_ok_and(|status| status.success())
        {
            assert_decodes("pkcs8-ed25519", &std::fs::read_to_string(&pkcs8).unwrap());
        }
        let named = dir.path().join("named.pem");
        if Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "EC",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-pkeyopt",
                "ec_param_enc:named_curve",
                "-out",
            ])
            .arg(&named)
            .status()
            .is_ok_and(|status| status.success())
        {
            assert_decodes("pkcs8-p256", &std::fs::read_to_string(&named).unwrap());
        }
        let sec1 = dir.path().join("sec1.pem");
        if Command::new("openssl")
            .args([
                "ecparam",
                "-name",
                "prime256v1",
                "-genkey",
                "-noout",
                "-out",
            ])
            .arg(&sec1)
            .status()
            .is_ok_and(|status| status.success())
        {
            assert_decodes("sec1-p256", &std::fs::read_to_string(&sec1).unwrap());
        }
        assert_eq!(
            decode_identity("not a key", None, Lang::En)
                .unwrap_err()
                .code,
            ErrorCode::KeyInvalid
        );
    }

    fn assert_decodes(label: &str, pem: &str) {
        if let Err(error) = decode_identity(pem, None, Lang::En) {
            panic!("{label}: {error}");
        }
    }
}
