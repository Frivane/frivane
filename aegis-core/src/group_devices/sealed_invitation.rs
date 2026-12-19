//! Optional password envelope. Legacy JSON has a separate, explicit reader.
//! Run the memory-hard operation off the async executor.
use super::{GroupInvitation, INVITATION_SCHEMA};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::{rngs::OsRng, RngCore};
use zeroize::Zeroizing;

const MAGIC: &[u8] = b"AEGIS-GROUP-INVITE\0\x01";
const SALT: usize = 16;
const NONCE: usize = 24;
const HEADER: usize = MAGIC.len() + SALT + NONCE;
const TAG: usize = 16;
const MAX_JSON: usize = 1024 * 1024;

#[derive(Debug, thiserror::Error)]
#[error("invalid invitation or password")]
pub struct InvalidInvitation;

type Result<T> = std::result::Result<T, InvalidInvitation>;

fn derive(password: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    if !(16..=1024).contains(&password.len()) {
        return Err(InvalidInvitation);
    }
    let params = argon2::Params::new(65536, 3, 4, Some(32)).map_err(|_| InvalidInvitation)?;
    let mut key = Zeroizing::new([0; 32]);
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into(password, salt, key.as_mut())
        .map_err(|_| InvalidInvitation)?;
    Ok(key)
}

/// Use a fresh high-entropy password delivered on a separate channel.
pub fn seal(invite: &GroupInvitation, password: &Zeroizing<Vec<u8>>) -> Result<Vec<u8>> {
    let json = Zeroizing::new(serde_json::to_vec(invite).map_err(|_| InvalidInvitation)?);
    if invite.schema != INVITATION_SCHEMA || json.len() > MAX_JSON {
        return Err(InvalidInvitation);
    }
    let mut out = vec![0; HEADER];
    out[..MAGIC.len()].copy_from_slice(MAGIC);
    OsRng
        .try_fill_bytes(&mut out[MAGIC.len()..])
        .map_err(|_| InvalidInvitation)?;
    let key = derive(password, &out[MAGIC.len()..HEADER - NONCE])?;
    let encrypted = XChaCha20Poly1305::new((&*key).into())
        .encrypt(
            XNonce::from_slice(&out[HEADER - NONCE..]),
            Payload {
                msg: &json,
                aad: &out,
            },
        )
        .map_err(|_| InvalidInvitation)?;
    out.extend_from_slice(&encrypted);
    Ok(out)
}

/// A password requires a sealed file. Never retry failed authentication as JSON.
/// The caller must still check the owner, signed list and slot during enrollment.
/// Never pass network input to this local file reader. Each password attempt
/// can allocate 64 MiB. Run it off the async executor.
pub fn open(bytes: &[u8], password: Option<&Zeroizing<Vec<u8>>>) -> Result<GroupInvitation> {
    match password {
        None => decode(bytes),
        Some(password) => {
            if !bytes.starts_with(MAGIC)
                || !(HEADER + TAG + 1..=HEADER + TAG + MAX_JSON).contains(&bytes.len())
            {
                return Err(InvalidInvitation);
            }
            let key = derive(password, &bytes[MAGIC.len()..HEADER - NONCE])?;
            decrypt(bytes, &key)
        }
    }
}

fn decrypt(bytes: &[u8], key: &[u8; 32]) -> Result<GroupInvitation> {
    let (header, encrypted) = bytes.split_at(HEADER);
    let json = XChaCha20Poly1305::new(key.into())
        .decrypt(
            XNonce::from_slice(&header[HEADER - NONCE..]),
            Payload {
                msg: encrypted,
                aad: header,
            },
        )
        .map_err(|_| InvalidInvitation)?;
    decode(&Zeroizing::new(json))
}

fn decode(bytes: &[u8]) -> Result<GroupInvitation> {
    if bytes.len() > MAX_JSON {
        return Err(InvalidInvitation);
    }
    let invite: GroupInvitation = serde_json::from_slice(bytes).map_err(|_| InvalidInvitation)?;
    if invite.schema != INVITATION_SCHEMA {
        return Err(InvalidInvitation);
    }
    Ok(invite)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::owner_center::{GroupPolicy, OwnerCenter};

    #[test]
    fn legacy_and_sealed_are_disjoint_and_authenticated() {
        let owner = OwnerCenter::for_tests(GroupPolicy::default()).unwrap();
        let invite = GroupInvitation {
            schema: INVITATION_SCHEMA.into(),
            owner: owner.record().unwrap(),
            server_list: "{}".into(),
            ca_pems: vec![],
            device_ca_pem: String::new(),
            device_id: "device".into(),
            code: "ab".repeat(32).into(),
        };
        let password = Zeroizing::new(b"test-only password 1".to_vec());
        let wrong = Zeroizing::new(b"test-only password 2".to_vec());
        let legacy = serde_json::to_vec(&invite).unwrap();
        let decoded = open(&legacy, None).unwrap();
        assert!(decoded.code == invite.code);
        let debug = format!("{decoded:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains(invite.code.as_str()));
        assert!(open(&legacy, Some(&password)).is_err());
        let mut bytes = seal(&invite, &password).unwrap();
        assert!(open(&bytes, None).is_err());
        assert_eq!(
            serde_json::to_vec(&open(&bytes, Some(&password)).unwrap()).unwrap(),
            legacy
        );
        assert!(open(&bytes, Some(&wrong)).is_err());
        let foreign_key = derive(&password, &[9; SALT]).unwrap();
        assert!(decrypt(&bytes, &foreign_key).is_err());
        assert!(open(&bytes[..HEADER], Some(&password)).is_err());
        for index in [0, MAGIC.len(), HEADER - 1, HEADER, bytes.len() - 1] {
            bytes[index] ^= 1;
            assert!(open(&bytes, Some(&password)).is_err());
            bytes[index] ^= 1;
        }
    }
}
