//! The owner's existing private key directory. Serving nodes receive LIST only.
use crate::fleet::{self, Edit, Refused};
use aegis_core::{
    own_fleet::{Document, Manifest, Trust, MAX_DOCUMENT_BYTES, SCHEMA_V2},
    secret_file,
};
use ring::rand::{SecureRandom, SystemRandom};
use std::{
    fs,
    path::{Path, PathBuf},
};

type Result<T> = std::result::Result<T, Refused>;
#[path = "fleet_mldsa.rs"]
mod mldsa;
pub use mldsa::{KEY as MLDSA_KEY, PUBLIC as MLDSA_PUBLIC};

pub const LIST: &str = "own-fleet.json";
pub const KEY: &str = "fleet-signing.pk8";
pub const PUBLIC: &str = "fleet-signing.pub";

struct Lock(PathBuf);
impl Drop for Lock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}
fn acquire(directory: &Path) -> Result<Lock> {
    let path = directory.join(".own-fleet.lock");
    secret_file::write_private_new(&path, b"").map_err(|_| Refused)?;
    Ok(Lock(path))
}

pub fn initialize(directory: &Path, manifest: Manifest, now: u64) -> Result<()> {
    let _lock = acquire(directory)?;
    if fs::symlink_metadata(directory.join(LIST)).is_ok() {
        return Err(Refused);
    }
    let key_path = directory.join(KEY);
    let key = match secret_file::read(&key_path, 4096) {
        Ok(key) => key,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let (mut private, _) = crate::generate_keypair().map_err(|_| Refused)?;
            use zeroize::Zeroize;
            let written = secret_file::write_private_new(&key_path, &private);
            private.zeroize();
            written.map_err(|_| Refused)?;
            secret_file::read(&key_path, 4096).map_err(|_| Refused)?
        }
        Err(_) => return Err(Refused),
    };
    let signed = if manifest.schema == SCHEMA_V2 {
        let pq = mldsa::initialize(directory)?;
        fleet::sign_v2(manifest, &key, &pq, now)?
    } else {
        // Наличие второго ключа не является переключателем обратно на v1.
        if fs::symlink_metadata(directory.join(MLDSA_PUBLIC)).is_ok() {
            return Err(Refused);
        }
        fleet::sign(manifest, &key, now)?
    };
    let public = hex::encode(crate::public_key(&key).map_err(|_| Refused)?);
    let public_path = directory.join(PUBLIC);
    match secret_file::read(&public_path, 64) {
        Ok(bytes) if bytes.as_slice() == public.as_bytes() => {}
        Ok(_) => return Err(Refused),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            secret_file::write_private_new(&public_path, public.as_bytes()).map_err(|_| Refused)?;
        }
        Err(_) => return Err(Refused),
    }
    publish(directory, &signed, false)
}

pub fn change(directory: &Path, change: Edit, expires: u64, now: u64) -> Result<()> {
    let _lock = acquire(directory)?;
    let current =
        secret_file::read(&directory.join(LIST), MAX_DOCUMENT_BYTES as u64).map_err(|_| Refused)?;
    let key = secret_file::read(&directory.join(KEY), 4096).map_err(|_| Refused)?;
    let document = Document::parse(&current).map_err(|_| Refused)?;
    let signed = if document.version() == 2 {
        fleet::edit_v2(
            &current,
            &key,
            &mldsa::load(directory)?,
            change,
            expires,
            now,
        )?
    } else {
        if fs::symlink_metadata(directory.join(MLDSA_PUBLIC)).is_ok() {
            return Err(Refused);
        }
        fleet::edit(&current, &key, change, expires, now)?
    };
    publish(directory, &signed, true)
}

/// Export a coherent list with the existing public key. No signing key access.
pub fn envelope(directory: &Path, now: u64) -> Result<String> {
    let _lock = acquire(directory)?;
    let bytes =
        secret_file::read(&directory.join(LIST), MAX_DOCUMENT_BYTES as u64).map_err(|_| Refused)?;
    let public = secret_file::read(&directory.join(PUBLIC), 64).map_err(|_| Refused)?;
    let public = hex::decode(&*public).map_err(|_| Refused)?;
    let document = Document::parse(&bytes).map_err(|_| Refused)?;
    let trust = local_trust(
        directory,
        document.manifest(),
        public.try_into().map_err(|_| Refused)?,
    )?;
    aegis_core::own_fleet::envelope::issue(&bytes, &trust, now).map_err(|_| Refused)
}

pub fn binding(directory: &Path, profile_sha256: &str, now: u64) -> Result<Vec<u8>> {
    if profile_sha256.len() != 64
        || !profile_sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Refused);
    }
    let _lock = acquire(directory)?;
    let bytes =
        secret_file::read(&directory.join(LIST), MAX_DOCUMENT_BYTES as u64).map_err(|_| Refused)?;
    let document = Document::parse(&bytes).map_err(|_| Refused)?;
    let manifest = document.manifest();
    let key = secret_file::read(&directory.join(KEY), 4096).map_err(|_| Refused)?;
    let public = crate::public_key(&key).map_err(|_| Refused)?;
    let trust = local_trust(directory, manifest, public)?;
    trust.verify(&bytes, now, None).map_err(|_| Refused)?;
    let mut binding = serde_json::json!({
        "version": document.version(), "profile_sha256": profile_sha256, "fleet_id": manifest.fleet_id,
        "signing_key": hex::encode(public), "device_ca_sha256": trust.device_ca_sha256,
    });
    if let Some(key) = trust.mldsa65_key {
        binding["mldsa65_key"] = hex::encode(key).into();
    }
    serde_json::to_vec(&binding).map_err(|_| Refused)
}

fn publish(directory: &Path, bytes: &[u8], replace: bool) -> Result<()> {
    let path = directory.join(LIST);
    if !replace {
        return secret_file::write_private_new(&path, bytes).map_err(|_| Refused);
    }
    use std::os::unix::fs::MetadataExt;
    let metadata = fs::symlink_metadata(&path).map_err(|_| Refused)?;
    if !metadata.is_file() || metadata.nlink() != 1 {
        return Err(Refused);
    }
    let mut nonce = [0; 16];
    SystemRandom::new().fill(&mut nonce).map_err(|_| Refused)?;
    let temporary = directory.join(format!(".own-fleet-write-{}", hex::encode(nonce)));
    secret_file::write_private_new(&temporary, bytes).map_err(|_| Refused)?;
    if fs::rename(&temporary, &path).is_err() {
        let _ = fs::remove_file(&temporary);
        return Err(Refused);
    }
    secret_file::sync_directory(directory).map_err(|_| Refused)
}

#[cfg(test)]
#[path = "fleet_store_tests.rs"]
mod tests;

fn local_trust(directory: &Path, manifest: &Manifest, signing_key: [u8; 32]) -> Result<Trust> {
    let mldsa65_key = match fs::symlink_metadata(directory.join(MLDSA_PUBLIC)) {
        Ok(_) => Some(mldsa::public(directory)?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return Err(Refused),
    };
    Ok(Trust {
        fleet_id: manifest.fleet_id.clone(),
        signing_key,
        mldsa65_key,
        device_ca_sha256: manifest
            .servers
            .first()
            .ok_or(Refused)?
            .device_ca_sha256
            .clone(),
    })
}

pub fn upgrade_v2(directory: &Path, expires: u64, now: u64) -> Result<()> {
    let _lock = acquire(directory)?;
    let current =
        secret_file::read(&directory.join(LIST), MAX_DOCUMENT_BYTES as u64).map_err(|_| Refused)?;
    let key = secret_file::read(&directory.join(KEY), 4096).map_err(|_| Refused)?;
    // Проверяем старый документ до генерации и записи второго ключа.
    fleet::edit(&current, &key, Edit::Refresh, expires, now)?;
    let pq = mldsa::initialize(directory)?;
    let next = fleet::upgrade_v2(&current, &key, &pq, expires, now)?;
    publish(directory, &next, true)
}
