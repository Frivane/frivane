use super::*;
use aegis_own_server_policy::manifest::{self, ReleaseManifest};

pub fn sign_release_package(
    server: &[u8],
    installer: &[u8],
    arch: &str,
    version: &str,
    build_number: u64,
    pkcs8: &[u8],
) -> Result<Vec<u8>, ProvisionError> {
    if build_number == 0
        || !matches!(arch, "x86_64" | "aarch64")
        || server.len() > MAX_SERVER
        || installer.len() > MAX_INSTALLER
    {
        return Err(ProvisionError::new(
            ErrorCode::PackageInvalid,
            "build bounds",
            Lang::En,
        ));
    }
    let pair = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8)
        .map_err(|_| ProvisionError::new(ErrorCode::PackageSignature, "key", Lang::En))?;
    let public: [u8; 32] =
        pair.public_key().as_ref().try_into().map_err(|_| {
            ProvisionError::new(ErrorCode::PackageSignature, "public key", Lang::En)
        })?;
    let value = ReleaseManifest {
        arch: arch.into(),
        schema: manifest::SCHEMA.into(),
        installer_sha256: sha256_hex(installer),
        server_sha256: sha256_hex(server),
        version: version.into(),
        registry_format: manifest::GUARDED_FORMAT.into(),
        build_number,
        signing_key_id: aegis_own_server_policy::key_id(&public),
    };
    let body = serde_json::to_vec(&value)
        .map_err(|_| ProvisionError::new(ErrorCode::Internal, "manifest", Lang::En))?;
    let signature = pair.sign(&manifest::message(&body));
    let mut bytes = Vec::new();
    bytes.extend_from_slice(MAGIC);
    bytes.extend_from_slice(&body);
    bytes.push(b'\n');
    bytes.extend_from_slice(hex::encode(signature.as_ref()).as_bytes());
    bytes.push(b'\n');
    for blob in [server, installer] {
        bytes.extend_from_slice(&(blob.len() as u64).to_le_bytes());
        bytes.extend_from_slice(blob);
    }
    Ok(bytes)
}

pub(crate) fn require_install_identity(package: &Package) -> Result<(), ProvisionError> {
    package
        .stamp
        .verify()
        .map(|_| ())
        .map_err(|message| ProvisionError::new(ErrorCode::PackageSignature, message, Lang::En))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ownserver_os09_actual_signed_package_carries_immutable_monotonic_build() {
        let (secret, public) = generate_keypair().unwrap();
        let bytes = sign_release_package(
            b"server",
            b"installer",
            "x86_64",
            "display-only",
            100,
            &secret,
        )
        .unwrap();
        let package = verify_package(&bytes, &public).unwrap();
        assert_eq!(package.manifest.build_number, Some(100));
        assert_eq!(
            package.manifest.signing_key_id,
            Some(aegis_own_server_policy::key_id(&public))
        );
        assert!(sign_release_package(b"server", b"installer", "x86_64", "v", 0, &secret).is_err());
    }
}
