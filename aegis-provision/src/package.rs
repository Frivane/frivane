use ring::signature::KeyPair;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{ErrorCode, ProvisionError};
use crate::text::Lang;

#[path = "qa_binary_marker.rs"]
mod qa_marker;

#[cfg(test)]
#[path = "package_qa_exclusion_tests.rs"]
mod qa_exclusion_tests;

pub const MAGIC: &[u8] = b"AEGISOWN1\n";
pub const SCHEMA: &str = "aegis_provision_package_v1";
#[path = "package_release.rs"]
pub(crate) mod release;
/// Bump for any registry change an older binary cannot read, including fields.
pub const REGISTRY_FORMAT: &str = "aegis-device-registry-v2";

fn legacy_registry_format() -> String {
    "aegis-device-registry-v2".to_owned()
}
const MAX_SERVER: usize = 128 * 1024 * 1024;
const MAX_INSTALLER: usize = 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_number: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_key_id: Option<String>,
    pub arch: String,
    pub installer_sha256: String,
    pub schema: String,
    pub server_sha256: String,
    pub version: String,
    #[serde(default = "legacy_registry_format")]
    pub registry_format: String,
}

#[derive(Clone, Debug)]
pub struct Package {
    pub stamp: aegis_own_server_policy::manifest::SignedManifest,
    pub manifest: Manifest,
    pub server: Vec<u8>,
    pub installer: Vec<u8>,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn public_key(pkcs8: &[u8]) -> Result<[u8; 32], ProvisionError> {
    let pair = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8)
        .map_err(|_| ProvisionError::new(ErrorCode::PackageSignature, "key", Lang::En))?;
    let mut public = [0u8; 32];
    public.copy_from_slice(pair.public_key().as_ref());
    Ok(public)
}

pub fn generate_keypair() -> Result<(Vec<u8>, [u8; 32]), ProvisionError> {
    let rng = ring::rand::SystemRandom::new();
    let document = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| ProvisionError::new(ErrorCode::Internal, "keygen", Lang::En))?;
    let pair = ring::signature::Ed25519KeyPair::from_pkcs8(document.as_ref())
        .map_err(|_| ProvisionError::new(ErrorCode::Internal, "keygen", Lang::En))?;
    let mut public = [0u8; 32];
    public.copy_from_slice(pair.public_key().as_ref());
    Ok((document.as_ref().to_vec(), public))
}

pub fn sign_package(
    server: &[u8],
    installer: &[u8],
    arch: &str,
    version: &str,
    pkcs8: &[u8],
) -> Result<Vec<u8>, ProvisionError> {
    if !matches!(arch, "x86_64" | "aarch64")
        || server.len() > MAX_SERVER
        || installer.len() > MAX_INSTALLER
        || qa_marker::contains_qa_wire(server)
    {
        return Err(ProvisionError::new(
            ErrorCode::PackageInvalid,
            "bounds",
            Lang::En,
        ));
    }
    let manifest = Manifest {
        build_number: None,
        signing_key_id: None,
        arch: arch.to_owned(),
        installer_sha256: hex::encode(Sha256::digest(installer)),
        schema: SCHEMA.to_owned(),
        server_sha256: hex::encode(Sha256::digest(server)),
        version: version.to_owned(),
        registry_format: REGISTRY_FORMAT.to_owned(),
    };
    let body = serde_json::to_vec(&manifest)
        .map_err(|_| ProvisionError::new(ErrorCode::Internal, "manifest", Lang::En))?;
    let pair = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8)
        .map_err(|_| ProvisionError::new(ErrorCode::PackageSignature, "key", Lang::En))?;
    let signature = pair.sign(&body);
    let mut out = Vec::with_capacity(body.len() + server.len() + installer.len() + 160);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&body);
    out.push(b'\n');
    out.extend_from_slice(hex::encode(signature.as_ref()).as_bytes());
    out.push(b'\n');
    out.extend_from_slice(&(server.len() as u64).to_le_bytes());
    out.extend_from_slice(server);
    out.extend_from_slice(&(installer.len() as u64).to_le_bytes());
    out.extend_from_slice(installer);
    Ok(out)
}

struct Framed<'a> {
    manifest_bytes: &'a [u8],
    signature: Vec<u8>,
    rest: &'a [u8],
}

struct Opened<'a> {
    manifest: Manifest,
    server: &'a [u8],
    installer: &'a [u8],
}

/// `uname -m` as the installer preflight records it. `amd64` is x86_64 and
/// `arm64` is aarch64. Anything else is not a server we have a package for.
pub(crate) fn normalize_machine(machine: &str) -> Option<&'static str> {
    match machine.trim() {
        "x86_64" | "amd64" => Some("x86_64"),
        "aarch64" | "arm64" => Some("aarch64"),
        _ => None,
    }
}

fn frame_package(bytes: &[u8]) -> Result<Framed<'_>, ProvisionError> {
    if !bytes.starts_with(MAGIC) {
        return Err(ProvisionError::new(
            ErrorCode::PackageInvalid,
            "magic",
            Lang::En,
        ));
    }
    let mut cursor = MAGIC.len();
    let manifest_end = bytes[cursor..]
        .iter()
        .position(|byte| *byte == b'\n')
        .ok_or_else(|| ProvisionError::new(ErrorCode::PackageInvalid, "manifest", Lang::En))?;
    if manifest_end > 4096 {
        return Err(ProvisionError::new(
            ErrorCode::PackageInvalid,
            "manifest",
            Lang::En,
        ));
    }
    let manifest_bytes = &bytes[cursor..cursor + manifest_end];
    cursor += manifest_end + 1;
    if bytes.len() < cursor + 129 || bytes[cursor + 128] != b'\n' {
        return Err(ProvisionError::new(
            ErrorCode::PackageInvalid,
            "signature",
            Lang::En,
        ));
    }
    let signature_hex = std::str::from_utf8(&bytes[cursor..cursor + 128])
        .map_err(|_| ProvisionError::new(ErrorCode::PackageInvalid, "signature", Lang::En))?;
    let signature = hex::decode(signature_hex)
        .map_err(|_| ProvisionError::new(ErrorCode::PackageInvalid, "signature", Lang::En))?;
    cursor += 129;
    Ok(Framed {
        manifest_bytes,
        signature,
        rest: &bytes[cursor..],
    })
}

fn parse_manifest(manifest_bytes: &[u8]) -> Result<Manifest, ProvisionError> {
    let manifest: Manifest = serde_json::from_slice(manifest_bytes)
        .map_err(|_| ProvisionError::new(ErrorCode::PackageInvalid, "manifest", Lang::En))?;
    if !matches!(
        manifest.schema.as_str(),
        SCHEMA | aegis_own_server_policy::manifest::SCHEMA
    ) || !matches!(manifest.arch.as_str(), "x86_64" | "aarch64")
    {
        return Err(ProvisionError::new(
            ErrorCode::PackageInvalid,
            "schema",
            Lang::En,
        ));
    }
    Ok(manifest)
}

fn open_framed<'a>(framed: Framed<'a>) -> Result<Opened<'a>, ProvisionError> {
    let manifest = parse_manifest(framed.manifest_bytes)?;
    let (server, next) = take_blob(framed.rest, 0, MAX_SERVER)?;
    if qa_marker::contains_qa_wire(server) {
        return Err(ProvisionError::new(
            ErrorCode::PackageInvalid,
            "qa_wire_binary",
            Lang::En,
        ));
    }
    let (installer, end) = take_blob(framed.rest, next, MAX_INSTALLER)?;
    if end != framed.rest.len() {
        return Err(ProvisionError::new(
            ErrorCode::PackageInvalid,
            "trailer",
            Lang::En,
        ));
    }
    Ok(Opened {
        manifest,
        server,
        installer,
    })
}

/// Selection may read an unsigned manifest. `verify_package` checks the
/// signature before it parses JSON.
fn open_package(bytes: &[u8]) -> Result<Opened<'_>, ProvisionError> {
    open_framed(frame_package(bytes)?)
}

fn claimed_arch(bytes: &[u8]) -> Result<&'static str, ProvisionError> {
    match open_package(bytes)?.manifest.arch.as_str() {
        "x86_64" => Ok("x86_64"),
        "aarch64" => Ok("aarch64"),
        _ => Err(ProvisionError::new(
            ErrorCode::PackageInvalid,
            "schema",
            Lang::En,
        )),
    }
}

/// A set is one or two packages, each a different architecture. Either
/// architecture may be absent. An empty set is `package_invalid` and is
/// refused before a connection. This only reads the manifests. The
/// signature and the sha256 are checked later, on the package the server
/// actually needs.
pub(crate) fn inspect_set(blobs: &[Vec<u8>]) -> Result<(), ProvisionError> {
    if blobs.is_empty() || blobs.len() > 2 {
        return Err(ProvisionError::new(
            ErrorCode::PackageInvalid,
            "count",
            Lang::En,
        ));
    }
    let mut seen: Vec<&str> = Vec::new();
    for blob in blobs {
        let arch = claimed_arch(blob)?;
        if seen.contains(&arch) {
            return Err(ProvisionError::new(
                ErrorCode::PackageInvalid,
                "duplicate",
                Lang::En,
            ));
        }
        seen.push(arch);
    }
    Ok(())
}

/// The old call carries one package. It must be the server's architecture.
pub(crate) fn require_server_arch(
    package: &Package,
    machine: &str,
    lang: Lang,
) -> Result<(), ProvisionError> {
    match normalize_machine(machine) {
        Some(server) if server == package.manifest.arch => Ok(()),
        _ => Err(ProvisionError::new(
            ErrorCode::ArchUnsupported,
            machine.trim(),
            lang,
        )),
    }
}

/// Pick the package whose manifest architecture is the server's, then check
/// that package's signature and sha256. This function does not open a
/// connection and does not write. `install_with` returns its error before
/// `drive` uploads anything.
pub(crate) fn select_for_server(
    packages: &[Vec<u8>],
    machine: &str,
    public: &[u8; 32],
    lang: Lang,
) -> Result<Package, ProvisionError> {
    if packages.len() > 2 {
        return Err(ProvisionError::new(
            ErrorCode::PackageInvalid,
            "count",
            lang,
        ));
    }
    let server = normalize_machine(machine)
        .ok_or_else(|| ProvisionError::new(ErrorCode::ArchUnsupported, machine.trim(), lang))?;
    let mut seen: Vec<&str> = Vec::new();
    let mut chosen: Option<&[u8]> = None;
    for blob in packages {
        let arch = claimed_arch(blob)
            .map_err(|error| ProvisionError::new(error.code, error.detail, lang))?;
        if seen.contains(&arch) {
            return Err(ProvisionError::new(
                ErrorCode::PackageInvalid,
                "duplicate",
                lang,
            ));
        }
        seen.push(arch);
        if arch == server {
            chosen = Some(blob.as_slice());
        }
    }
    let Some(bytes) = chosen else {
        return Err(ProvisionError::new(
            ErrorCode::ArchUnsupported,
            machine.trim(),
            lang,
        ));
    };
    verify_package(bytes, public)
        .map_err(|error| ProvisionError::new(error.code, error.detail, lang))
}

pub fn verify_package(bytes: &[u8], public: &[u8; 32]) -> Result<Package, ProvisionError> {
    let framed = frame_package(bytes)?;
    let key = ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, public.as_slice());
    // The signature covers the manifest bytes. Check it before JSON parse so
    // a forged package with broken JSON is `package_signature`, not a parse
    // error that would hide the forgery.
    let domain_signed = key
        .verify(
            &aegis_own_server_policy::manifest::message(framed.manifest_bytes),
            &framed.signature,
        )
        .is_ok();
    if !domain_signed
        && key
            .verify(framed.manifest_bytes, &framed.signature)
            .is_err()
    {
        return Err(ProvisionError::new(
            ErrorCode::PackageSignature,
            "",
            Lang::En,
        ));
    }
    let stamp = aegis_own_server_policy::manifest::SignedManifest {
        manifest_hex: hex::encode(framed.manifest_bytes),
        signature_hex: hex::encode(&framed.signature),
        public_key_hex: hex::encode(public),
    };
    let opened = open_framed(framed)?;
    if domain_signed != (opened.manifest.schema == aegis_own_server_policy::manifest::SCHEMA) {
        return Err(ProvisionError::new(
            ErrorCode::PackageSignature,
            "domain",
            Lang::En,
        ));
    }
    if hex::encode(Sha256::digest(opened.server)) != opened.manifest.server_sha256
        || hex::encode(Sha256::digest(opened.installer)) != opened.manifest.installer_sha256
    {
        return Err(ProvisionError::new(
            ErrorCode::PackageSignature,
            "hash",
            Lang::En,
        ));
    }
    Ok(Package {
        stamp,
        manifest: opened.manifest,
        server: opened.server.to_vec(),
        installer: opened.installer.to_vec(),
    })
}

fn take_blob(bytes: &[u8], cursor: usize, limit: usize) -> Result<(&[u8], usize), ProvisionError> {
    if bytes.len() < cursor + 8 {
        return Err(ProvisionError::new(
            ErrorCode::PackageInvalid,
            "length",
            Lang::En,
        ));
    }
    let mut length_bytes = [0u8; 8];
    length_bytes.copy_from_slice(&bytes[cursor..cursor + 8]);
    let length = u64::from_le_bytes(length_bytes) as usize;
    if length > limit || bytes.len() < cursor + 8 + length {
        return Err(ProvisionError::new(
            ErrorCode::PackageInvalid,
            "length",
            Lang::En,
        ));
    }
    let start = cursor + 8;
    Ok((&bytes[start..start + length], start + length))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_roundtrip_and_tamper_detection() {
        let (secret, public) = generate_keypair().unwrap();
        let packed =
            sign_package(b"server-bytes", b"installer", "x86_64", "0.3.50", &secret).unwrap();
        let opened = verify_package(&packed, &public).unwrap();
        assert_eq!(opened.server, b"server-bytes");
        assert_eq!(opened.installer, b"installer");
        assert_eq!(opened.manifest.registry_format, REGISTRY_FORMAT);
        let mut flipped = packed.clone();
        let index = flipped.len() - 1;
        flipped[index] ^= 0x01;
        assert_eq!(
            verify_package(&flipped, &public).unwrap_err().code,
            ErrorCode::PackageSignature
        );
        let mut bad_key = public;
        bad_key[0] ^= 0x01;
        assert_eq!(
            verify_package(&packed, &bad_key).unwrap_err().code,
            ErrorCode::PackageSignature
        );
    }

    #[test]
    fn registry_epoch_is_explicit_and_legacy_default_is_fixed() {
        assert!(crate::install::INSTALLER_SOURCE
            .contains(&format!("REGISTRY_FORMAT = \"{REGISTRY_FORMAT}\"")));
        let legacy = serde_json::json!({
            "arch": "x86_64", "installer_sha256": "", "schema": SCHEMA,
            "server_sha256": "", "version": "legacy"
        });
        let parsed = parse_manifest(&serde_json::to_vec(&legacy).unwrap()).unwrap();
        assert_eq!(parsed.registry_format, "aegis-device-registry-v2");
        let mut future = legacy;
        future["registry_format"] = "future-incompatible-epoch".into();
        let parsed = parse_manifest(&serde_json::to_vec(&future).unwrap()).unwrap();
        assert_eq!(parsed.registry_format, "future-incompatible-epoch");
    }

    fn signed_pair() -> (Vec<u8>, Vec<u8>, [u8; 32]) {
        let (secret, public) = generate_keypair().unwrap();
        let x86 =
            sign_package(b"server-x86", b"installer-x86", "x86_64", "0.3.50", &secret).unwrap();
        let arm = sign_package(
            b"server-arm",
            b"installer-arm",
            "aarch64",
            "0.3.50",
            &secret,
        )
        .unwrap();
        (x86, arm, public)
    }

    fn flip_signature(bytes: &mut [u8]) {
        let start = MAGIC.len();
        let manifest_end = bytes[start..]
            .iter()
            .position(|byte| *byte == b'\n')
            .unwrap();
        let at = start + manifest_end + 1;
        bytes[at] = match bytes[at] {
            b'0'..=b'8' | b'a'..=b'e' | b'A'..=b'E' => bytes[at] + 1,
            b'9' => b'a',
            b'f' | b'F' => b'0',
            byte => panic!("signature byte {byte} is not hex"),
        };
    }

    #[test]
    fn the_server_machine_selects_its_own_package() {
        let (x86, arm, public) = signed_pair();
        let both = vec![arm.clone(), x86.clone()];
        let picked = select_for_server(&both, "x86_64", &public, Lang::En).unwrap();
        assert_eq!(picked.server, b"server-x86");
        assert_eq!(picked.manifest.arch, "x86_64");
        let picked = select_for_server(&both, "amd64", &public, Lang::En).unwrap();
        assert_eq!(picked.server, b"server-x86");
        let picked = select_for_server(&both, "aarch64", &public, Lang::En).unwrap();
        assert_eq!(picked.server, b"server-arm");
        assert_eq!(picked.manifest.arch, "aarch64");
        let picked = select_for_server(&both, "arm64", &public, Lang::Ru).unwrap();
        assert_eq!(picked.server, b"server-arm");
    }

    #[test]
    fn a_missing_package_is_refused_before_anything_is_written() {
        // No session and no path: the refusal cannot upload. install_with
        // returns this error before drive(), which is the only upload.
        let (x86, arm, public) = signed_pair();
        let only_x86 = vec![x86];
        let missing_arm = select_for_server(&only_x86, "aarch64", &public, Lang::Ru).unwrap_err();
        assert_eq!(missing_arm.code, ErrorCode::ArchUnsupported);
        assert_eq!(missing_arm.detail, "aarch64");
        let synonym = select_for_server(&only_x86, "arm64", &public, Lang::En).unwrap_err();
        assert_eq!(synonym.code, ErrorCode::ArchUnsupported);
        let only_arm = vec![arm];
        let missing_x86 = select_for_server(&only_arm, "amd64", &public, Lang::En).unwrap_err();
        assert_eq!(missing_x86.code, ErrorCode::ArchUnsupported);
        assert_eq!(missing_x86.detail, "amd64");
        let empty = select_for_server(&[], "x86_64", &public, Lang::En).unwrap_err();
        assert_eq!(empty.code, ErrorCode::ArchUnsupported);
        let other = select_for_server(&only_x86, "i686", &public, Lang::En).unwrap_err();
        assert_eq!(other.code, ErrorCode::ArchUnsupported);
        assert_eq!(other.detail, "i686");
    }

    #[test]
    fn a_tampered_signature_or_hash_of_the_selected_package_is_refused() {
        let (mut x86, arm, public) = signed_pair();
        flip_signature(&mut x86);
        let both = vec![x86, arm.clone()];
        let error = select_for_server(&both, "x86_64", &public, Lang::En).unwrap_err();
        assert_eq!(error.code, ErrorCode::PackageSignature);
        let (x86, mut arm_bad, public) = signed_pair();
        let last = arm_bad.len() - 1;
        arm_bad[last] ^= 0x01;
        let error =
            select_for_server(&[x86.clone(), arm_bad], "arm64", &public, Lang::En).unwrap_err();
        assert_eq!(error.code, ErrorCode::PackageSignature);
        assert_eq!(error.detail, "hash");
        // The package that will not be installed is not required to verify.
        let (x86, mut unused, public) = signed_pair();
        flip_signature(&mut unused);
        let picked = select_for_server(&[x86, unused], "amd64", &public, Lang::En).unwrap();
        assert_eq!(picked.server, b"server-x86");
    }

    #[test]
    fn a_forged_package_with_broken_json_is_a_bad_signature() {
        let (secret, public) = generate_keypair().unwrap();
        let mut packed =
            sign_package(b"server-bytes", b"installer", "x86_64", "0.3.50", &secret).unwrap();
        let start = MAGIC.len();
        assert_eq!(packed[start], b'{');
        packed[start] = b'x';
        assert_eq!(
            verify_package(&packed, &public).unwrap_err().code,
            ErrorCode::PackageSignature
        );
    }

    #[test]
    fn one_package_must_match_the_server_architecture() {
        let (x86, _arm, public) = signed_pair();
        let package = verify_package(&x86, &public).unwrap();
        require_server_arch(&package, "amd64", Lang::En).unwrap();
        require_server_arch(&package, "x86_64", Lang::En).unwrap();
        let wrong = require_server_arch(&package, "aarch64", Lang::Ru).unwrap_err();
        assert_eq!(wrong.code, ErrorCode::ArchUnsupported);
        let other = require_server_arch(&package, "i686", Lang::En).unwrap_err();
        assert_eq!(other.code, ErrorCode::ArchUnsupported);
    }
}
