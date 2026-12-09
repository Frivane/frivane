//! Device key that signs outside this process.
//!
//! iOS Secure Enclave and Android Keystore implement [`DeviceSigner`]. The
//! private key is not a file and is not passed to rustls as `PrivateKeyDer`.
//! macOS and Linux file keys stay on `protocol::sign_proof`.
//!
//! `sign` receives the unhashed message. Ed25519 returns 64 raw bytes. P-256
//! returns the 64-byte X9.62 `r || s` that
//! `kSecKeyAlgorithmECDSASignatureMessageX962SHA256` returns; this module
//! turns that into the ASN.1 DER expected by `ECDSA_NISTP256_SHA256`, CSR
//! embedding, and the inner TLS signer. A platform that already returns DER
//! converts it to `r || s` before [`DeviceSigner::sign`].

use aegis_core::secure_channel::enrollment::{self, protocol, DevicePublicKey};
use aegis_core::secure_channel::Client;
use std::io;
use std::sync::Arc;

pub trait DeviceSigner: Send + Sync {
    fn public_key(&self) -> DevicePublicKey;

    /// Unhashed message in, Ed25519 raw or P-256 `r || s` out.
    fn sign(&self, message: &[u8]) -> io::Result<Vec<u8>>;
}

pub fn csr_pem(signer: Arc<dyn DeviceSigner>, device_id: &str) -> io::Result<String> {
    let public_key = signer.public_key();
    enrollment::csr_from_external_signer(device_id, &public_key, move |message| {
        encoded_signature(&signer.public_key(), &signer.sign(message)?)
    })
}

pub fn sign_possession(
    signer: &dyn DeviceSigner,
    challenge: &protocol::ChallengeMessage,
    binding: &protocol::RequestBinding,
    purpose: protocol::ProofPurpose,
    now: u64,
) -> io::Result<Vec<u8>> {
    let message =
        protocol::proof_transcript(challenge, binding, purpose, &signer.public_key(), now)?;
    encoded_signature(&signer.public_key(), &signer.sign(&message)?)
}

/// Old Ed25519 signature and new P-256 possession signature of one transcript.
pub fn sign_transition(
    predecessor: &dyn DeviceSigner,
    successor: &dyn DeviceSigner,
    challenge: &protocol::ChallengeMessage,
    binding: &protocol::RequestBinding,
    now: u64,
) -> io::Result<(Vec<u8>, Vec<u8>)> {
    if !matches!(predecessor.public_key(), DevicePublicKey::Ed25519(_))
        || !matches!(successor.public_key(), DevicePublicKey::EcdsaP256(_))
    {
        return Err(invalid("enrollment key transition rejected"));
    }
    let message = protocol::proof_transcript(
        challenge,
        binding,
        protocol::ProofPurpose::Authorize,
        &successor.public_key(),
        now,
    )?;
    let previous = predecessor.sign(&message)?;
    if previous.len() != 64 {
        return Err(invalid("device signature rejected"));
    }
    let possession = encoded_signature(&successor.public_key(), &successor.sign(&message)?)?;
    Ok((previous, possession))
}

pub fn signing_key(signer: Arc<dyn DeviceSigner>) -> Arc<dyn rustls::sign::SigningKey> {
    Arc::new(ExternalSigningKey { signer })
}

pub fn inner_client(
    signer: Arc<dyn DeviceSigner>,
    server_name: &str,
    roots_pem: &[u8],
    cert_pem: &[u8],
) -> io::Result<Client> {
    Client::from_signing_key(server_name, roots_pem, cert_pem, signing_key(signer))
}

fn encoded_signature(key: &DevicePublicKey, raw: &[u8]) -> io::Result<Vec<u8>> {
    match key {
        DevicePublicKey::Ed25519(_) => {
            if raw.len() != 64 {
                return Err(invalid("device signature rejected"));
            }
            Ok(raw.to_vec())
        }
        DevicePublicKey::EcdsaP256(_) => ecdsa_der(raw),
    }
}

fn ecdsa_der(raw: &[u8]) -> io::Result<Vec<u8>> {
    if raw.len() != 64 {
        return Err(invalid("device signature rejected"));
    }
    let r = der_integer(&raw[..32]);
    let s = der_integer(&raw[32..]);
    let body = r.len() + s.len();
    if !(8..=72).contains(&(body + 2)) {
        return Err(invalid("device signature rejected"));
    }
    let mut der = Vec::with_capacity(body + 2);
    der.push(0x30);
    der.push(body as u8);
    der.extend(r);
    der.extend(s);
    Ok(der)
}

fn der_integer(value: &[u8]) -> Vec<u8> {
    let mut bytes = value.to_vec();
    while bytes.len() > 1 && bytes[0] == 0 && bytes[1] & 0x80 == 0 {
        bytes.remove(0);
    }
    if bytes.first().is_none_or(|byte| byte & 0x80 != 0) {
        bytes.insert(0, 0);
    }
    let mut encoded = Vec::with_capacity(2 + bytes.len());
    encoded.push(0x02);
    encoded.push(bytes.len() as u8);
    encoded.extend(bytes);
    encoded
}

#[cfg(test)]
fn ecdsa_raw(der: &[u8]) -> io::Result<[u8; 64]> {
    if !(8..=72).contains(&der.len()) || der[0] != 0x30 {
        return Err(invalid("device signature rejected"));
    }
    let body_len = der[1] as usize;
    if der.len() != body_len + 2 {
        return Err(invalid("device signature rejected"));
    }
    let (rest, r) = take_integer(&der[2..])?;
    let (rest, s) = take_integer(rest)?;
    if !rest.is_empty() {
        return Err(invalid("device signature rejected"));
    }
    let mut raw = [0u8; 64];
    raw[..32].copy_from_slice(&r);
    raw[32..].copy_from_slice(&s);
    Ok(raw)
}

#[cfg(test)]
fn take_integer(input: &[u8]) -> io::Result<(&[u8], [u8; 32])> {
    if input.len() < 2 || input[0] != 0x02 {
        return Err(invalid("device signature rejected"));
    }
    let len = input[1] as usize;
    if len == 0 || len > 33 || input.len() < 2 + len {
        return Err(invalid("device signature rejected"));
    }
    let content = &input[2..2 + len];
    if content[0] & 0x80 != 0 || (content.len() > 1 && content[0] == 0 && content[1] & 0x80 == 0) {
        return Err(invalid("device signature rejected"));
    }
    let magnitude = if content[0] == 0 {
        &content[1..]
    } else {
        content
    };
    if magnitude.len() > 32 {
        return Err(invalid("device signature rejected"));
    }
    let mut out = [0u8; 32];
    out[32 - magnitude.len()..].copy_from_slice(magnitude);
    Ok((&input[2 + len..], out))
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

struct ExternalSigningKey {
    signer: Arc<dyn DeviceSigner>,
}

impl std::fmt::Debug for ExternalSigningKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ExternalSigningKey")
            .field("algorithm", &self.signer.public_key().algorithm())
            .finish()
    }
}

impl rustls::sign::SigningKey for ExternalSigningKey {
    fn choose_scheme(
        &self,
        offered: &[rustls::SignatureScheme],
    ) -> Option<Box<dyn rustls::sign::Signer>> {
        let scheme = self.signer.public_key().scheme();
        if offered.contains(&scheme) {
            Some(Box::new(ExternalSigner {
                signer: self.signer.clone(),
                scheme,
            }))
        } else {
            None
        }
    }

    fn public_key(&self) -> Option<rustls::pki_types::SubjectPublicKeyInfoDer<'static>> {
        Some(spki(&self.signer.public_key()))
    }

    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        match self.signer.public_key() {
            DevicePublicKey::Ed25519(_) => rustls::SignatureAlgorithm::ED25519,
            DevicePublicKey::EcdsaP256(_) => rustls::SignatureAlgorithm::ECDSA,
        }
    }
}

struct ExternalSigner {
    signer: Arc<dyn DeviceSigner>,
    scheme: rustls::SignatureScheme,
}

impl std::fmt::Debug for ExternalSigner {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ExternalSigner")
            .field("scheme", &self.scheme)
            .finish()
    }
}

impl rustls::sign::Signer for ExternalSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let raw = self
            .signer
            .sign(message)
            .map_err(|_| rustls::Error::General("device signer failed".into()))?;
        encoded_signature(&self.signer.public_key(), &raw)
            .map_err(|_| rustls::Error::General("device signature rejected".into()))
    }

    fn scheme(&self) -> rustls::SignatureScheme {
        self.scheme
    }
}

fn spki(key: &DevicePublicKey) -> rustls::pki_types::SubjectPublicKeyInfoDer<'static> {
    // Same encoding as rustls `public_key_to_spki`. That helper is crate-private.
    let algorithm = match key {
        DevicePublicKey::Ed25519(_) => rustls::pki_types::alg_id::ED25519.as_ref(),
        DevicePublicKey::EcdsaP256(_) => rustls::pki_types::alg_id::ECDSA_P256.as_ref(),
    };
    let mut body = der_tlv(0x30, algorithm, &[]);
    body.extend(der_tlv(0x03, &[0], key.as_bytes()));
    rustls::pki_types::SubjectPublicKeyInfoDer::from(der_tlv(0x30, &body, &[]))
}

fn der_tlv(tag: u8, first: &[u8], second: &[u8]) -> Vec<u8> {
    let len = first.len() + second.len();
    let mut encoded = Vec::with_capacity(4 + len);
    encoded.push(tag);
    if len <= 0x7f {
        encoded.push(len as u8);
    } else {
        let size = len.to_be_bytes();
        let start = size
            .iter()
            .position(|byte| *byte != 0)
            .unwrap_or(size.len() - 1);
        encoded.push(0x80 | (size.len() - start) as u8);
        encoded.extend_from_slice(&size[start..]);
    }
    encoded.extend_from_slice(first);
    encoded.extend_from_slice(second);
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_core::secure_channel::enrollment::protocol::{
        ConnectionChallenge, Operation, ProofPurpose, RequestBinding,
    };
    use sha2::{Digest, Sha256};

    /// Holds the PKCS#8 only long enough to imitate an enclave: the provider
    /// signs, the DER is converted to `r || s`, and the PEM is not retained.
    struct SoftwareDeviceSigner {
        public_key: DevicePublicKey,
        inner: Arc<dyn rustls::sign::SigningKey>,
    }

    impl SoftwareDeviceSigner {
        fn from_pkcs8_pem(pem: &[u8]) -> io::Result<Self> {
            use rustls::pki_types::pem::PemObject;
            let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(pem)
                .map_err(|_| invalid("device key invalid"))?;
            let inner = aegis_core::tls_provider::inner()
                .key_provider
                .load_private_key(key)
                .map_err(|_| invalid("device key invalid"))?;
            let spki = inner
                .public_key()
                .ok_or_else(|| invalid("device public key invalid"))?;
            Ok(Self {
                public_key: raw_public_key(spki.as_ref())?,
                inner,
            })
        }
    }

    impl DeviceSigner for SoftwareDeviceSigner {
        fn public_key(&self) -> DevicePublicKey {
            self.public_key.clone()
        }

        fn sign(&self, message: &[u8]) -> io::Result<Vec<u8>> {
            let der = self
                .inner
                .choose_scheme(&[self.public_key.scheme()])
                .ok_or_else(|| invalid("device signature rejected"))?
                .sign(message)
                .map_err(|_| invalid("device signature rejected"))?;
            match self.public_key {
                DevicePublicKey::Ed25519(_) => {
                    if der.len() != 64 {
                        return Err(invalid("device signature rejected"));
                    }
                    Ok(der)
                }
                DevicePublicKey::EcdsaP256(_) => Ok(ecdsa_raw(&der)?.to_vec()),
            }
        }
    }

    fn raw_public_key(spki: &[u8]) -> io::Result<DevicePublicKey> {
        let payload = bit_string(spki)?;
        if payload.len() == 32 {
            let mut bytes = [0u8; 32];
            bytes.copy_from_slice(payload);
            return Ok(DevicePublicKey::ed25519(bytes));
        }
        if payload.len() == 65 {
            let mut bytes = [0u8; 65];
            bytes.copy_from_slice(payload);
            return DevicePublicKey::ecdsa_p256(bytes);
        }
        Err(invalid("device public key invalid"))
    }

    fn bit_string(spki: &[u8]) -> io::Result<&[u8]> {
        let (body, consumed) = sequence(spki)?;
        if consumed != spki.len() {
            return Err(invalid("device public key invalid"));
        }
        let (_, algorithm_len) = sequence(body)?;
        let bit = &body[algorithm_len..];
        if bit.first() != Some(&0x03) {
            return Err(invalid("device public key invalid"));
        }
        let (len, header) = der_len(&bit[1..])?;
        let content = &bit[1 + header..];
        if content.len() != len || content.first() != Some(&0) {
            return Err(invalid("device public key invalid"));
        }
        Ok(&content[1..])
    }

    fn sequence(input: &[u8]) -> io::Result<(&[u8], usize)> {
        if input.first() != Some(&0x30) {
            return Err(invalid("device public key invalid"));
        }
        let (len, header) = der_len(&input[1..])?;
        let end = 1 + header + len;
        if input.len() < end {
            return Err(invalid("device public key invalid"));
        }
        Ok((&input[1 + header..end], end))
    }

    fn der_len(input: &[u8]) -> io::Result<(usize, usize)> {
        let first = *input
            .first()
            .ok_or_else(|| invalid("device public key invalid"))?;
        if first < 0x80 {
            return Ok((first as usize, 1));
        }
        let octets = (first & 0x7f) as usize;
        if octets == 0 || octets > 2 || input.len() < 1 + octets {
            return Err(invalid("device public key invalid"));
        }
        let mut len = 0usize;
        for byte in &input[1..1 + octets] {
            len = (len << 8) | usize::from(*byte);
        }
        Ok((len, 1 + octets))
    }

    fn binding(csr: &str) -> RequestBinding {
        RequestBinding {
            operation: Operation::Redeem,
            request_id: "11".repeat(32),
            profile_sha256: "22".repeat(32),
            csr_sha256: hex::encode(Sha256::digest(csr.as_bytes())),
            predecessor_sha256: None,
        }
    }

    #[test]
    fn external_ed25519_and_p256_sign_csr_and_possession_without_private_key_der() {
        let ed25519 = enrollment::generate_csr("file-device").unwrap();
        let ed_signer = Arc::new(
            SoftwareDeviceSigner::from_pkcs8_pem(ed25519.private_key_pem.as_bytes()).unwrap(),
        );
        let ed_csr = csr_pem(ed_signer.clone(), "file-device").unwrap();
        assert_eq!(
            protocol::csr_public_key(&ed_csr).unwrap(),
            ed_signer.public_key()
        );
        let now = 1_700_000_100;
        let challenge = ConnectionChallenge::new(now).unwrap();
        let signed = binding(&ed_csr);
        let proof = sign_possession(
            ed_signer.as_ref(),
            &challenge.message(),
            &signed,
            ProofPurpose::Authorize,
            now,
        )
        .unwrap();
        let mut verify = ConnectionChallenge::new(now).unwrap();
        let again = sign_possession(
            ed_signer.as_ref(),
            &verify.message(),
            &signed,
            ProofPurpose::Authorize,
            now,
        )
        .unwrap();
        verify
            .verify(
                &signed,
                ProofPurpose::Authorize,
                &ed_signer.public_key(),
                &again,
                now,
            )
            .unwrap();
        assert_eq!(proof.len(), 64);

        let p256 = Arc::new(
            SoftwareDeviceSigner::from_pkcs8_pem(include_bytes!("device_signer_test_p256.pem"))
                .unwrap(),
        );
        let DevicePublicKey::EcdsaP256(point) = p256.public_key() else {
            panic!("expected ECDSA P-256");
        };
        assert_eq!(point[0], 0x04);
        let csr = csr_pem(p256.clone(), "enclave-device").unwrap();
        assert_eq!(protocol::csr_public_key(&csr).unwrap(), p256.public_key());
        let mut p256_binding = binding(&csr);
        p256_binding.operation = Operation::Renew;
        p256_binding.predecessor_sha256 = Some("33".repeat(32));
        let challenge = ConnectionChallenge::new(now).unwrap();
        let (previous, possession) = sign_transition(
            ed_signer.as_ref(),
            p256.as_ref(),
            &challenge.message(),
            &p256_binding,
            now,
        )
        .unwrap();
        let message = protocol::proof_transcript(
            &challenge.message(),
            &p256_binding,
            ProofPurpose::Authorize,
            &p256.public_key(),
            now,
        )
        .unwrap();
        protocol::verify_predecessor_transition(
            &ed_signer.public_key(),
            &p256.public_key(),
            &message,
            &previous,
            &possession,
        )
        .unwrap();
        assert!(sign_transition(
            p256.as_ref(),
            ed_signer.as_ref(),
            &challenge.message(),
            &signed,
            now,
        )
        .is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn external_signer_handshakes_without_private_key_der() {
        use aegis_core::secure_channel::registry::{self, DeviceRegistry};
        use aegis_core::secure_channel::{Server, ServerSettings};
        use rcgen::{
            BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair,
            KeyUsagePurpose,
        };
        let dir = tempfile::tempdir().unwrap();
        let now = registry::unix_now().unwrap();
        fn ca_certificate() -> CertificateParams {
            let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
            params
        }
        let device_ca_key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let device_ca = ca_certificate().self_signed(&device_ca_key).unwrap();
        let server_ca_key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let server_ca = ca_certificate().self_signed(&server_ca_key).unwrap();
        let mut server_params = CertificateParams::new(vec!["origin.aegis.test".into()]).unwrap();
        server_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let server_key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let server_cert = server_params
            .signed_by(&server_key, &server_ca, &server_ca_key)
            .unwrap();
        let cert_path = dir.path().join("server.pem");
        let key_path = dir.path().join("server.key");
        enrollment::write_private_new(&cert_path, server_cert.pem().as_bytes()).unwrap();
        enrollment::write_private_new(&key_path, server_key.serialize_pem().as_bytes()).unwrap();
        let mut registry = DeviceRegistry::new(now, 900).unwrap();
        let mut clients = Vec::new();
        for (device_id, pem) in [
            (
                "file-device",
                enrollment::generate_csr("file-device")
                    .unwrap()
                    .private_key_pem
                    .to_string(),
            ),
            (
                "enclave-device",
                include_str!("device_signer_test_p256.pem").to_owned(),
            ),
        ] {
            let signer = Arc::new(SoftwareDeviceSigner::from_pkcs8_pem(pem.as_bytes()).unwrap());
            let csr = csr_pem(signer.clone(), device_id).unwrap();
            let issued = enrollment::sign_csr(
                device_id,
                &csr,
                &device_ca.pem(),
                &device_ca_key.serialize_pem(),
                now,
                300,
            )
            .unwrap();
            let client = inner_client(
                signer,
                "origin.aegis.test",
                server_ca.pem().as_bytes(),
                issued.certificate_pem.as_bytes(),
            )
            .unwrap();
            registry.devices.push(issued.record);
            clients.push(client);
        }
        let registry_path = dir.path().join("registry.json");
        registry::publish_snapshot(&registry_path, &registry).unwrap();
        // A parallel test can fork while this publication lock is still open.
        // The inherited descriptor keeps the exclusive lock until that child
        // exits; startup load retries only that transient refusal.
        let server = Server::load_for_startup(&ServerSettings {
            kx_floor: None,
            cert: cert_path,
            key: key_path,
            client_ca: {
                let path = dir.path().join("device-ca.pem");
                enrollment::write_private_new(&path, device_ca.pem().as_bytes()).unwrap();
                path
            },
            allowed_client_sha256: Vec::new(),
            device_registry: Some(registry_path),
            admission: Default::default(),
            handshake_timeout_ms: 2000,
            idle_timeout_ms: 2000,
        })
        .unwrap();
        let _watcher = server.start_registry_watcher().unwrap();
        for client in clients {
            let (client_io, server_io) = tokio::io::duplex(16 * 1024);
            let (connected, accepted) = tokio::join!(
                client.connect(client_io),
                server.accept_with_lease(server_io)
            );
            connected.unwrap();
            accepted.unwrap();
        }
    }
}
