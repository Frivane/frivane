//! Групповой режим: клиент называет отказом только `certificate_revoked`
//! от сервера группы. Неизвестный ключ видит то же, что и соединение без
//! сертификата, и отказом это не считается. Тест на 403 одиночного режима по
//! QUIC живёт в ветке Windows; при слиянии оба собираются рядом.

use super::{device_refusal, DeviceRefusal};
use aegis_core::group_devices::{
    conclude, self_signed_identity, sign, spki_sha256, ConcealTiming, DeviceEntry, DeviceList,
    GroupState, GroupVerifier, Role, SharedState,
};
use aegis_core::owner_center::{BackupPassword, CenterDraft, GroupId, GroupPolicy, OwnerKeyStore};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, ServerConfig, SignatureScheme};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use zeroize::Zeroizing;

#[derive(Default)]
struct MemoryStore(Mutex<HashMap<String, Vec<u8>>>);

impl OwnerKeyStore for MemoryStore {
    fn load(
        &self,
        group: &GroupId,
    ) -> aegis_core::owner_center::Result<Option<Zeroizing<Vec<u8>>>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .get(group.as_str())
            .map(|secret| Zeroizing::new(secret.clone())))
    }
    fn insert_new(&self, group: &GroupId, secret: &[u8]) -> aegis_core::owner_center::Result<()> {
        self.0
            .lock()
            .unwrap()
            .insert(group.as_str().to_owned(), secret.to_vec());
        Ok(())
    }
}

#[derive(Debug)]
struct AnyServer(rustls::crypto::WebPkiSupportedAlgorithms);

impl ServerCertVerifier for AnyServer {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("tls12".into()))
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_schemes()
    }
}

struct Identity {
    key: rcgen::KeyPair,
    cert: CertificateDer<'static>,
}

impl Identity {
    fn new(id: &str) -> Self {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = self_signed_identity(&key, id).unwrap();
        Self { key, cert }
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Группа, где ключ `phone` отозван. Ключ владельца создаётся обычным путём:
/// проверенная копия, затем запись.
fn group_with_revoked(phone: &Identity, now: u64) -> SharedState {
    let draft = CenterDraft::generate(GroupPolicy::default()).unwrap();
    let password = BackupPassword::new("client-test-backup-2026".into()).unwrap();
    let proof = draft
        .verify_backup(&draft.seal_backup(&password).unwrap(), &password)
        .unwrap();
    let center = draft.commit(&MemoryStore::default(), proof).unwrap();
    let mut list = DeviceList::draft(center.group_id(), 1, now, center.policy());
    list.devices.push(DeviceEntry {
        device_id: "phone".into(),
        spki_sha256: hex::encode(spki_sha256(&phone.cert).unwrap()),
        role: Role::Device,
        revoked: true,
    });
    let mut state = GroupState::new(center.public().unwrap());
    state.accept(&sign(&center, &list).unwrap(), now).unwrap();
    state.shared()
}

fn server_config(state: &SharedState) -> Arc<ServerConfig> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["inner.test".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let config = ServerConfig::builder_with_provider(aegis_core::tls_provider::inner())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(GroupVerifier::new(state.clone()))
        .with_single_cert(
            vec![cert.der().clone()],
            PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
        .unwrap();
    Arc::new(config)
}

fn client_config(identity: Option<&Identity>) -> Arc<ClientConfig> {
    let provider = aegis_core::tls_provider::inner();
    let algorithms = provider.signature_verification_algorithms;
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyServer(algorithms)));
    Arc::new(match identity {
        Some(identity) => builder
            .with_client_auth_cert(
                vec![identity.cert.clone()],
                PrivateKeyDer::Pkcs8(identity.key.serialize_der().into()),
            )
            .unwrap(),
        None => builder.with_no_client_auth(),
    })
}

/// Что клиент назовёт отказом после одного обмена с сервером группы.
async fn refusal_seen(
    state: &SharedState,
    identity: Option<&Identity>,
    now: u64,
) -> Option<DeviceRefusal> {
    let (near, far) = tokio::io::duplex(64 * 1024);
    let (state, acceptor) = (state.clone(), TlsAcceptor::from(server_config(state)));
    let server = tokio::spawn(async move {
        let timing = ConcealTiming {
            started: tokio::time::Instant::now(),
            wait: Duration::from_millis(300),
        };
        if let Ok(tls) = acceptor.accept(far).await {
            let _ = conclude(tls, &state, timing, now).await;
        }
    });
    let result: anyhow::Result<()> = async {
        let mut tls = TlsConnector::from(client_config(identity))
            .connect(ServerName::try_from("inner.test").unwrap(), near)
            .await?;
        tls.write_all(b"GET / HTTP/1.1\r\n\r\n").await?;
        tls.flush().await?;
        let mut plain = Vec::new();
        tls.read_to_end(&mut plain).await?;
        anyhow::ensure!(plain.is_empty(), "group server answered a stranger");
        Ok(())
    }
    .await;
    server.await.unwrap();
    result.err().and_then(|error| device_refusal(&error))
}

#[tokio::test]
async fn group_mode_names_only_a_listed_revoked_key_a_refusal() {
    let now = now();
    let phone = Identity::new("phone");
    let state = group_with_revoked(&phone, now);
    assert_eq!(
        refusal_seen(&state, Some(&phone), now).await,
        Some(DeviceRefusal::Revoked)
    );
    let stranger = Identity::new("phone");
    assert_eq!(refusal_seen(&state, Some(&stranger), now).await, None);
    assert_eq!(refusal_seen(&state, None, now).await, None);
}
