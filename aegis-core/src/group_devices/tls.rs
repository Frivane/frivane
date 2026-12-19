//! Групповой режим внутреннего TLS на сервере.
//!
//! Сертификат клиента необязателен, любой самоподписанный ключ проходит
//! рукопожатие. Явный отказ (`certificate_revoked`) получает в рукопожатии
//! только ключ из подписанного списка с отметкой отзыва. Неизвестный ключ и
//! соединение без сертификата после рукопожатия идут одним путём: сервер
//! ждёт одно сообщение (возможную заявку на место) не дольше `wait` и
//! закрывает соединение `close_notify`. Без сертификата сервер делает ту же
//! работу, что и с сертификатом (разбор и проверку подписи холостого ключа),
//! чтобы время ответа не различалось.
use super::state::SharedState;
use super::{Decision, SLOT_CODE_LEN};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    EcdsaKeyPair, KeyPair, UnparsedPublicKey, ECDSA_P256_SHA256_ASN1,
    ECDSA_P256_SHA256_ASN1_SIGNING,
};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{CertificateError, DigitallySignedStruct, DistinguishedName, SignatureScheme};
use sha2::{Digest, Sha256};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_rustls::server::TlsStream;

pub const CLAIM_MAGIC: &[u8] = b"AEGIS-SLOT-CLAIM-V1\0";
const CLAIM_BOUND: u8 = 1;
const MAX_CLAIM_ID_LEN: usize = 64;
/// Шаг, до которого округляется время закрытия скрытого соединения, от
/// начала рукопожатия. Разница в работе меньше шага видна только у границы.
pub const CONCEAL_QUANTUM: Duration = Duration::from_millis(10);
/// How long a device waits for the answer to its slot claim.
pub const CLAIM_REPLY_WAIT: Duration = Duration::from_secs(5);

/// Время для скрытого пути: начало внутреннего рукопожатия (до чтения
/// первого байта клиента) и предел ожидания одного сообщения.
#[derive(Clone, Copy, Debug)]
pub struct ConcealTiming {
    pub started: tokio::time::Instant,
    pub wait: Duration,
}

/// Закрыть не раньше ближайшей границы шага от начала рукопожатия.
async fn pad_to_quantum(started: tokio::time::Instant) {
    let quantum = CONCEAL_QUANTUM.as_nanos();
    let elapsed = started.elapsed().as_nanos();
    let steps = elapsed / quantum + 1;
    let padded = u64::try_from(steps * quantum).unwrap_or(u64::MAX);
    tokio::time::sleep_until(started + Duration::from_nanos(padded)).await;
}

/// SHA-256 DER SubjectPublicKeyInfo сертификата. Лишние байты — отказ.
pub fn spki_sha256(certificate: &CertificateDer<'_>) -> super::Result<[u8; 32]> {
    let (rest, parsed) = x509_parser::parse_x509_certificate(certificate.as_ref())
        .map_err(|_| super::Error::Format)?;
    if !rest.is_empty() {
        return Err(super::Error::Format);
    }
    Ok(Sha256::digest(parsed.tbs_certificate.subject_pki.raw).into())
}

/// Самоподписанный сертификат устройства или сервера своим ключом. Он
/// повторяет форму выданного центром сертификата (имя устройства, назначение
/// clientAuth), чтобы размер записей внутри носителя не изменился. В
/// разрешении участвует только открытый ключ; срок не ограничивает ключ.
pub fn self_signed_identity(
    key: &rcgen::KeyPair,
    device_id: &str,
) -> super::Result<CertificateDer<'static>> {
    let mut params =
        rcgen::CertificateParams::new(Vec::<String>::new()).map_err(|_| super::Error::Format)?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, device_id);
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    let certificate = params.self_signed(key).map_err(|_| super::Error::Format)?;
    Ok(certificate.der().clone())
}

#[derive(Debug)]
pub struct GroupVerifier {
    state: SharedState,
    algorithms: WebPkiSupportedAlgorithms,
}

impl GroupVerifier {
    pub fn new(state: SharedState) -> Arc<Self> {
        // Холостой ключ готовится заранее, а не на первом соединении без сертификата.
        let _ = equalizer();
        Arc::new(Self {
            state,
            algorithms: crate::tls_provider::inner().signature_verification_algorithms,
        })
    }

    fn listed_revoked(&self, spki: &[u8; 32]) -> Result<bool, rustls::Error> {
        self.state
            .read()
            .map(|state| state.is_listed_revoked(spki))
            .map_err(|_| rustls::Error::General("group state unavailable".into()))
    }
}

impl ClientCertVerifier for GroupVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        false
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        leaf: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let spki = spki_sha256(leaf)
            .map_err(|_| rustls::Error::InvalidCertificate(CertificateError::BadEncoding))?;
        if self.listed_revoked(&spki)? {
            return Err(rustls::Error::InvalidCertificate(CertificateError::Revoked));
        }
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General(
            "group inner TLS is TLS 1.3 only".into(),
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// Холостая работа для соединения без сертификата: два разбора сертификата,
/// поиск в списке и одна проверка подписи P-256, как у ключа с сертификатом.
struct Equalizer {
    certificate: CertificateDer<'static>,
    public: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
}

fn equalizer() -> Option<&'static Equalizer> {
    static EQUALIZER: OnceLock<Option<Equalizer>> = OnceLock::new();
    EQUALIZER
        .get_or_init(|| {
            let rng = SystemRandom::new();
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).ok()?;
            let pair =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref()).ok()?;
            let key = rcgen::KeyPair::try_from(pkcs8.as_ref()).ok()?;
            // Длина содержимого CertificateVerify TLS 1.3 с SHA-256.
            let message = vec![0x20; 64 + 33 + 1 + 32];
            let signature = pair.sign(&rng, &message).ok()?.as_ref().to_vec();
            Some(Equalizer {
                certificate: self_signed_identity(&key, "device").ok()?,
                public: pair.public_key().as_ref().to_vec(),
                message,
                signature,
            })
        })
        .as_ref()
}

impl Equalizer {
    fn run(&self, state: &SharedState) {
        let _ = std::hint::black_box(spki_sha256(&self.certificate));
        if let Ok(spki) = spki_sha256(&self.certificate) {
            let _ = std::hint::black_box(state.read().map(|s| s.is_listed_revoked(&spki)));
        }
        let key = UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &self.public);
        let _ = std::hint::black_box(key.verify(&self.message, &self.signature));
    }
}

#[derive(Debug)]
pub enum Outcome<S> {
    /// Устройство пущено: дальше обычный протокол внутреннего TLS.
    Device { device_id: String, stream: S },
    /// Сосед по группе: дальше только [`super::sync`] с ролью Responder.
    PeerServer { device_id: String, stream: S },
    /// Место закреплено за этим ключом. Состояние нужно сохранить.
    Claimed { device_id: String },
    /// Соединение закрыто без признаков группы.
    Concealed,
}

/// Решение после рукопожатия. Неизвестный ключ и «нет сертификата» ждут
/// одно сообщение не дольше `timing.wait`, а закрываются на границе шага
/// [`CONCEAL_QUANTUM`] от `timing.started`.
pub async fn conclude<S>(
    stream: TlsStream<S>,
    state: &SharedState,
    timing: ConcealTiming,
    now: u64,
) -> std::io::Result<Outcome<TlsStream<S>>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    conclude_saving(stream, state, timing, now, || true).await
}

/// [`conclude`] where a bound slot is confirmed to the device only after
/// `save` put the binding on disk. When `save` fails the device gets no
/// confirmation (it sees a closed connection, as for a refused claim), the
/// outcome is `Concealed`, and a binding made by this claim is taken back, so
/// "not bound" is true and the same device can claim again.
pub async fn conclude_saving<S>(
    mut stream: TlsStream<S>,
    state: &SharedState,
    timing: ConcealTiming,
    now: u64,
    save: impl FnOnce() -> bool,
) -> std::io::Result<Outcome<TlsStream<S>>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let spki = match stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|c| c.first())
    {
        Some(leaf) => spki_sha256(leaf).ok(),
        None => {
            if let Some(equalizer) = equalizer() {
                equalizer.run(state);
            }
            None
        }
    };
    let decision = state
        .read()
        .map(|s| s.decide(spki.as_ref(), now))
        .unwrap_or(Decision::Conceal);
    match decision {
        Decision::Admit { device_id } => Ok(Outcome::Device { device_id, stream }),
        Decision::PeerServer { device_id } => Ok(Outcome::PeerServer { device_id, stream }),
        // Отзыв, появившийся после рукопожатия, закрывается так же, как неизвестный.
        Decision::Revoked | Decision::Conceal => {
            let wait = timing.wait;
            let claimed = match tokio::time::timeout(wait, read_claim(&mut stream)).await {
                Ok(Some((device_id, code))) => spki.and_then(|spki| {
                    let outcome = state.write().ok()?.claim(&device_id, &code, &spki, now);
                    match outcome {
                        super::ClaimOutcome::Bound => Some((device_id, spki, true)),
                        super::ClaimOutcome::AlreadyBound => Some((device_id, spki, false)),
                        _ => None,
                    }
                }),
                _ => None,
            };
            let claimed = match claimed {
                Some((device_id, _, _)) if save() => Some(device_id),
                Some((device_id, spki, true)) => {
                    if let Ok(mut state) = state.write() {
                        state.withdraw_claim(&device_id, &spki);
                    }
                    None
                }
                _ => None,
            };
            if claimed.is_some() {
                let _ = tokio::time::timeout(wait, stream.write_all(&[CLAIM_BOUND])).await;
            } else {
                pad_to_quantum(timing.started).await;
            }
            let _ = tokio::time::timeout(wait, stream.shutdown()).await;
            Ok(match claimed {
                Some(device_id) => Outcome::Claimed { device_id },
                None => Outcome::Concealed,
            })
        }
    }
}

/// Follow the unknown-device path without ever attempting to bind a slot.
pub(crate) async fn discard_claim<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    timing: ConcealTiming,
) {
    let _ = tokio::time::timeout(timing.wait, read_claim(&mut stream)).await;
    pad_to_quantum(timing.started).await;
    let _ = tokio::time::timeout(timing.wait, stream.shutdown()).await;
}

async fn read_claim<S: AsyncRead + Unpin>(stream: &mut S) -> Option<(String, [u8; SLOT_CODE_LEN])> {
    let mut head = [0u8; CLAIM_MAGIC.len() + 1];
    stream.read_exact(&mut head).await.ok()?;
    let id_len = usize::from(head[CLAIM_MAGIC.len()]);
    if &head[..CLAIM_MAGIC.len()] != CLAIM_MAGIC || id_len == 0 || id_len > MAX_CLAIM_ID_LEN {
        return None;
    }
    let mut rest = vec![0u8; id_len + SLOT_CODE_LEN];
    stream.read_exact(&mut rest).await.ok()?;
    let device_id = String::from_utf8(rest[..id_len].to_vec()).ok()?;
    let code = rest[id_len..].try_into().ok()?;
    Some((device_id, code))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimReply {
    Bound,
    /// Сервер закрыл соединение без подтверждения.
    NotBound,
}

/// Заявка устройства на место, сразу после рукопожатия со своим ключом.
pub async fn write_claim<S>(
    stream: &mut S,
    device_id: &str,
    code: &[u8; SLOT_CODE_LEN],
) -> std::io::Result<ClaimReply>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let id_len = u8::try_from(device_id.len())
        .ok()
        .filter(|len| (1..=MAX_CLAIM_ID_LEN as u8).contains(len))
        .ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "slot device id length")
        })?;
    let mut frame = Vec::with_capacity(CLAIM_MAGIC.len() + 1 + device_id.len() + SLOT_CODE_LEN);
    frame.extend_from_slice(CLAIM_MAGIC);
    frame.push(id_len);
    frame.extend_from_slice(device_id.as_bytes());
    frame.extend_from_slice(code);
    stream.write_all(&frame).await?;
    stream.flush().await?;
    // A server that admitted this key already treats the frame as tunnel
    // traffic and never answers; the device must not wait for ever.
    let mut reply = [0u8; 1];
    Ok(
        match tokio::time::timeout(CLAIM_REPLY_WAIT, stream.read_exact(&mut reply)).await {
            Ok(Ok(_)) if reply[0] == CLAIM_BOUND => ClaimReply::Bound,
            _ => ClaimReply::NotBound,
        },
    )
}
