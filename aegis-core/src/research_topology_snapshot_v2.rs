//! Схема v2 и отдельная точная граница конверта, без изменения v1.
use super::*;
use crate::mldsa65::{Domain, Mldsa65KeyPair, SignaturePair, PUBLIC_KEY_LEN, SIGNATURE_LEN};

const SCHEMA: &str = "aegis_topology_snapshot_v2";
const ED_DOMAIN: &[u8] = b"aegis.topology-snapshot.v2\0";
const PQ_DOMAIN: &[u8] = b"AEGIS-TOPOLOGY-MLDSA65-V1\0";
// JSON без пробелов: синтаксис и имена полей (150), схема (26), три u64
// по 20 цифр, два digest по 64 hex, Ed25519 128 hex, provenance и ML-DSA-65.
pub(super) const MAX_ENVELOPE_V2: usize =
    150 + 26 + 3 * 20 + 2 * 64 + 128 + MAX_PROVENANCE + SIGNATURE_LEN * 2;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EnvelopeV2 {
    schema: String,
    version: u64,
    not_before_unix: u64,
    not_after_unix: u64,
    #[serde(with = "hex32")]
    pool_digest: [u8; 32],
    #[serde(with = "hex32")]
    graph_digest: [u8; 32],
    provenance: String,
    #[serde(with = "hex64")]
    signature: [u8; 64],
    mldsa65_signature: String,
}

pub(super) enum Signatures {
    V1([u8; 64]),
    V2([u8; 64], Vec<u8>),
}

pub(super) fn parse(input: &[u8]) -> Result<(SnapshotBody, Signatures), SnapshotError> {
    if input.is_empty() || input.len() > MAX_ENVELOPE_V2 || contains_key_material(input) {
        return Err(SnapshotError::Malformed);
    }
    // Явный маркер схемы никогда не направляется в парсер v1.
    let value: serde_json::Value =
        serde_json::from_slice(input).map_err(|_| SnapshotError::Malformed)?;
    if value.get("schema").is_none() {
        return parsed_envelope(input).map(|(body, signature)| (body, Signatures::V1(signature)));
    }
    let envelope: EnvelopeV2 =
        serde_json::from_slice(input).map_err(|_| SnapshotError::Malformed)?;
    if envelope.schema != SCHEMA || envelope.mldsa65_signature.len() != SIGNATURE_LEN * 2 {
        return Err(SnapshotError::Malformed);
    }
    let fields = envelope;
    let pq = hex::decode(fields.mldsa65_signature).map_err(|_| SnapshotError::Malformed)?;
    let body = SnapshotBody {
        version: fields.version,
        not_before_unix: fields.not_before_unix,
        not_after_unix: fields.not_after_unix,
        pool_digest: PoolDigest(fields.pool_digest),
        graph_digest: GraphDigest(fields.graph_digest),
        provenance: fields.provenance,
    };
    body.canonical_v2_facts()?;
    Ok((body, Signatures::V2(fields.signature, pq)))
}

pub(super) fn verify(
    body: &SnapshotBody,
    signatures: &Signatures,
    trust: &TopologyTrust,
) -> Result<(), SnapshotError> {
    match signatures {
        Signatures::V1(signature) => {
            if trust.operator_mldsa65_public_key.is_some() {
                return Err(SnapshotError::Rollback);
            }
            verify_ed25519(
                &trust.operator_public_key,
                &body.canonical_message()?,
                signature,
            )
        }
        Signatures::V2(ed, pq) => {
            let public = trust
                .operator_mldsa65_public_key
                .as_ref()
                .ok_or(SnapshotError::Signature)?;
            let public = decode_public_key(public)?;
            SignaturePair::new(Some(ed), Some(pq))
                .and_then(|pair| {
                    pair.verify(
                        &trust.operator_public_key,
                        &public,
                        Domain::new(ED_DOMAIN)?,
                        Domain::new(PQ_DOMAIN)?,
                        &body
                            .canonical_v2_facts()
                            .map_err(|_| crate::mldsa65::Error::Crypto)?,
                    )
                })
                .map_err(|_| SnapshotError::Signature)
        }
    }
}

fn decode_public_key(text: &str) -> Result<Vec<u8>, SnapshotError> {
    if text.len() != PUBLIC_KEY_LEN * 2 {
        return Err(SnapshotError::Malformed);
    }
    let public = hex::decode(text).map_err(|_| SnapshotError::Malformed)?;
    if public.iter().all(|byte| *byte == 0) {
        return Err(SnapshotError::Malformed);
    }
    Ok(public)
}

pub(super) fn public_key<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    let text = String::deserialize(deserializer)?;
    decode_public_key(&text)
        .map_err(|_| serde::de::Error::custom("topology ML-DSA-65 pin rejected"))?;
    Ok(Some(text))
}

impl SnapshotBody {
    pub fn canonical_v2_facts(&self) -> Result<Vec<u8>, SnapshotError> {
        let canonical = self.canonical_message()?;
        Ok(canonical[SIGNED_DOMAIN.len()..].to_vec())
    }
}

/// Подписывает только переданными оператором ключами, не читает пути или хранилища.
pub fn seal_operator_envelope_v2(
    pem: &[u8],
    pq: &Mldsa65KeyPair,
    body: &SnapshotBody,
) -> Result<String, SnapshotError> {
    if pem.is_empty() || pem.len() > 4096 {
        return Err(SnapshotError::Malformed);
    }
    let facts = body.canonical_v2_facts()?;
    let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(pem)
        .map_err(|_| SnapshotError::Malformed)?;
    let signer = ring_provider()
        .key_provider
        .load_private_key(key)
        .map_err(|_| SnapshotError::Malformed)?;
    let ed = signer
        .choose_scheme(&[rustls::SignatureScheme::ED25519])
        .ok_or(SnapshotError::Malformed)?
        .sign(&[ED_DOMAIN, &facts].concat())
        .map_err(|_| SnapshotError::Signature)?;
    let signature = ed
        .as_slice()
        .try_into()
        .map_err(|_| SnapshotError::Signature)?;
    let pq = pq
        .sign(
            Domain::new(PQ_DOMAIN).map_err(|_| SnapshotError::Malformed)?,
            &facts,
        )
        .map_err(|_| SnapshotError::Signature)?;
    let text = serde_json::to_string(&EnvelopeV2 {
        schema: SCHEMA.into(),
        version: body.version,
        not_before_unix: body.not_before_unix,
        not_after_unix: body.not_after_unix,
        pool_digest: body.pool_digest.0,
        graph_digest: body.graph_digest.0,
        provenance: body.provenance.clone(),
        signature,
        mldsa65_signature: hex::encode(pq),
    })
    .map_err(|_| SnapshotError::Malformed)?;
    inspect_snapshot_envelope(text.as_bytes())?;
    Ok(text)
}
