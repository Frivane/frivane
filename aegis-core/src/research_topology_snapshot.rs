//! Operator-signed freshness envelope for one already-declared dependency graph.
//!
//! The envelope rides in the managed device bundle (`endpoint_bandit` on the
//! public profile). Verification takes the operator public key and the bytes
//! already in that bundle. It does not open a private key, a path, or a
//! network channel.
//!
//! A valid signature binds version, validity, the canonical pool digest, the
//! graph digest and the documented origin. It does not prove that the
//! operator's fleet inventory is complete.
use super::{GraphInput, LiveDependencyPolicy};
use rustls::pki_types::pem::PemObject;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;

#[path = "research_topology_snapshot_v2.rs"]
mod v2;
pub use v2::seal_operator_envelope_v2;
#[cfg(test)]
use v2::MAX_ENVELOPE_V2;

pub const OPERATOR_BUNDLE_ORIGIN: &str = "operator-managed-bundle";
const MAX_ENVELOPE: usize = 2048;
const MAX_PROVENANCE: usize = 64;
const MAX_WINDOW_SECS: u64 = 7 * 24 * 60 * 60;
const SIGNED_DOMAIN: &[u8] = b"aegis.topology-snapshot.v1\0";
const POOL_DOMAIN: &[u8] = b"aegis.topology-pool.v1\0";
const GRAPH_DOMAIN: &[u8] = b"aegis.topology-graph.v1\0";

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotError {
    #[error("topology snapshot malformed")]
    Malformed,
    #[error("topology snapshot signature rejected")]
    Signature,
    #[error("topology snapshot expired")]
    Expired,
    #[error("topology snapshot replayed")]
    Replayed,
    #[error("topology snapshot pool mismatch")]
    PoolMismatch,
    #[error("topology snapshot version rollback")]
    Rollback,
    #[error("topology snapshot graph mismatch")]
    GraphMismatch,
    #[error("topology snapshot would bypass the dependency graph")]
    GraphBypass,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolDigest(pub [u8; 32]);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GraphDigest(pub [u8; 32]);

/// Public operator trust. There is no private key and no filesystem path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TopologyTrust {
    #[serde(with = "hex32")]
    pub operator_public_key: [u8; 32],
    /// Необязательная в переходный период вторая половина пары. Задана — v1 запрещён.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "v2::public_key"
    )]
    pub operator_mldsa65_public_key: Option<String>,
    /// A signed version below this floor is a rollback.
    pub minimum_version: u64,
    /// A signed version at or below this watermark was already used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumed_through: Option<u64>,
}

/// Fields covered by the operator signature, without the signature itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotBody {
    pub version: u64,
    pub not_before_unix: u64,
    pub not_after_unix: u64,
    pub pool_digest: PoolDigest,
    pub graph_digest: GraphDigest,
    pub provenance: String,
}

/// What [`verify_snapshot`] accepted. `inventory_completeness_proven` stays
/// false: the signature is not an inventory proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedTopologySnapshot {
    pub version: u64,
    pub not_before: SystemTime,
    pub not_after: SystemTime,
    pub pool: PoolDigest,
    pub graph: GraphDigest,
    pub provenance: String,
}

impl VerifiedTopologySnapshot {
    pub fn inventory_completeness_proven(&self) -> bool {
        false
    }
}

/// The signed envelope carried by the managed bundle when the operator
/// requires a fresh graph. Absence leaves the previous admission path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequiredTopologySnapshot {
    pub trust: TopologyTrust,
    #[serde(deserialize_with = "bounded_envelope")]
    pub envelope: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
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
}

fn bounded_envelope<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let value = String::deserialize(deserializer)?;
    if inspect_snapshot_envelope(value.as_bytes()).is_err() {
        return Err(serde::de::Error::custom(
            "topology snapshot envelope rejected",
        ));
    }
    Ok(value)
}

fn contains_key_material(input: &[u8]) -> bool {
    let lower = input.to_ascii_lowercase();
    [&b"private key"[..], &b"private_key"[..], &b"key_path"[..]]
        .into_iter()
        .any(|needle| lower.windows(needle.len()).any(|window| window == needle))
}

fn provenance_ok(value: &str) -> bool {
    (1..=MAX_PROVENANCE).contains(&value.len())
        && value
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-'))
}

fn window_ok(not_before: u64, not_after: u64) -> bool {
    not_after > not_before && not_after - not_before <= MAX_WINDOW_SECS
}

fn unix_secs(now: SystemTime) -> Result<u64, SnapshotError> {
    Ok(now
        .duration_since(UNIX_EPOCH)
        .map_err(|_| SnapshotError::Malformed)?
        .as_secs())
}

fn at_unix(secs: u64) -> Result<SystemTime, SnapshotError> {
    UNIX_EPOCH
        .checked_add(Duration::from_secs(secs))
        .ok_or(SnapshotError::Malformed)
}

/// Canonical numeric pool. Address spelling is normalized; a name, an
/// unspecified address, or a duplicate pin is rejected.
pub fn canonical_pool_digest(endpoints: &[&str]) -> Result<PoolDigest, SnapshotError> {
    if !(2..=16).contains(&endpoints.len()) {
        return Err(SnapshotError::Malformed);
    }
    let mut hasher = Sha256::new();
    hasher.update(POOL_DOMAIN);
    hasher.update((endpoints.len() as u32).to_be_bytes());
    let mut seen = BTreeSet::new();
    for endpoint in endpoints {
        let address: SocketAddr = endpoint.parse().map_err(|_| SnapshotError::Malformed)?;
        if address.port() == 0
            || address.ip().is_unspecified()
            || address.ip().is_multicast()
            || !seen.insert(address)
        {
            return Err(SnapshotError::Malformed);
        }
        match address.ip() {
            IpAddr::V4(ip) => {
                hasher.update([4]);
                hasher.update(ip.octets());
            }
            IpAddr::V6(ip) => {
                hasher.update([6]);
                hasher.update(ip.octets());
            }
        }
        hasher.update(address.port().to_be_bytes());
    }
    Ok(PoolDigest(hasher.finalize().into()))
}

fn encode_u32s(hasher: &mut Sha256, values: &[u32]) {
    hasher.update((values.len() as u32).to_be_bytes());
    for value in values {
        hasher.update(value.to_be_bytes());
    }
}

fn encode_graph(hasher: &mut Sha256, graph: &GraphInput) {
    encode_u32s(hasher, &graph.nodes);
    hasher.update((graph.edges.len() as u32).to_be_bytes());
    for edge in &graph.edges {
        hasher.update(edge[0].to_be_bytes());
        hasher.update(edge[1].to_be_bytes());
    }
}

/// Digest of the declared graph. The snapshot signs this digest; admission
/// refuses when the graph that would run does not match.
pub fn canonical_graph_digest(policy: &LiveDependencyPolicy) -> Result<GraphDigest, SnapshotError> {
    let mut hasher = Sha256::new();
    hasher.update(GRAPH_DOMAIN);
    encode_graph(&mut hasher, &policy.a);
    encode_graph(&mut hasher, &policy.b);
    hasher.update((policy.dependency_pairs.len() as u32).to_be_bytes());
    for pair in &policy.dependency_pairs {
        hasher.update(pair[0].to_be_bytes());
        hasher.update(pair[1].to_be_bytes());
    }
    encode_u32s(&mut hasher, &policy.endpoint_nodes);
    hasher.update(policy.anchor_a.to_be_bytes());
    hasher.update(policy.anchor_b.to_be_bytes());
    encode_u32s(&mut hasher, &policy.unavailable_a);
    encode_u32s(&mut hasher, &policy.unavailable_b);
    Ok(GraphDigest(hasher.finalize().into()))
}

impl SnapshotBody {
    pub fn canonical_message(&self) -> Result<Vec<u8>, SnapshotError> {
        if self.version == 0
            || !window_ok(self.not_before_unix, self.not_after_unix)
            || !provenance_ok(&self.provenance)
        {
            return Err(SnapshotError::Malformed);
        }
        let mut message = Vec::with_capacity(128 + self.provenance.len());
        message.extend_from_slice(SIGNED_DOMAIN);
        message.extend_from_slice(&self.version.to_be_bytes());
        message.extend_from_slice(&self.not_before_unix.to_be_bytes());
        message.extend_from_slice(&self.not_after_unix.to_be_bytes());
        message.extend_from_slice(&self.pool_digest.0);
        message.extend_from_slice(&self.graph_digest.0);
        let provenance = self.provenance.as_bytes();
        message.extend_from_slice(&(provenance.len() as u16).to_be_bytes());
        message.extend_from_slice(provenance);
        Ok(message)
    }

    pub fn envelope(&self, signature: &[u8; 64]) -> Result<String, SnapshotError> {
        let _ = self.canonical_message()?;
        let text = serde_json::to_string(&Envelope {
            version: self.version,
            not_before_unix: self.not_before_unix,
            not_after_unix: self.not_after_unix,
            pool_digest: self.pool_digest.0,
            graph_digest: self.graph_digest.0,
            provenance: self.provenance.clone(),
            signature: *signature,
        })
        .map_err(|_| SnapshotError::Malformed)?;
        if text.len() > MAX_ENVELOPE || contains_key_material(text.as_bytes()) {
            return Err(SnapshotError::Malformed);
        }
        Ok(text)
    }
}

/// Structural parse used when a bundle is admitted. Time, signature, pool and
/// version are checked by [`verify_snapshot`].
pub fn inspect_snapshot_envelope(input: &[u8]) -> Result<(), SnapshotError> {
    v2::parse(input).map(|_| ())
}

fn parsed_envelope(input: &[u8]) -> Result<(SnapshotBody, [u8; 64]), SnapshotError> {
    if input.is_empty() || input.len() > MAX_ENVELOPE || contains_key_material(input) {
        return Err(SnapshotError::Malformed);
    }
    let envelope: Envelope = serde_json::from_slice(input).map_err(|_| SnapshotError::Malformed)?;
    let body = SnapshotBody {
        version: envelope.version,
        not_before_unix: envelope.not_before_unix,
        not_after_unix: envelope.not_after_unix,
        pool_digest: PoolDigest(envelope.pool_digest),
        graph_digest: GraphDigest(envelope.graph_digest),
        provenance: envelope.provenance,
    };
    body.canonical_message()?;
    Ok((body, envelope.signature))
}

fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

fn verify_ed25519(
    public_key: &[u8; 32],
    message: &[u8],
    signature: &[u8; 64],
) -> Result<(), SnapshotError> {
    if *public_key == [0; 32] {
        return Err(SnapshotError::Signature);
    }
    let provider = ring_provider();
    let algorithms = provider
        .signature_verification_algorithms
        .mapping
        .iter()
        .find(|(scheme, _)| *scheme == rustls::SignatureScheme::ED25519)
        .ok_or(SnapshotError::Signature)?
        .1;
    let algorithm = algorithms.first().ok_or(SnapshotError::Signature)?;
    algorithm
        .verify_signature(public_key, message, signature)
        .map_err(|_| SnapshotError::Signature)
}

/// Operator-side seal. Admission does not call this and never receives the PEM.
pub fn seal_operator_envelope(
    operator_pkcs8_pem: &[u8],
    body: &SnapshotBody,
) -> Result<String, SnapshotError> {
    if operator_pkcs8_pem.is_empty() || operator_pkcs8_pem.len() > 4096 {
        return Err(SnapshotError::Malformed);
    }
    let message = body.canonical_message()?;
    let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(operator_pkcs8_pem)
        .map_err(|_| SnapshotError::Malformed)?;
    let signer = ring_provider()
        .key_provider
        .load_private_key(key)
        .map_err(|_| SnapshotError::Malformed)?;
    let signature = signer
        .choose_scheme(&[rustls::SignatureScheme::ED25519])
        .ok_or(SnapshotError::Malformed)?
        .sign(&message)
        .map_err(|_| SnapshotError::Malformed)?;
    let signature: [u8; 64] = signature
        .as_slice()
        .try_into()
        .map_err(|_| SnapshotError::Malformed)?;
    body.envelope(&signature)
}

/// Verify one bundle envelope. The public key is the only trust input.
pub fn verify_snapshot(
    input: &[u8],
    trust: &TopologyTrust,
    expected_pool: PoolDigest,
    now: SystemTime,
) -> Result<VerifiedTopologySnapshot, SnapshotError> {
    let (body, signature) = v2::parse(input)?;
    v2::verify(&body, &signature, trust)?;
    let now = unix_secs(now)?;
    if now < body.not_before_unix || now >= body.not_after_unix {
        return Err(SnapshotError::Expired);
    }
    if body.pool_digest != expected_pool {
        return Err(SnapshotError::PoolMismatch);
    }
    if trust
        .consumed_through
        .is_some_and(|seen| body.version <= seen)
    {
        return Err(SnapshotError::Replayed);
    }
    if body.version < trust.minimum_version {
        return Err(SnapshotError::Rollback);
    }
    Ok(VerifiedTopologySnapshot {
        version: body.version,
        not_before: at_unix(body.not_before_unix)?,
        not_after: at_unix(body.not_after_unix)?,
        pool: body.pool_digest,
        graph: body.graph_digest,
        provenance: body.provenance,
    })
}

mod hex32 {
    use super::*;

    pub fn serialize<S: Serializer>(value: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(value))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 32], D::Error> {
        decode_hex::<32, D>(deserializer)
    }
}

mod hex64 {
    use super::*;

    pub fn serialize<S: Serializer>(value: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(value))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 64], D::Error> {
        decode_hex::<64, D>(deserializer)
    }
}

fn decode_hex<'de, const N: usize, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<[u8; N], D::Error> {
    let text = String::deserialize(deserializer)?;
    let bytes = hex::decode(text).map_err(serde::de::Error::custom)?;
    bytes
        .try_into()
        .map_err(|_| serde::de::Error::custom("topology snapshot hex length"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::research_topology::GraphInput;

    fn policy() -> LiveDependencyPolicy {
        let graph = GraphInput {
            nodes: vec![0, 1, 2],
            edges: vec![[0, 1], [1, 2]],
        };
        LiveDependencyPolicy {
            a: graph.clone(),
            b: graph,
            dependency_pairs: vec![[0, 0], [1, 1], [2, 2]],
            endpoint_nodes: vec![0, 2],
            anchor_a: 1,
            anchor_b: 1,
            unavailable_a: Vec::new(),
            unavailable_b: Vec::new(),
        }
    }

    pub(super) fn operator() -> (String, [u8; 32]) {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let public = key.public_key_raw();
        assert_eq!(public.len(), 32);
        let mut raw = [0; 32];
        raw.copy_from_slice(public);
        (key.serialize_pem(), raw)
    }

    pub(super) fn body_for(
        version: u64,
        not_before: u64,
        not_after: u64,
        pool: PoolDigest,
    ) -> SnapshotBody {
        SnapshotBody {
            version,
            not_before_unix: not_before,
            not_after_unix: not_after,
            pool_digest: pool,
            graph_digest: canonical_graph_digest(&policy()).unwrap(),
            provenance: OPERATOR_BUNDLE_ORIGIN.into(),
        }
    }

    fn seal(
        version: u64,
        not_before: u64,
        not_after: u64,
        pool: PoolDigest,
    ) -> (TopologyTrust, String) {
        let (pem, public) = operator();
        let envelope = seal_operator_envelope(
            &pem.into_bytes(),
            &body_for(version, not_before, not_after, pool),
        )
        .unwrap();
        (
            TopologyTrust {
                operator_public_key: public,
                operator_mldsa65_public_key: None,
                minimum_version: version,
                consumed_through: None,
            },
            envelope,
        )
    }

    #[test]
    fn signature_does_not_prove_inventory_and_rejects_bad_signature_pool_and_rollback() {
        let pool = canonical_pool_digest(&["127.0.0.1:443", "127.0.0.2:443"]).unwrap();
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let (trust, envelope) = seal(3, 900, 1_200, pool);
        let verified = verify_snapshot(envelope.as_bytes(), &trust, pool, now).unwrap();
        assert!(!verified.inventory_completeness_proven());
        assert_eq!(verified.provenance, OPERATOR_BUNDLE_ORIGIN);
        assert_eq!(verified.graph, canonical_graph_digest(&policy()).unwrap());

        let mut tampered: serde_json::Value = serde_json::from_str(&envelope).unwrap();
        let signature = tampered["signature"].as_str().unwrap();
        let flipped = format!(
            "{}{}",
            if signature.starts_with('a') { 'b' } else { 'a' },
            &signature[1..]
        );
        tampered["signature"] = serde_json::Value::String(flipped);
        assert_eq!(
            verify_snapshot(
                serde_json::to_vec(&tampered).unwrap().as_slice(),
                &trust,
                pool,
                now
            ),
            Err(SnapshotError::Signature)
        );
        let other = canonical_pool_digest(&["127.0.0.1:443", "127.0.0.3:443"]).unwrap();
        assert_eq!(
            verify_snapshot(envelope.as_bytes(), &trust, other, now),
            Err(SnapshotError::PoolMismatch)
        );
        let mut rolled = trust.clone();
        rolled.minimum_version = 4;
        assert_eq!(
            verify_snapshot(envelope.as_bytes(), &rolled, pool, now),
            Err(SnapshotError::Rollback)
        );
        assert_eq!(
            verify_snapshot(
                envelope.as_bytes(),
                &trust,
                pool,
                UNIX_EPOCH + Duration::from_secs(1_200)
            ),
            Err(SnapshotError::Expired)
        );
        let mut replayed = trust.clone();
        replayed.consumed_through = Some(3);
        assert_eq!(
            verify_snapshot(envelope.as_bytes(), &replayed, pool, now),
            Err(SnapshotError::Replayed)
        );
    }

    #[test]
    fn private_key_material_and_unknown_fields_never_enter_verification() {
        let pool = canonical_pool_digest(&["127.0.0.1:443", "127.0.0.2:443"]).unwrap();
        let (trust, envelope) = seal(1, 10, 20, pool);
        assert!(verify_snapshot(
            envelope.as_bytes(),
            &trust,
            pool,
            UNIX_EPOCH + Duration::from_secs(15)
        )
        .is_ok());
        let hostile = envelope.replace('}', r#","key_path":"/tmp/device.key"}"#);
        assert_eq!(
            verify_snapshot(
                hostile.as_bytes(),
                &trust,
                pool,
                UNIX_EPOCH + Duration::from_secs(15)
            ),
            Err(SnapshotError::Malformed)
        );
        assert!(contains_key_material(b"-----BEGIN PRIVATE KEY-----"));
        assert_eq!(
            inspect_snapshot_envelope(b"-----BEGIN PRIVATE KEY-----"),
            Err(SnapshotError::Malformed)
        );
    }

    #[test]
    fn missing_snapshot_keeps_the_old_graph_and_a_mismatch_does_not_skip_it() {
        use crate::{RelayEndpointBanditSettings, RelayEndpointSettings};
        let names = ["127.0.0.1:443", "127.0.0.2:443"];
        let pool = canonical_pool_digest(&names).unwrap();
        let (pem, public) = operator();
        let declared = policy();
        let envelope =
            seal_operator_envelope(pem.as_bytes(), &body_for(2, 1_000, 2_000, pool)).unwrap();
        let trust = TopologyTrust {
            operator_public_key: public,
            operator_mldsa65_public_key: None,
            minimum_version: 2,
            consumed_through: None,
        };
        let endpoints = names
            .iter()
            .map(|server| RelayEndpointSettings {
                server: (*server).into(),
                server_name: "localhost".into(),
                masque_server: None,
                masque_server_name: None,
            })
            .collect::<Vec<_>>();
        let mut bandit = RelayEndpointBanditSettings {
            algorithm: crate::brain::recent_routes::paper_bandit::PaperAlgorithm::SlidingWindow {
                rounds: 16,
                xi: 1.0,
            },
            max_profiles: 4,
            max_contexts_per_profile: 4,
            pre_auth_block_ms: 1_000,
            dependency_policy: Some(declared.clone()),
            topology_snapshot: None,
        };
        let now = UNIX_EPOCH + Duration::from_secs(1_500);
        assert_eq!(
            bandit.admit_topology_snapshot(&endpoints, now).unwrap(),
            None
        );
        assert_eq!(declared.admit(2, &[0, 1]).unwrap(), vec![0, 1]);
        bandit.topology_snapshot = Some(crate::research_topology::RequiredTopologySnapshot {
            trust: trust.clone(),
            envelope: envelope.clone(),
        });
        assert!(bandit
            .admit_topology_snapshot(&endpoints, now)
            .unwrap()
            .is_some());
        let mut other = declared.clone();
        other.unavailable_a = vec![0];
        bandit.dependency_policy = Some(other);
        assert_eq!(
            bandit.admit_topology_snapshot(&endpoints, now),
            Err(SnapshotError::GraphMismatch)
        );
        bandit.dependency_policy = None;
        assert_eq!(
            bandit.admit_topology_snapshot(&endpoints, now),
            Err(SnapshotError::GraphBypass)
        );
    }
}

#[cfg(test)]
#[path = "research_topology_snapshot_dual_tests.rs"]
mod dual_tests;
