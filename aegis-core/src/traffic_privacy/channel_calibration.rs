//! Opt-in inner *read* calibration, not packet lengths or installed evidence.
//! Only finite counters and opaque hashes are retained; no payload/target logs.
use crate::carrier_runtime::PrivacySettings;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, ReadBuf};

const MAX_READS: u64 = 1_000_000_000;
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    ClientToServer,
    ServerToClient,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Purpose {
    Tcp,
    Udp,
    Dns,
    PolicyAck,
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub direction: Direction,
    pub class: u8,
    pub purpose: Purpose,
    pub workload_sha256: [u8; 32],
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadBinReceipt {
    pub scope: Scope,
    /// Independent session/unit identity, shared by neither training nor holdout.
    pub unit_sha256: [u8; 32],
    pub profile_sha256: [u8; 32],
    pub binary_sha256: [u8; 32],
    /// 1 = adaptive bounded read bins; 2 = Liu exact 1..P reads + ready batching.
    pub read_alphabet_version: u8,
    pub length_bin_upper: Vec<u16>,
    pub counts: Vec<u64>,
    pub source_eof: bool,
    /// Reader custody ended, including cancellation/refusal. Not delivery success.
    pub stopped: bool,
}
#[derive(Clone)]
pub struct ReadBinObserver {
    receipt: Arc<Mutex<ReadBinReceipt>>,
    model_sha256: [u8; 32],
}
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "read calibration scope/profile/law mismatch",
    )
}
pub fn profile_sha256(profile: &PrivacySettings) -> io::Result<[u8; 32]> {
    Ok(Sha256::digest(serde_json::to_vec(profile).map_err(io::Error::other)?).into())
}
fn alphabet(profile: &PrivacySettings) -> io::Result<(u8, Vec<u16>, usize, [u8; 32])> {
    if let Some(a) = &profile.adaptive_channel {
        Ok((
            1,
            a.length_bin_upper.clone(),
            a.joint_counts.len(),
            Sha256::digest(serde_json::to_vec(a).map_err(io::Error::other)?).into(),
        ))
    } else if let Some(l) = &profile.liu_channel {
        Ok((
            2,
            (1..=l.payload_bytes() as u16).collect(),
            l.class_weights.len(),
            Sha256::digest(serde_json::to_vec(l).map_err(io::Error::other)?).into(),
        ))
    } else {
        Err(invalid())
    }
}
impl ReadBinObserver {
    pub fn new(
        profile: &PrivacySettings,
        binary_sha256: [u8; 32],
        scope: Scope,
        unit_sha256: [u8; 32],
    ) -> io::Result<Self> {
        profile.validate()?;
        let (version, bins, classes, model_sha256) = alphabet(profile)?;
        if usize::from(scope.class) >= classes
            || scope.workload_sha256 == [0; 32]
            || unit_sha256 == [0; 32]
            || binary_sha256 == [0; 32]
        {
            return Err(invalid());
        }
        if let Some(l) = &profile.liu_channel {
            if scope.purpose == Purpose::PolicyAck && scope.class != l.policy_ack_class {
                return Err(invalid());
            }
        }
        Ok(Self {
            model_sha256,
            receipt: Arc::new(Mutex::new(ReadBinReceipt {
                scope,
                unit_sha256,
                profile_sha256: profile_sha256(profile)?,
                binary_sha256,
                read_alphabet_version: version,
                counts: vec![0; bins.len()],
                length_bin_upper: bins,
                source_eof: false,
                stopped: false,
            })),
        })
    }
    pub fn snapshot(&self) -> ReadBinReceipt {
        self.receipt
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
    pub fn observe(&self, length: usize) -> io::Result<()> {
        let mut r = self.receipt.lock().unwrap_or_else(|e| e.into_inner());
        if r.stopped || r.source_eof {
            return Err(invalid());
        }
        if length == 0 {
            r.source_eof = true;
            return Ok(());
        }
        let bin = r
            .length_bin_upper
            .iter()
            .position(|v| length <= usize::from(*v))
            .ok_or_else(invalid)?;
        if r.counts.iter().sum::<u64>() >= MAX_READS {
            return Err(invalid());
        }
        r.counts[bin] += 1;
        Ok(())
    }
    pub fn stop(&self) {
        self.receipt
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .stopped = true;
    }
    pub(crate) fn check_model<T: Serialize>(&self, model: &T) -> io::Result<()> {
        let hash: [u8; 32] =
            Sha256::digest(serde_json::to_vec(model).map_err(io::Error::other)?).into();
        if hash != self.model_sha256 {
            return Err(invalid());
        }
        Ok(())
    }
    pub(crate) fn check_attachment(
        &self,
        profile: &PrivacySettings,
        is_client: bool,
    ) -> io::Result<()> {
        let r = self.snapshot();
        let direction = if is_client {
            Direction::ClientToServer
        } else {
            Direction::ServerToClient
        };
        if r.profile_sha256 != profile_sha256(profile)?
            || r.scope.direction != direction
            || r.stopped
        {
            return Err(invalid());
        }
        Ok(())
    }
}

/// The caller's exact read buffer and Poll result are preserved: no extra
/// reads, coalescing, yields, RNG draws or changing the Liu ready-read loop.
pub(crate) struct ObservedRead<R> {
    inner: R,
    observer: Option<ReadBinObserver>,
}
impl<R> ObservedRead<R> {
    pub(crate) fn new(inner: R, observer: Option<ReadBinObserver>) -> Self {
        Self { inner, observer }
    }
}
impl<R> Drop for ObservedRead<R> {
    fn drop(&mut self) {
        if let Some(o) = &self.observer {
            o.stop();
        }
    }
}
impl<R: AsyncRead + Unpin> AsyncRead for ObservedRead<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let requested = buf.remaining();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                if requested > 0 {
                    if let Some(o) = &self.observer {
                        o.observe(buf.filled().len() - before)?;
                    }
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CalibrationArtifact {
    pub version: u8,
    pub binary_sha256: [u8; 32],
    /// Declared before holdout collection. Never fitted by the validator.
    pub maximum_evaluation_tv_millionths: u32,
    pub training: Vec<ReadBinReceipt>,
    pub evaluation: Vec<ReadBinReceipt>,
}
#[derive(Debug, Serialize)]
pub struct ValidatedCalibration {
    pub version: u8,
    pub profile_sha256: [u8; 32],
    pub binary_sha256: [u8; 32],
    pub training_units: usize,
    pub evaluation_units: usize,
    pub maximum_evaluation_tv: f64,
    pub common_adaptive_table_matches_both_training_directions: bool,
    pub population_law_verified: bool,
    pub installed_capture_verified: bool,
}
type Group = (Direction, Purpose, [u8; 32]);
impl CalibrationArtifact {
    pub fn validate_for(&self, profile: &PrivacySettings) -> io::Result<ValidatedCalibration> {
        profile.validate()?;
        let (version, bins, classes, _) = alphabet(profile)?;
        let hash = profile_sha256(profile)?;
        if self.version != 1
            || self.binary_sha256 == [0; 32]
            || self.maximum_evaluation_tv_millionths > 1_000_000
            || self.training.is_empty()
            || self.evaluation.is_empty()
            || self.training.len() + self.evaluation.len() > 256
        {
            return Err(invalid());
        }
        let mut units = BTreeSet::new();
        let mut collect =
            |receipts: &[ReadBinReceipt]| -> io::Result<BTreeMap<Group, Vec<Vec<u64>>>> {
                let mut groups = BTreeMap::new();
                for r in receipts {
                    if r.profile_sha256 != hash
                        || r.binary_sha256 != self.binary_sha256
                        || r.read_alphabet_version != version
                        || r.length_bin_upper != bins
                        || r.counts.len() != bins.len()
                        || usize::from(r.scope.class) >= classes
                        || r.unit_sha256 == [0; 32]
                        || r.scope.workload_sha256 == [0; 32]
                        || !units.insert(r.unit_sha256)
                        || !r.stopped
                        || r.counts.iter().any(|n| *n > MAX_READS)
                        || r.counts.iter().sum::<u64>() > MAX_READS
                    {
                        return Err(invalid());
                    }
                    if let Some(l) = &profile.liu_channel {
                        if r.scope.purpose == Purpose::PolicyAck
                            && r.scope.class != l.policy_ack_class
                        {
                            return Err(invalid());
                        }
                    }
                    let table = groups
                        .entry((r.scope.direction, r.scope.purpose, r.scope.workload_sha256))
                        .or_insert_with(|| vec![vec![0u64; bins.len()]; classes]);
                    for (sum, n) in table[usize::from(r.scope.class)].iter_mut().zip(&r.counts) {
                        *sum = sum.checked_add(*n).ok_or_else(invalid)?;
                    }
                }
                Ok(groups)
            };
        let training = collect(&self.training)?;
        let evaluation = collect(&self.evaluation)?;
        if training.keys().ne(evaluation.keys()) {
            return Err(invalid());
        }
        let mut max_tv = 0.0_f64;
        for (key, table) in &training {
            let opposite = if key.0 == Direction::ClientToServer {
                Direction::ServerToClient
            } else {
                Direction::ClientToServer
            };
            if !training.contains_key(&(opposite, key.1, key.2)) {
                return Err(invalid());
            }
            let expected: Vec<Vec<f64>>;
            if let Some(a) = &profile.adaptive_channel {
                let total: u64 = a.joint_counts.iter().flatten().sum();
                let observed: u64 = table.iter().flatten().sum();
                if observed == 0 {
                    return Err(invalid());
                }
                for (row, model) in table.iter().zip(&a.joint_counts) {
                    for (n, p) in row.iter().zip(model) {
                        if u128::from(*n) * u128::from(total)
                            != u128::from(*p) * u128::from(observed)
                        {
                            return Err(invalid());
                        }
                    }
                }
                expected = a
                    .joint_counts
                    .iter()
                    .map(|row| row.iter().map(|p| *p as f64 / total as f64).collect())
                    .collect();
            } else {
                let l = profile.liu_channel.as_ref().ok_or_else(invalid)?;
                let model = if key.0 == Direction::ClientToServer {
                    &l.client_to_server_counts
                } else {
                    &l.server_to_client_counts
                };
                let weights = if key.1 == Purpose::PolicyAck {
                    (0..classes)
                        .map(|class| u64::from(class == usize::from(l.policy_ack_class)))
                        .collect::<Vec<_>>()
                } else {
                    l.class_weights.clone()
                };
                let weight_sum: u64 = weights.iter().sum();
                let observed: u64 = table.iter().flatten().sum();
                if observed == 0 {
                    return Err(invalid());
                }
                expected = model
                    .iter()
                    .enumerate()
                    .map(|(class, row)| {
                        let total: u64 = row.iter().sum();
                        row.iter()
                            .map(|p| {
                                *p as f64 / total as f64 * weights[class] as f64 / weight_sum as f64
                            })
                            .collect()
                    })
                    .collect();
                for (class, row) in table.iter().enumerate() {
                    let total: u64 = row.iter().sum();
                    let model_total: u64 = model[class].iter().sum();
                    if u128::from(total) * u128::from(weight_sum)
                        != u128::from(observed) * u128::from(weights[class])
                    {
                        return Err(invalid());
                    }
                    for (n, p) in row.iter().zip(&model[class]) {
                        if u128::from(*n) * u128::from(model_total)
                            != u128::from(*p) * u128::from(total)
                        {
                            return Err(invalid());
                        }
                    }
                }
            }
            let eval = evaluation.get(key).ok_or_else(invalid)?;
            let total: u64 = eval.iter().flatten().sum();
            if total == 0 {
                return Err(invalid());
            }
            let tv = expected
                .iter()
                .flatten()
                .zip(eval.iter().flatten())
                .map(|(p, n)| (*p - *n as f64 / total as f64).abs())
                .sum::<f64>()
                / 2.0;
            max_tv = max_tv.max(tv);
            if tv > f64::from(self.maximum_evaluation_tv_millionths) / 1_000_000.0 {
                return Err(invalid());
            }
        }
        Ok(ValidatedCalibration {
            version: 1,
            profile_sha256: hash,
            binary_sha256: self.binary_sha256,
            training_units: self.training.len(),
            evaluation_units: self.evaluation.len(),
            maximum_evaluation_tv: max_tv,
            common_adaptive_table_matches_both_training_directions: profile
                .adaptive_channel
                .is_some(),
            population_law_verified: false,
            installed_capture_verified: false,
        })
    }
}
