//! Opt-in private routing observations. No addresses, target digests or payloads.
//! This schema describes process decisions, never physical delivery or faults.
use serde::{Deserialize, Serialize};
use std::{io::Write, path::PathBuf};

pub const SCHEMA: &str = "aegis.routing-export";
pub const VERSION: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Work {
    NonStationaryBandits,
    ErrorAndAttackTolerance,
    CatastrophicCascade,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResearchConfig {
    pub export: ExportConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportConfig {
    pub path: PathBuf,
    pub max_bytes: u64,
    pub works: Vec<Work>,
}

impl ExportConfig {
    pub fn validate(&self) -> Result<(), ExportError> {
        if self.works.is_empty()
            || self.works.len() > 3
            || self
                .works
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != self.works.len()
            || !(1024..=16 * 1024 * 1024).contains(&self.max_bytes)
            || !self.path.is_absolute()
        {
            return Err(ExportError::Config);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ExportError {
    #[error("research export configuration rejected")]
    Config,
    #[error("research export file unavailable")]
    Open,
    #[error("research export capacity exhausted")]
    Capacity,
    #[error("research export write failed")]
    Write,
    #[error("research export state unavailable")]
    State,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Estimate {
    pub endpoint: usize,
    pub effective_trials: f64,
    pub mean: f64,
    pub bonus: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    PreRank,
    PreAttempt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DialStage {
    Started,
    Connected,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstablishmentBoundary {
    InnerAuthenticated,
    OpenAccepted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case", deny_unknown_fields)]
pub enum RoutingEvent {
    Context {
        algorithm: crate::brain::recent_routes::paper_bandit::PaperAlgorithm,
        pool: Vec<usize>,
        starting_round: u64,
    },
    Rank {
        round: u64,
        eligible: Vec<usize>,
        cooldown: Vec<usize>,
        dependency_admitted: Option<Vec<usize>>,
        ranked: Vec<usize>,
        estimates: Vec<Estimate>,
    },
    Attempt {
        endpoint: usize,
        attempt: u64,
    },
    /// The final ticket owner disappeared without an outcome. No reward and
    /// no estimator/cooldown mutation; an aborted process may still lack this.
    Abandoned {
        endpoint: usize,
        attempt: u64,
        /// Immutable round at ticket admission (not the later Drop round).
        round: u64,
        outbound: bool,
        inbound: bool,
    },
    /// Local TCP connect boundary, not a peer/listener receipt. The deadline
    /// allowance is sampled from the original ticket clock, never restarted.
    Dial {
        endpoint: usize,
        attempt: u64,
        dial: u64,
        stage: DialStage,
        remaining_ns: u64,
    },
    Establishment {
        endpoint: usize,
        attempt: u64,
        boundary: EstablishmentBoundary,
        remaining_ns: u64,
    },
    Outcome {
        endpoint: usize,
        attempt: u64,
        round: u64,
        outbound: bool,
        inbound: bool,
        reward: Option<u8>,
        evidence: u8,
    },
    /// Later evidence is retained without a second trial/reward.
    Evidence {
        endpoint: usize,
        attempt: u64,
        evidence: u8,
    },
    Connectivity {
        phase: Phase,
        graph_sha256: String,
        attested: bool,
        eligible: Vec<usize>,
        admitted: Vec<usize>,
        anchors: [bool; 2],
        stages: Vec<crate::research_topology::LivePruneStage>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub schema: String,
    pub version: u8,
    pub work: Work,
    pub sequence: u64,
    pub monotonic_ns: u64,
    /// Process-local opaque counter; not a target/hostname hash.
    pub context: u64,
    pub observation: RoutingEvent,
}

pub struct Exporter {
    file: std::fs::File,
    works: Vec<Work>,
    max_bytes: u64,
    bytes: u64,
    sequence: u64,
    last_ns: u64,
    failure: Option<ExportError>,
}
impl Exporter {
    pub fn open(config: &ExportConfig) -> Result<Self, ExportError> {
        crate::research_export::require_enabled().map_err(|_| ExportError::Config)?;
        config.validate()?;
        // create_new refuses pre-existing paths, including symlinks. No append,
        // truncation, permission repair or automatic directory creation.
        #[cfg(not(unix))]
        return Err(ExportError::Config);
        #[cfg(unix)]
        {
            use std::fs::OpenOptions;
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&config.path)
                .map_err(|_| ExportError::Open)?;
            if !file.metadata().map_err(|_| ExportError::Open)?.is_file()
                || file
                    .metadata()
                    .map_err(|_| ExportError::Open)?
                    .permissions()
                    .mode()
                    & 0o777
                    != 0o600
            {
                return Err(ExportError::Open);
            }
            Ok(Self {
                file,
                works: config.works.clone(),
                max_bytes: config.max_bytes,
                bytes: 0,
                sequence: 0,
                last_ns: 0,
                failure: None,
            })
        }
    }
    pub fn enabled(&self, work: Work) -> bool {
        self.works.contains(&work)
    }
    pub fn record(
        &mut self,
        work: Work,
        context: u64,
        monotonic_ns: u64,
        observation: &RoutingEvent,
    ) -> Result<(), ExportError> {
        if let Some(error) = self.failure {
            return Err(error);
        }
        if !self.enabled(work) {
            return Ok(());
        }
        let result = (|| {
            if monotonic_ns < self.last_ns {
                return Err(ExportError::State);
            }
            let record = Record {
                schema: SCHEMA.into(),
                version: VERSION,
                work,
                sequence: self.sequence,
                monotonic_ns,
                context,
                observation: observation.clone(),
            };
            let mut bytes = serde_json::to_vec(&record).map_err(|_| ExportError::State)?;
            bytes.push(b'\n');
            let next = self
                .bytes
                .checked_add(bytes.len() as u64)
                .ok_or(ExportError::Capacity)?;
            if next > self.max_bytes {
                return Err(ExportError::Capacity);
            }
            self.file
                .write_all(&bytes)
                .and_then(|()| self.file.flush())
                .map_err(|_| ExportError::Write)?;
            self.bytes = next;
            self.sequence = self.sequence.checked_add(1).ok_or(ExportError::Capacity)?;
            self.last_ns = monotonic_ns;
            Ok(())
        })();
        if let Err(error) = result {
            self.failure = Some(error);
        }
        result
    }
}
