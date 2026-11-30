//! Private process observations, never packet/delivery evidence. No global sink,
//! addresses, keys, plaintext, payload hashes or operator-provided event strings.
use super::rate_distortion::FiniteSamplerLaw;
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use std::fs::OpenOptions;
use std::{
    fs::File,
    io::{self, Write},
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
};
use tokio::time::Instant;

pub const SCHEMA: &str = "aegis.privacy-process-export";
pub const VERSION: u8 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportWork {
    PrivacyAgainstStatisticalInference,
    RateDistortionForEncryptedTraffic,
    MinimumEntropyCoupling,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportConfig {
    pub path: PathBuf,
    pub works: Vec<ExportWork>,
    pub max_bytes: u64,
}
impl ExportConfig {
    pub fn validate(&self) -> io::Result<()> {
        if self.path.as_os_str().is_empty()
            || !(1024..=536_870_912).contains(&self.max_bytes)
            || self.works.is_empty()
            || self.works.len() > 3
            || self
                .works
                .iter()
                .enumerate()
                .any(|(i, w)| self.works[..i].contains(w))
        {
            return Err(ExportError::Config.into());
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, thiserror::Error)]
pub enum ExportError {
    #[error("invalid research export configuration")]
    Config,
    #[error("research export file unavailable")]
    Open,
    #[error("research export byte limit reached")]
    Limit,
    #[error("research export write failed")]
    Write,
    #[error("research export stopped")]
    Stopped,
}
impl From<ExportError> for io::Error {
    fn from(value: ExportError) -> Self {
        io::Error::other(value)
    }
}

pub(crate) fn error(error: &io::Error) -> Option<ExportError> {
    error
        .get_ref()
        .and_then(|e| e.downcast_ref::<ExportError>())
        .copied()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Purpose {
    Adaptive,
    Tcp,
    Udp,
    PolicyAck,
    Cover,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case", deny_unknown_fields)]
pub enum Event {
    Started,
    /// The law is the actual 2^53 grid, not just optimizer probabilities.
    Sampler {
        profile: String,
        kernel: String,
        class: usize,
        purpose: Purpose,
        law: FiniteSamplerLaw,
    },
    Draw {
        record: u64,
        class: usize,
        read_bytes: usize,
        row: usize,
        action: usize,
    },
    /// Complete inner record write/flush, NOT a physical packet or delivery.
    Record {
        record: u64,
        received: bool,
        data_bytes: usize,
    },
    End {
        record: u64,
        received: bool,
    },
    CoverProfile {
        profile: String,
        horizon: usize,
        token_width: usize,
        capacity: usize,
        initial_state: usize,
        state_weights: Vec<Vec<u64>>,
        next_states: Vec<Vec<usize>>,
    },
    /// Public conditional state; no secret posterior masses or resolved bytes.
    Token {
        record: u64,
        received: bool,
        slot: usize,
        state: usize,
        token: usize,
    },
    CodecStep {
        record: u64,
        received: bool,
        slot: usize,
        state: usize,
        block: usize,
        resolved_blocks: usize,
        token: usize,
    },
    Decode {
        record: u64,
        data_bytes: usize,
    },
    Outcome {
        outcome: Outcome,
    },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Complete,
    Refused,
    Cancelled,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Row {
    pub schema: String,
    pub version: u8,
    pub work: ExportWork,
    pub domain: String,
    pub session: u64,
    pub sequence: u64,
    pub monotonic_ns: u64,
    pub direction: u8,
    pub observation: Event,
}
struct Sink {
    file: File,
    bytes: u64,
    sequence: u64,
    sessions: u64,
    failed: bool,
}
struct Inner {
    sink: Mutex<Sink>,
    origin: Instant,
    max_bytes: u64,
    works: Vec<ExportWork>,
}
#[derive(Clone)]
pub struct Exporter(Arc<Inner>);
impl Exporter {
    /// Must be called once, before listener readiness. Never follows/truncates an
    /// existing path, including symlinks. Unsupported permission platforms refuse.
    pub fn open(config: &ExportConfig) -> io::Result<Self> {
        crate::research_export::require_enabled()?;
        config.validate()?;
        #[cfg(not(unix))]
        return Err(ExportError::Open.into());
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&config.path)
                .map_err(|_| io::Error::from(ExportError::Open))?;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|_| io::Error::from(ExportError::Open))?;
            Ok(Self(Arc::new(Inner {
                sink: Mutex::new(Sink {
                    file,
                    bytes: 0,
                    sequence: 0,
                    sessions: 0,
                    failed: false,
                }),
                origin: Instant::now(),
                max_bytes: config.max_bytes,
                works: config.works.clone(),
            })))
        }
    }
    pub fn session(&self, work: ExportWork) -> io::Result<Session> {
        let mut sink = self.0.sink.lock().map_err(|_| ExportError::Stopped)?;
        if sink.failed {
            return Err(ExportError::Stopped.into());
        }
        if !self.0.works.contains(&work) {
            return Err(ExportError::Config.into());
        }
        let id = sink.sessions;
        sink.sessions = id.checked_add(1).ok_or(ExportError::Limit)?;
        let session = Session {
            exporter: self.clone(),
            id,
            work,
            terminal: Arc::new(AtomicBool::new(false)),
        };
        drop(sink);
        session.record(0, Event::Started)?;
        Ok(session)
    }
}

#[derive(Clone)]
pub struct Session {
    exporter: Exporter,
    id: u64,
    work: ExportWork,
    terminal: Arc<AtomicBool>,
}
impl Session {
    pub fn record(&self, direction: u8, observation: Event) -> io::Result<()> {
        let inner = &self.exporter.0;
        let mut sink = inner.sink.lock().map_err(|_| ExportError::Stopped)?;
        if sink.failed {
            return Err(ExportError::Stopped.into());
        }
        let outcome = matches!(observation, Event::Outcome { .. });
        if self.terminal.load(Ordering::Acquire) {
            return if outcome {
                Ok(())
            } else {
                Err(ExportError::Stopped.into())
            };
        }
        if direction > 1 {
            sink.failed = true;
            return Err(ExportError::Config.into());
        }
        let row = Row {
            schema: SCHEMA.into(),
            version: VERSION,
            work: self.work,
            domain: "inner_record".into(),
            session: self.id,
            sequence: sink.sequence,
            monotonic_ns: inner.origin.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64,
            direction,
            observation,
        };
        let result = (|| {
            let mut bytes = serde_json::to_vec(&row).map_err(|_| ExportError::Write)?;
            bytes.push(b'\n');
            let total = sink
                .bytes
                .checked_add(bytes.len() as u64)
                .ok_or(ExportError::Limit)?;
            if total > inner.max_bytes {
                return Err(ExportError::Limit);
            }
            sink.file
                .write_all(&bytes)
                .map_err(|_| ExportError::Write)?;
            sink.bytes = total;
            sink.sequence = sink.sequence.checked_add(1).ok_or(ExportError::Limit)?;
            if outcome {
                self.terminal.store(true, Ordering::Release);
            }
            Ok(())
        })();
        if result.is_err() {
            sink.failed = true;
        }
        result.map_err(Into::into)
    }
    pub fn guard(&self) -> SessionGuard {
        SessionGuard {
            session: self.clone(),
            finished: false,
        }
    }
    pub(crate) fn cancel_if_unfinished(&self) {
        let _ = self.record(
            0,
            Event::Outcome {
                outcome: Outcome::Cancelled,
            },
        );
    }
}
pub struct SessionGuard {
    session: Session,
    finished: bool,
}
impl SessionGuard {
    pub fn finish(&mut self, success: bool) -> io::Result<()> {
        self.finished = true;
        self.session.record(
            0,
            Event::Outcome {
                outcome: if success {
                    Outcome::Complete
                } else {
                    Outcome::Refused
                },
            },
        )
    }
}
impl Drop for SessionGuard {
    fn drop(&mut self) {
        if !self.finished {
            // Drop cannot return an error. record() poisons the shared exporter
            // on failure, so subsequent sessions cannot silently continue.
            let _ = self.session.record(
                0,
                Event::Outcome {
                    outcome: Outcome::Cancelled,
                },
            );
        }
    }
}

pub(crate) fn record(
    session: &Option<Session>,
    direction: u8,
    event: impl FnOnce() -> Event,
) -> io::Result<()> {
    if let Some(session) = session {
        session.record(direction, event())?;
    }
    Ok(())
}

#[derive(Clone)]
pub(crate) struct CodecExport {
    pub session: Session,
    pub direction: u8,
    pub record: u64,
    pub received: bool,
}
impl CodecExport {
    pub fn step(
        &self,
        slot: usize,
        state: usize,
        block: usize,
        resolved_blocks: usize,
        token: usize,
    ) -> io::Result<()> {
        self.session.record(
            self.direction,
            Event::CodecStep {
                record: self.record,
                received: self.received,
                slot,
                state,
                block,
                resolved_blocks,
                token,
            },
        )
    }
}
