//! Explicit, bounded process observations. These are inner records/local I/O,
//! never IP packets or evidence of installation/peer application delivery.
//! No environment variable, address, payload, key or free-form diagnostic text
//! is accepted by the event schema. A failed sink is permanently poisoned.
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs::File,
    io::{self, Write},
    path::PathBuf,
    sync::{Arc, Mutex, OnceLock},
};
use tokio::time::Instant;

pub const SCHEMA: &str = "aegis.research.shaping";
pub const VERSION: u8 = 1;

/// Reject explicit research configuration in ordinary installer/package builds.
pub fn deserialize_enabled<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    let value = Option::<T>::deserialize(deserializer)?;
    if value.is_some() && !cfg!(feature = "research-export") {
        return Err(serde::de::Error::custom(
            "research export requires the non-default Cargo feature research-export",
        ));
    }
    Ok(value)
}

pub fn require_enabled() -> io::Result<()> {
    if cfg!(any(feature = "research-export", test)) {
        Ok(())
    } else {
        Err(io::Error::other(
            "research export requires the non-default Cargo feature research-export",
        ))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResearchWork {
    BitTraps,
    NetShaper,
    NetworkCalculus,
    PoissonPacketChannels,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportConfig {
    pub path: PathBuf,
    pub works: Vec<ResearchWork>,
    pub max_bytes: u64,
}
impl ExportConfig {
    /// Reject an unusable sink before any file is created.
    pub fn validate(&self) -> io::Result<()> {
        let works: BTreeSet<_> = self.works.iter().copied().collect();
        if self.path.as_os_str().is_empty()
            || works.is_empty()
            || works.len() != self.works.len()
            || self.max_bytes == 0
            || self.max_bytes > 512 * 1024 * 1024
        {
            return Err(ExportError::InvalidConfig.into());
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResearchConfig {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_enabled"
    )]
    pub export: Option<ExportConfig>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportError {
    InvalidConfig,
    InvalidEvent,
    Open,
    Capacity,
    Write,
    Poisoned,
    AlreadyConfigured,
}
impl std::fmt::Display for ExportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "research export {self:?}")
    }
}
impl std::error::Error for ExportError {}
impl From<ExportError> for io::Error {
    fn from(e: ExportError) -> Self {
        io::Error::other(e)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Boundary {
    Accepted,
    Admitted,
    Flushed,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PoissonPhase {
    SourceArrival,
    SourceEof,
    ReceiverArrival,
    Delivered,
    OriginalDeparture,
    Inserted,
    ControlDecoded,
    Terminal,
    CountAck,
    DecodeAck,
    TimingService,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Complete,
    Incomplete,
    Aborted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    Timeout,
    InvalidData,
    UnexpectedEof,
    PermissionDenied,
    Other,
}
impl From<io::ErrorKind> for FailureKind {
    fn from(kind: io::ErrorKind) -> Self {
        match kind {
            io::ErrorKind::TimedOut => Self::Timeout,
            io::ErrorKind::InvalidData => Self::InvalidData,
            io::ErrorKind::UnexpectedEof => Self::UnexpectedEof,
            io::ErrorKind::PermissionDenied => Self::PermissionDenied,
            _ => Self::Other,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Event {
    Failure {
        reason: FailureKind,
    },
    Trial {
        profile: [u8; 32],
        role: crate::shaping_lifecycle::Role,
    },
    Attempt {
        trial: u64,
        retry: u32,
    },
    PeerSession {
        /// Domain-separated digest of the existing authenticated contributions.
        /// A matching tag is NOT independent peer/capture custody.
        tag: [u8; 32],
    },
    Session {
        attempt: u64,
    },
    Direction {
        session: u64,
        direction: crate::shaping_lifecycle::Direction,
        reservation: Option<u64>,
    },
    Reservation {
        attempt: Option<u64>,
        profile: [u8; 32],
    },
    LifecycleEnd {
        outcome: Outcome,
    },
    /// No invented EOF/tail counters when cancellation prevents observation.
    Aborted,
    Begin {
        slots: u32,
        epochs: u32,
        queue_cap: usize,
        release_cap: usize,
    },
    Charge {
        epoch: u32,
        slot: u32,
        charged_n: String,
        charged_d: String,
    },
    Sample {
        epoch: u32,
        slot: u32,
        noise: Option<i64>,
        service: Option<usize>,
        fuel_used: u64,
        outcome: Outcome,
    },
    Input {
        epoch: u32,
        slot: u32,
        bytes: usize,
        pending: usize,
        source_eof: bool,
    },
    Slot {
        epoch: u32,
        slot: u32,
        before: usize,
        arrival: usize,
        query: usize,
        noise: Option<i64>,
        release: usize,
        real: usize,
        padding: usize,
        pending: usize,
        source_eof: bool,
        charged_n: String,
        charged_d: String,
    },
    Range {
        boundary: Boundary,
        offset: u64,
        bytes: u64,
        residence_cap_ns: u64,
    },
    Budget {
        scope_id: [u8; 32],
        epochs: u32,
        directions: u8,
        slots: u32,
        reserved_releases: u32,
        charged_n: String,
        charged_d: String,
        admitted: bool,
    },
    Poisson {
        phase: PoissonPhase,
        index: u64,
        bytes: u64,
        records: u64,
        lateness_ns: u64,
    },
    TimingService {
        block: u16,
        index: u64,
        bytes: u64,
        arrival_ns: u64,
        nominal_ns: u64,
        admitted_ns: u64,
        started_ns: u64,
        completed_ns: u64,
        lateness_ns: u64,
    },
    TimingReceived {
        index: u64,
        bytes: u64,
        arrival_ns: u64,
    },
    /// Process-local collector/delivery relationship, not peer attestation.
    PoissonLink {
        collector_stream: u64,
    },
    /// Process-local native TLS control -> UDP owner/delivery association.
    /// Neither this ID nor the role attests the remote process identity.
    PoissonNativeStarted {
        sender: bool,
    },
    PoissonProfile {
        descriptor_sha256: [u8; 32],
    },
    PoissonOwnerLink {
        owner_stream: u64,
    },
    TimingCollectorStarted,
    /// A recv/validation/cap failure. This is the byte count returned by the
    /// local syscall (if any), not the length of a possibly truncated IP packet.
    TimingCollectorReadFailed {
        observed_bytes: Option<u64>,
    },
    TimingSource {
        index: u64,
        bytes: u64,
        arrival_ns: u64,
    },
    End {
        outcome: Outcome,
        source_eof: bool,
        pending: usize,
    },
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportRow {
    pub schema: String,
    pub version: u8,
    pub work: ResearchWork,
    pub stream: u64,
    pub sequence: u64,
    pub monotonic_ns: u64,
    pub event: Event,
}

#[derive(Clone)]
pub struct Exporter(Arc<Mutex<Sink>>);
struct Sink {
    file: File,
    works: BTreeSet<ResearchWork>,
    origin: Instant,
    written: u64,
    cap: u64,
    next_stream: u64,
    error: Option<ExportError>,
    /// Test-only delay before a successful write. Production builds omit it.
    #[cfg(test)]
    write_stall: std::time::Duration,
}
static PROCESS: OnceLock<Exporter> = OnceLock::new();
pub fn configure(config: &ResearchConfig) -> io::Result<()> {
    if let Some(config) = &config.export {
        if PROCESS.get().is_some() {
            return Err(ExportError::AlreadyConfigured.into());
        }
        PROCESS
            .set(Exporter::open(config)?)
            .map_err(|_| io::Error::from(ExportError::AlreadyConfigured))?;
    }
    Ok(())
}
pub fn process() -> Option<Exporter> {
    PROCESS.get().cloned()
}
impl Exporter {
    pub(crate) fn same_sink(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
    pub fn open(config: &ExportConfig) -> io::Result<Self> {
        require_enabled()?;
        config.validate()?;
        // create_new refuses existing paths (including symlinks). Never truncate.
        // Non-Unix lacks an equivalent 0600 guarantee: refuse rather than weaken it.
        #[cfg(all(not(unix), not(test)))]
        return Err(ExportError::Open.into());
        #[cfg(any(unix, test))]
        {
            use std::fs::OpenOptions;
            #[cfg(unix)]
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let works: BTreeSet<_> = config.works.iter().copied().collect();
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            options.mode(0o600);
            let file = options
                .open(&config.path)
                .map_err(|_| io::Error::from(ExportError::Open))?;
            #[cfg(unix)]
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|_| io::Error::from(ExportError::Open))?;
            Ok(Self(Arc::new(Mutex::new(Sink {
                file,
                works,
                origin: Instant::now(),
                written: 0,
                cap: config.max_bytes,
                next_stream: 0,
                error: None,
                #[cfg(test)]
                write_stall: std::time::Duration::ZERO,
            }))))
        }
    }
    /// Delay the next successful record write on this sink. The first write
    /// clears it. Unit tests use this to prove a slow flush cannot move a
    /// protocol byte.
    #[cfg(test)]
    pub fn stall_next_write(&self, stall: std::time::Duration) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).write_stall = stall;
    }
    pub fn trace(&self, work: ResearchWork) -> io::Result<Option<Trace>> {
        let mut s = self
            .0
            .lock()
            .map_err(|_| io::Error::from(ExportError::Poisoned))?;
        if let Some(e) = s.error {
            return Err(e.into());
        }
        if !s.works.contains(&work) {
            return Ok(None);
        }
        let stream = s.next_stream;
        s.next_stream = stream.checked_add(1).ok_or(ExportError::Capacity)?;
        Ok(Some(Trace {
            export: self.clone(),
            work,
            stream,
            sequence: 0,
            ended: false,
        }))
    }
}
pub struct Trace {
    export: Exporter,
    work: ResearchWork,
    stream: u64,
    sequence: u64,
    ended: bool,
}
impl Trace {
    pub(crate) fn check_sink(&self) -> io::Result<()> {
        let sink = self
            .export
            .0
            .lock()
            .map_err(|_| io::Error::from(ExportError::Poisoned))?;
        match sink.error {
            Some(error) => Err(error.into()),
            None => Ok(()),
        }
    }
    pub fn stream_id(&self) -> u64 {
        self.stream
    }

    pub fn id(&self) -> u64 {
        self.stream
    }
    pub fn optional(export: Option<&Exporter>, work: ResearchWork) -> io::Result<Option<Self>> {
        export
            .map(|e| e.trace(work))
            .transpose()
            .map(Option::flatten)
    }
    pub fn record(&mut self, event: Event) -> io::Result<()> {
        self.record_at(event, Instant::now())
    }
    pub fn record_at(&mut self, event: Event, now: Instant) -> io::Result<()> {
        let mut s = self
            .export
            .0
            .lock()
            .map_err(|_| io::Error::from(ExportError::Poisoned))?;
        if let Some(e) = s.error {
            return Err(e.into());
        }
        if let Event::Charge {
            charged_n,
            charged_d,
            ..
        }
        | Event::Slot {
            charged_n,
            charged_d,
            ..
        }
        | Event::Budget {
            charged_n,
            charged_d,
            ..
        } = &event
        {
            let canonical = |value: &str| {
                !value.is_empty()
                    && (value.len() == 1 || !value.starts_with('0'))
                    && value.bytes().all(|b| b.is_ascii_digit())
                    && value.parse::<u128>().is_ok()
            };
            if !canonical(charged_n) || !canonical(charged_d) || charged_d == "0" {
                s.error = Some(ExportError::InvalidEvent);
                return Err(ExportError::InvalidEvent.into());
            }
        }
        let end = matches!(
            event,
            Event::End { .. } | Event::LifecycleEnd { .. } | Event::Aborted
        );
        let row = ExportRow {
            schema: SCHEMA.into(),
            version: VERSION,
            work: self.work,
            stream: self.stream,
            sequence: self.sequence,
            monotonic_ns: now
                .saturating_duration_since(s.origin)
                .as_nanos()
                .min(u128::from(u64::MAX)) as u64,
            event,
        };
        let mut bytes =
            serde_json::to_vec(&row).map_err(|_| io::Error::from(ExportError::Write))?;
        bytes.push(b'\n');
        if s.written
            .checked_add(bytes.len() as u64)
            .is_none_or(|n| n > s.cap)
        {
            s.error = Some(ExportError::Capacity);
            return Err(ExportError::Capacity.into());
        }
        #[cfg(test)]
        if !s.write_stall.is_zero() {
            let stall = s.write_stall;
            s.write_stall = std::time::Duration::ZERO;
            std::thread::sleep(stall);
        }
        if s.file
            .write_all(&bytes)
            .and_then(|()| s.file.flush())
            .is_err()
        {
            s.error = Some(ExportError::Write);
            return Err(ExportError::Write.into());
        }
        s.written += bytes.len() as u64;
        self.sequence += 1;
        self.ended |= end;
        Ok(())
    }
    pub fn emit(trace: &mut Option<Self>, event: impl FnOnce() -> Event) -> io::Result<()> {
        if let Some(trace) = trace {
            trace.record(event())?;
        }
        Ok(())
    }
}
impl Drop for Trace {
    fn drop(&mut self) {
        if !self.ended {
            // Cancellation/error prefix is retained; a failed write poisons the
            // process sink. This Drop never turns a failed operation into success.
            let _ = self.record(Event::Aborted);
        }
    }
}

#[cfg(test)]
mod feature_tests {
    #[test]
    fn explicit_research_config_requires_nondefault_feature() {
        let documents = [
            r#"[export]
path = "/private/shaping.jsonl"
works = ["bit_traps"]
max_bytes = 65536
"#,
            r#"[routing]
path = "/private/routing.jsonl"
works = ["non_stationary_bandits"]
max_bytes = 65536
"#,
        ];
        for document in documents {
            let result = toml::from_str::<crate::config_types::ResearchSettings>(document);
            if cfg!(feature = "research-export") {
                assert!(result.is_ok(), "{result:?}");
            } else {
                assert!(result.unwrap_err().to_string().contains("research-export"));
            }
        }
    }
}
