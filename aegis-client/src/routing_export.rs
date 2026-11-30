//! CLI-owned optional research sink. Failed writes wake the process supervisor;
//! the same typed error is returned by every subsequent routing boundary.
use aegis_core::routing_export::{
    DialStage, ExportConfig, ExportError, Exporter, RoutingEvent, Work,
};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex, OnceLock,
};
use std::time::Instant;

static ACTIVE: OnceLock<Arc<RoutingExport>> = OnceLock::new();
static FAILURE: OnceLock<tokio::sync::watch::Sender<Option<ExportError>>> = OnceLock::new();

tokio::task_local! {
    static DIAL_OWNER: crate::endpoint_learner::AttemptTicket;
}

/// Scoped to the caller's existing future; no task, socket, RNG or timer is
/// created. Spawned warming/probe tasks deliberately do not inherit this owner.
pub fn within_attempt<'a, F: std::future::Future + 'a>(
    ticket: &'a crate::endpoint_learner::AttemptTicket,
    future: F,
) -> impl std::future::Future<Output = F::Output> + 'a {
    let future = Box::pin(future);
    async move {
        if ticket.export_binding().is_none() {
            return future.await;
        }
        DIAL_OWNER.scope(ticket.clone(), future).await
    }
}

/// One observed invocation of TCP connect. Cancellation retains its terminal
/// prefix where the sink is writable; missing terminals must refuse offline.
pub struct DialObservation {
    export: Arc<RoutingExport>,
    context: u64,
    endpoint: usize,
    attempt: u64,
    dial: u64,
    deadline: tokio::time::Instant,
    finished: bool,
}

impl DialObservation {
    pub fn begin() -> Result<Option<Self>, ExportError> {
        DIAL_OWNER
            .try_with(|ticket| {
                let Some((export, context, endpoint, attempt)) = ticket.export_binding() else {
                    return Ok(None);
                };
                let observation = Self {
                    dial: export.next_dial.fetch_add(1, Ordering::Relaxed),
                    export,
                    context,
                    endpoint,
                    attempt,
                    deadline: ticket.deadline(),
                    finished: false,
                };
                observation.record(DialStage::Started)?;
                Ok(Some(observation))
            })
            .unwrap_or(Ok(None))
    }

    fn record(&self, stage: DialStage) -> Result<(), ExportError> {
        let remaining_ns = u64::try_from(
            self.deadline
                .saturating_duration_since(tokio::time::Instant::now())
                .as_nanos(),
        )
        .map_err(|_| ExportError::State)?;
        self.export.record(
            Work::NonStationaryBandits,
            self.context,
            &RoutingEvent::Dial {
                endpoint: self.endpoint,
                attempt: self.attempt,
                dial: self.dial,
                stage,
                remaining_ns,
            },
        )
    }

    pub fn finish(mut self, connected: bool) -> Result<(), ExportError> {
        self.finished = true;
        self.record(if connected {
            DialStage::Connected
        } else {
            DialStage::Failed
        })
    }
}

impl Drop for DialObservation {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.record(DialStage::Cancelled);
        }
    }
}

fn failure_channel() -> &'static tokio::sync::watch::Sender<Option<ExportError>> {
    FAILURE.get_or_init(|| tokio::sync::watch::channel(None).0)
}
pub async fn failed() -> ExportError {
    let mut receiver = failure_channel().subscribe();
    loop {
        if let Some(error) = *receiver.borrow_and_update() {
            return error;
        }
        if receiver.changed().await.is_err() {
            return ExportError::State;
        }
    }
}
pub fn active() -> Option<Arc<RoutingExport>> {
    ACTIVE.get().cloned()
}
pub fn initialize(settings: &aegis_core::Settings) -> Result<(), ExportError> {
    // Shaping's `[research.export]` is a different sink and must not open this file.
    let Some(export) = settings
        .research
        .as_ref()
        .and_then(|research| research.routing.as_ref())
    else {
        return Ok(());
    };
    let policy = settings
        .relay
        .endpoint_bandit
        .as_ref()
        .ok_or(ExportError::Config)?;
    if !matches!(settings.mode, aegis_core::Mode::Relay)
        || (export
            .works
            .iter()
            .any(|work| *work != Work::NonStationaryBandits)
            && policy.dependency_policy.is_none())
    {
        return Err(ExportError::Config);
    }
    let sink = Arc::new(RoutingExport::open(export)?);
    ACTIVE.set(sink).map_err(|_| ExportError::State)
}

pub struct RoutingExport {
    sink: Mutex<Exporter>,
    origin: Instant,
    next_context: AtomicU64,
    next_attempt: AtomicU64,
    next_dial: AtomicU64,
    failure: Mutex<Option<ExportError>>,
}
impl RoutingExport {
    pub(crate) fn fail(&self, error: ExportError) {
        if let Ok(mut failure) = self.failure.lock() {
            *failure = Some(error);
        }
        if ACTIVE
            .get()
            .is_some_and(|active| std::ptr::eq(active.as_ref(), self))
        {
            failure_channel().send_replace(Some(error));
        }
    }
    pub fn open(config: &ExportConfig) -> Result<Self, ExportError> {
        Ok(Self {
            sink: Mutex::new(Exporter::open(config)?),
            origin: Instant::now(),
            next_context: AtomicU64::new(0),
            next_attempt: AtomicU64::new(0),
            next_dial: AtomicU64::new(0),
            failure: Mutex::new(None),
        })
    }
    pub fn context(&self) -> u64 {
        self.next_context.fetch_add(1, Ordering::Relaxed)
    }
    pub fn attempt(&self) -> u64 {
        self.next_attempt.fetch_add(1, Ordering::Relaxed)
    }
    pub fn check(&self) -> Result<(), ExportError> {
        match *self.failure.lock().map_err(|_| ExportError::State)? {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
    pub fn record(
        &self,
        work: Work,
        context: u64,
        event: &RoutingEvent,
    ) -> Result<(), ExportError> {
        self.check()?;
        let result = (|| {
            let mut sink = self.sink.lock().map_err(|_| ExportError::State)?;
            // Clock sampled under the sink lock: concurrent notifications cannot
            // reorder timestamps. No RNG, network or wall-clock read.
            let ns =
                u64::try_from(self.origin.elapsed().as_nanos()).map_err(|_| ExportError::State)?;
            sink.record(work, context, ns, event)
        })();
        if let Err(error) = result {
            self.fail(error);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        endpoint_learner::{EndpointLearner, Registry},
        relay_endpoint_policy::EndpointId,
    };
    use aegis_core::{
        brain::{recent_routes::paper_bandit::PaperAlgorithm, AttemptEvidence},
        routing_export::{EstablishmentBoundary, Record},
        RelayEndpointBanditSettings,
    };
    use std::time::Duration;

    fn learner(export: Arc<RoutingExport>) -> EndpointLearner {
        let policy = RelayEndpointBanditSettings {
            algorithm: PaperAlgorithm::SlidingWindow {
                rounds: 16,
                xi: 1.0,
            },
            max_profiles: 4,
            max_contexts_per_profile: 4,
            pre_auth_block_ms: 1000,
            dependency_policy: None,
            topology_snapshot: None,
        };
        let state = Registry::default()
            .admit([1; 32], [2; 32], &policy)
            .unwrap();
        EndpointLearner::from_admitted(
            state,
            vec![EndpointId(0)],
            policy,
            [1; 32],
            tokio::time::Instant::now() + Duration::from_secs(30),
            1,
        )
        .with_research_export(export)
    }

    #[tokio::test]
    async fn attempt_scope_boxes_large_inputs_before_their_first_poll() {
        let dir = tempfile::tempdir().unwrap();
        let export = Arc::new(
            RoutingExport::open(&ExportConfig {
                path: dir.path().join("size.jsonl"),
                max_bytes: 65536,
                works: vec![Work::NonStationaryBandits],
            })
            .unwrap(),
        );
        let learner = learner(export);
        let ticket = learner
            .begin_attempt(EndpointId(0), learner.deadline())
            .unwrap();
        let large = [7u8; 65536];
        let future = within_attempt(&ticket, async move {
            std::future::pending::<()>().await;
            std::hint::black_box(large)
        });
        assert!(std::mem::size_of_val(&future) < 1024);
    }

    fn records(path: &std::path::Path) -> Vec<Record> {
        std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[tokio::test(start_paused = true)]
    async fn scoped_real_socket_keeps_numeric_dial_and_cancellation_population() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("socket.jsonl");
        let export = Arc::new(
            RoutingExport::open(&ExportConfig {
                path: path.clone(),
                max_bytes: 65536,
                works: vec![Work::NonStationaryBandits],
            })
            .unwrap(),
        );
        let learner = learner(export);
        learner.rank(&[EndpointId(0)], Instant::now()).unwrap();
        let ticket = learner
            .begin_attempt(EndpointId(0), learner.deadline())
            .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (connected, accepted) = tokio::join!(
            within_attempt(&ticket, async {
                let dial = DialObservation::begin().unwrap().unwrap();
                let stream = tokio::net::TcpStream::connect(address).await.unwrap();
                dial.finish(true).unwrap();
                stream
            }),
            listener.accept()
        );
        let accepted = accepted.unwrap();
        assert_eq!(connected.local_addr().unwrap(), accepted.1);
        ticket.observe(AttemptEvidence::Cancelled);
        drop(ticket);

        let abandoned = learner
            .begin_attempt(EndpointId(0), learner.deadline())
            .unwrap();
        within_attempt(&abandoned, async {
            let _dial = DialObservation::begin().unwrap().unwrap();
            tokio::time::advance(Duration::from_secs(1)).await;
            // Equivalent to dropping a pending connect future: no result is
            // invented and no application success is promoted from this prefix.
        })
        .await;
        drop(abandoned);
        let rows = records(&path);
        let stages: Vec<_> = rows
            .iter()
            .filter_map(|row| match row.observation {
                RoutingEvent::Dial { stage, .. } => Some(stage),
                _ => None,
            })
            .collect();
        assert_eq!(
            stages,
            vec![
                DialStage::Started,
                DialStage::Connected,
                DialStage::Started,
                DialStage::Cancelled
            ]
        );
        assert_eq!(
            rows.iter()
                .filter(|r| matches!(r.observation, RoutingEvent::Abandoned { .. }))
                .count(),
            1
        );
        assert_eq!(learner.state().lock().unwrap().estimator.rounds(), 0);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("127.0.0.1"));
        assert!(!text.contains(&address.to_string()));
    }

    #[tokio::test]
    async fn concurrent_last_owner_drop_records_once_and_settled_drop_is_inert() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("owners.jsonl");
        let export = Arc::new(
            RoutingExport::open(&ExportConfig {
                path: path.clone(),
                max_bytes: 65536,
                works: vec![Work::NonStationaryBandits],
            })
            .unwrap(),
        );
        let learner = learner(export);
        learner.rank(&[EndpointId(0)], Instant::now()).unwrap();
        let ticket = learner
            .begin_attempt(EndpointId(0), learner.deadline())
            .unwrap();
        let clone = ticket.clone();
        std::thread::scope(|scope| {
            let barrier = Arc::new(std::sync::Barrier::new(2));
            for ticket in [ticket, clone] {
                let barrier = barrier.clone();
                scope.spawn(move || {
                    barrier.wait();
                    drop(ticket);
                });
            }
        });
        let settled = learner
            .begin_attempt(EndpointId(0), learner.deadline())
            .unwrap();
        settled
            .establishment_boundary(EstablishmentBoundary::InnerAuthenticated)
            .unwrap();
        settled
            .establishment_boundary(EstablishmentBoundary::OpenAccepted)
            .unwrap();
        // An Open ACK alone remains non-rewarding.
        assert_eq!(learner.state().lock().unwrap().estimator.rounds(), 0);
        settled.accepted_sent();
        settled.observed_response();
        drop(settled);
        let rows = records(&path);
        assert_eq!(
            rows.iter()
                .filter(|r| matches!(r.observation, RoutingEvent::Abandoned { .. }))
                .count(),
            1
        );
        assert_eq!(
            rows.iter()
                .filter(|r| matches!(
                    r.observation,
                    RoutingEvent::Outcome {
                        reward: Some(1),
                        ..
                    }
                ))
                .count(),
            1
        );
        assert_eq!(learner.state().lock().unwrap().estimator.rounds(), 1);
    }

    #[tokio::test]
    async fn contended_abandonment_keeps_client_alive_without_deadlocking_or_reward() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("contended.jsonl");
        let export = Arc::new(
            RoutingExport::open(&ExportConfig {
                path: path.clone(),
                max_bytes: 65536,
                works: vec![Work::NonStationaryBandits],
            })
            .unwrap(),
        );
        let learner = learner(export.clone());
        let ticket = learner
            .begin_attempt(EndpointId(0), learner.deadline())
            .unwrap();
        let state = learner.state().lock().unwrap();
        let clone = ticket.clone();
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            for ticket in [ticket, clone] {
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    drop(ticket);
                });
            }
        });
        assert_eq!(export.check(), Ok(()));
        assert_eq!(state.estimator.rounds(), 0);
        assert_eq!(
            records(&path)
                .iter()
                .filter(|r| matches!(r.observation, RoutingEvent::Abandoned { round: 0, .. }))
                .count(),
            1
        );
    }
}

#[cfg(test)]
#[path = "routing_export/native_wire_tests.rs"]
mod native_wire_tests;
