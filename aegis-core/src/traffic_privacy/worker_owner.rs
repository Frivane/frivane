//! The original shaper JoinHandle has one result consumer and an explicit
//! outer cancellation owner. No proxy task, runtime global or reaper is used.
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{Arc, Mutex, OnceLock},
    task::{Context, Poll},
};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    task::{JoinError, JoinHandle},
    time::{timeout_at, Instant},
};

/// Audit 35: process-wide bound on authenticated shaping workers (one per
/// adaptive, Liu, cover, NetShaper, BitTraps or paced session) and on their
/// configured duplex buffer caps. Shared session gates bound sessions per
/// transport; this bounds the aggregate worker tasks and buffer heap of every
/// path in the process, client and server. Taken before spawn; a refusal is
/// a failed session, never an unshaped fallback.
const MAX_AUTHENTICATED_SHAPING_WORKERS: usize = 4096;
const MAX_AUTHENTICATED_SHAPING_BUFFER_BYTES: usize = 1024 * 1024 * 1024;
const RESERVATION_UNIT: usize = 1024;

#[derive(Clone)]
pub struct ShapingAdmission {
    workers: Arc<Semaphore>,
    buffer_units: Arc<Semaphore>,
    #[cfg_attr(not(test), allow(dead_code))]
    worker_limit: usize,
}

struct ShapingReservation {
    _worker: OwnedSemaphorePermit,
    _buffer: OwnedSemaphorePermit,
}

impl ShapingAdmission {
    pub fn new(worker_limit: usize, buffer_bytes: usize) -> Self {
        Self {
            workers: Arc::new(Semaphore::new(worker_limit)),
            buffer_units: Arc::new(Semaphore::new(buffer_bytes / RESERVATION_UNIT)),
            worker_limit,
        }
    }

    fn global() -> Self {
        static GLOBAL: OnceLock<ShapingAdmission> = OnceLock::new();
        GLOBAL
            .get_or_init(|| {
                Self::new(
                    MAX_AUTHENTICATED_SHAPING_WORKERS,
                    MAX_AUTHENTICATED_SHAPING_BUFFER_BYTES,
                )
            })
            .clone()
    }

    fn try_reserve(&self, buffer_bytes: usize) -> io::Result<ShapingReservation> {
        let refused = || {
            io::Error::new(
                io::ErrorKind::WouldBlock,
                "authenticated shaping capacity exhausted",
            )
        };
        let units =
            u32::try_from(buffer_bytes.div_ceil(RESERVATION_UNIT).max(1)).map_err(|_| refused())?;
        let worker = self
            .workers
            .clone()
            .try_acquire_owned()
            .map_err(|_| refused())?;
        let buffer = self
            .buffer_units
            .clone()
            .try_acquire_many_owned(units)
            .map_err(|_| refused())?;
        Ok(ShapingReservation {
            _worker: worker,
            _buffer: buffer,
        })
    }

    #[cfg(test)]
    pub(crate) fn active_workers(&self) -> usize {
        self.worker_limit - self.workers.available_permits()
    }
}

#[derive(Clone, Copy, Debug)]
enum Terminal {
    Success,
    WorkerError(io::ErrorKind),
    Cancelled,
    Panic,
}
struct State<T> {
    handle: Option<JoinHandle<io::Result<T>>>,
    terminal: Option<Terminal>,
}
struct Shared<T>(Mutex<State<T>>);

fn terminal<T>(result: &Result<io::Result<T>, JoinError>) -> Terminal {
    match result {
        Ok(Ok(_)) => Terminal::Success,
        Ok(Err(error)) => Terminal::WorkerError(error.kind()),
        Err(error) if error.is_cancelled() => Terminal::Cancelled,
        Err(_) => Terminal::Panic,
    }
}
trait Control: Send + Sync {
    fn abort(&self);
    fn poll_terminal(&self, cx: &mut Context<'_>) -> Poll<Terminal>;
    fn observed(&self) -> Option<Terminal>;
}
impl<T: Send + 'static> Control for Shared<T> {
    fn abort(&self) {
        let state = self.0.lock().unwrap_or_else(|error| error.into_inner());
        if let Some(handle) = &state.handle {
            handle.abort();
        }
    }
    fn poll_terminal(&self, cx: &mut Context<'_>) -> Poll<Terminal> {
        let mut state = self.0.lock().unwrap_or_else(|error| error.into_inner());
        if let Some(value) = state.terminal {
            return Poll::Ready(value);
        }
        let result = match state.handle.as_mut() {
            Some(handle) => match Pin::new(handle).poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(result) => result,
            },
            None => return Poll::Ready(Terminal::Panic),
        };
        let value = terminal(&result);
        state.handle = None;
        state.terminal = Some(value);
        // The cancelled forwarding future no longer consumes these typed stats.
        // Dropping the real JoinHandle output happens only after Ready.
        drop(state);
        drop(result);
        Poll::Ready(value)
    }
    fn observed(&self) -> Option<Terminal> {
        self.0
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .terminal
    }
}

pub(crate) struct SharedWorker<T: Send + 'static>(Arc<Shared<T>>);
impl<T: Send + 'static> SharedWorker<T> {
    pub(crate) fn abort(&self) {
        self.0.abort();
    }
}
impl<T: Send + 'static> Future for SharedWorker<T> {
    type Output = Result<io::Result<T>, JoinError>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut state = self.0 .0.lock().unwrap_or_else(|error| error.into_inner());
        let result = match state.handle.as_mut() {
            Some(handle) => match Pin::new(handle).poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(result) => result,
            },
            None => {
                return Poll::Ready(Ok(Err(io::Error::other("shaper result already consumed"))))
            }
        };
        state.terminal = Some(terminal(&result));
        state.handle = None;
        Poll::Ready(result)
    }
}
impl<T: Send + 'static> Drop for SharedWorker<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct OwnerState {
    closed: bool,
    admission: Option<ShapingAdmission>,
    workers: Vec<Arc<dyn Control>>,
    service: Option<super::service_observation::ServiceWitness>,
    channel: Option<super::channel_calibration::ReadBinObserver>,
    shaping: Option<super::shaping_observation::LocalShapingObserver>,
    shaping_export: Option<crate::research_export::Exporter>,
    privacy_export: Option<super::research_export::Session>,
}
/// Explicit outer join authority for the one admitted shaping owner.
/// Drop requests abort only; callers must await cancel_and_join_until for proof.
pub struct ShapingCleanupOwner(
    Mutex<OwnerState>,
    Option<super::privacy_budget::GaussianBudget>,
);
impl Default for ShapingCleanupOwner {
    fn default() -> Self {
        Self::new()
    }
}
impl ShapingCleanupOwner {
    pub fn new() -> Self {
        Self(
            Mutex::new(OwnerState {
                closed: false,
                admission: None,
                workers: Vec::with_capacity(1),
                service: None,
                channel: None,
                shaping: None,
                shaping_export: None,
                privacy_export: None,
            }),
            None,
        )
    }
    /// Clone one scope across retry/connection owners; never reconstruct it for
    /// each attempt. The scope's fresh identity changes on a process restart.
    pub fn with_privacy_budget(budget: super::privacy_budget::GaussianBudget) -> Self {
        let mut owner = Self::new();
        owner.1 = Some(budget);
        owner
    }
    pub fn privacy_budget(&self) -> Option<&super::privacy_budget::GaussianBudget> {
        self.1.as_ref()
    }
    /// Explicit shaping sink for Network Calculus traces. Native binaries use
    /// the process config; this does not open the relay privacy session.
    pub fn with_shaping_export(export: crate::research_export::Exporter) -> Self {
        let owner = Self::new();
        owner
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .shaping_export = Some(export);
        owner
    }
    pub(crate) fn shaping_export(&self) -> Option<crate::research_export::Exporter> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .shaping_export
            .clone()
    }
    /// Relay-only privacy observation. No session is constructed by default.
    pub fn with_privacy_export(session: super::research_export::Session) -> Self {
        let owner = Self::new();
        owner
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .privacy_export = Some(session);
        owner
    }
    pub(crate) fn privacy_export(&self) -> Option<super::research_export::Session> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .privacy_export
            .clone()
    }
    /// Measurement-only opt-in. No observer is installed by default.
    pub fn with_local_observer(observer: super::shaping_observation::LocalShapingObserver) -> Self {
        let owner = Self::new();
        owner.0.lock().unwrap_or_else(|e| e.into_inner()).shaping = Some(observer);
        owner
    }
    pub(crate) fn local_observer(
        &self,
    ) -> Option<super::shaping_observation::LocalShapingObserver> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .shaping
            .clone()
    }
    /// Charge this owner's worker to `admission` instead of the process-wide
    /// owner, for example a separately budgeted listener.
    pub fn with_shaping_admission(self, admission: ShapingAdmission) -> Self {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).admission = Some(admission);
        self
    }
    fn shaping_admission(&self) -> Option<ShapingAdmission> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .admission
            .clone()
    }
    /// Explicit per-session private calibration; absent adds no read accounting.
    pub fn with_channel_observation(observer: super::channel_calibration::ReadBinObserver) -> Self {
        let owner = Self::new();
        owner.0.lock().unwrap_or_else(|e| e.into_inner()).channel = Some(observer);
        owner
    }
    pub(crate) fn channel_observer(&self) -> Option<super::channel_calibration::ReadBinObserver> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .channel
            .clone()
    }
    fn register<T: Send + 'static>(
        &self,
        future: impl Future<Output = io::Result<T>> + Send + 'static,
    ) -> io::Result<SharedWorker<T>> {
        let mut owner = self.0.lock().unwrap_or_else(|error| error.into_inner());
        if owner.closed || !owner.workers.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "shaping cleanup owner closed or full",
            ));
        }
        let shared = Arc::new(Shared(Mutex::new(State {
            handle: Some(tokio::spawn(future)),
            terminal: None,
        })));
        owner.workers.push(shared.clone());
        Ok(SharedWorker(shared))
    }
    pub fn observation(&self) -> CleanupObservation {
        let owner = self.0.lock().unwrap_or_else(|error| error.into_inner());
        let mut result = CleanupObservation {
            registered: owner.workers.len(),
            joined: 0,
            worker_error: None,
            panicked: false,
            service: owner.service.as_ref().map(|w| w.snapshot()),
        };
        for worker in &owner.workers {
            if let Some(value) = worker.observed() {
                result.joined += 1;
                match value {
                    Terminal::WorkerError(kind) => result.worker_error = Some(kind),
                    Terminal::Panic => result.panicked = true,
                    _ => {}
                }
            }
        }
        result
    }
    pub(crate) fn observe_service(
        &self,
        witness: super::service_observation::ServiceWitness,
    ) -> io::Result<()> {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if state.closed || state.service.is_some() || !state.workers.is_empty() {
            return Err(io::Error::other("service observation owner closed or full"));
        }
        state.service = Some(witness);
        Ok(())
    }
    /// Call after dropping/cancelling the forwarding future. This aborts before
    /// awaiting; it never flushes payload or gives the session a new lifetime.
    pub async fn cancel_and_join_until(&self, cutoff: Instant) -> io::Result<CleanupObservation> {
        let started = Instant::now();
        let observer = self.local_observer();
        let workers = {
            let mut state = self.0.lock().unwrap_or_else(|error| error.into_inner());
            state.closed = true;
            state.workers.clone()
        };
        for worker in &workers {
            worker.abort();
        }
        let joined = timeout_at(
            cutoff,
            std::future::poll_fn(|cx| {
                let mut pending = false;
                for worker in &workers {
                    if worker.poll_terminal(cx).is_pending() {
                        pending = true;
                    }
                }
                if pending {
                    Poll::Pending
                } else {
                    Poll::Ready(())
                }
            }),
        )
        .await;
        super::shaping_observation::record(
            &observer,
            super::shaping_observation::Metric::CleanupNs,
            super::shaping_observation::ns(started),
        );
        joined.map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "shaping cleanup terminal unconfirmed",
            )
        })?;
        let observed = self.observation();
        if Instant::now() >= cutoff {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "shaping cleanup completed beyond cutoff",
            ));
        }
        if observed.panicked {
            return Err(io::Error::other("shaping cleanup observed worker panic"));
        }
        Ok(observed)
    }
}
impl Drop for ShapingCleanupOwner {
    fn drop(&mut self) {
        let owner = self.0.get_mut().unwrap_or_else(|error| error.into_inner());
        for worker in &owner.workers {
            worker.abort();
        }
        if let Some(export) = &owner.privacy_export {
            export.cancel_if_unfinished();
        }
    }
}
/// Independent numeric observations, never application payload or delivery proof.
#[derive(Clone, Copy, Debug)]
pub struct CleanupObservation {
    pub registered: usize,
    pub joined: usize,
    pub worker_error: Option<io::ErrorKind>,
    pub panicked: bool,
    pub service: Option<super::service_observation::ServiceObservation>,
}

pub(crate) fn spawn<T: Send + 'static>(
    owner: Option<&ShapingCleanupOwner>,
    reserved_bytes: usize,
    future: impl Future<Output = io::Result<T>> + Send + 'static,
) -> io::Result<SharedWorker<T>> {
    let admission = owner
        .and_then(ShapingCleanupOwner::shaping_admission)
        .unwrap_or_else(ShapingAdmission::global);
    let reservation = admission.try_reserve(reserved_bytes)?;
    // The reservation lives inside the worker future: completion, abort or
    // a refused registration (the future is dropped unspawned) releases it.
    let future = async move {
        let _reservation = reservation;
        future.await
    };
    match owner {
        Some(owner) => owner.register(future),
        None => Ok(SharedWorker(Arc::new(Shared(Mutex::new(State {
            handle: Some(tokio::spawn(future)),
            terminal: None,
        }))))),
    }
}

#[cfg(test)]
#[path = "shaping_admission_tests.rs"]
mod shaping_admission_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    struct Held(Arc<AtomicBool>);
    impl Drop for Held {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    fn cutoff() -> Instant {
        Instant::now() + Duration::from_secs(1)
    }

    #[tokio::test]
    async fn typed_result_and_prior_terminal_are_consumed_once() {
        let owner = ShapingCleanupOwner::new();
        let worker = spawn(Some(&owner), 0, async { Ok::<_, io::Error>(37u64) }).unwrap();
        assert_eq!(worker.await.unwrap().unwrap(), 37);
        assert_eq!(owner.observation().joined, 1);
        let observed = owner.cancel_and_join_until(cutoff()).await.unwrap();
        assert_eq!((observed.registered, observed.joined), (1, 1));
        assert!(observed.worker_error.is_none());
    }

    #[tokio::test]
    async fn cancelled_worker_drops_actual_captured_owner_before_join_returns() {
        let owner = ShapingCleanupOwner::new();
        let dropped = Arc::new(AtomicBool::new(false));
        let held = Held(dropped.clone());
        let worker = spawn(Some(&owner), 0, async move {
            let _held = held;
            std::future::pending::<io::Result<()>>().await
        })
        .unwrap();
        drop(worker);
        let observed = owner.cancel_and_join_until(cutoff()).await.unwrap();
        assert!(dropped.load(Ordering::SeqCst));
        assert_eq!((observed.registered, observed.joined), (1, 1));
    }
    #[tokio::test]
    async fn cancelled_stream_joins_worker() {
        use super::super::shaping_observation::{LocalShapingObserver, Metric};
        let observer = LocalShapingObserver::default();
        let owner = ShapingCleanupOwner::with_local_observer(observer.clone());
        let dropped = Arc::new(AtomicBool::new(false));
        let held = Held(dropped.clone());
        let worker = spawn(Some(&owner), 0, async move {
            let _held = held;
            std::future::pending::<io::Result<()>>().await
        })
        .unwrap();
        drop(worker);
        assert_eq!(
            owner.cancel_and_join_until(cutoff()).await.unwrap().joined,
            1
        );
        assert!(dropped.load(Ordering::SeqCst));
        assert_eq!(
            observer.snapshot().metrics[Metric::CleanupNs as usize].count,
            1
        );
    }

    #[tokio::test]
    async fn cancelled_bittraps_stream_joins_real_adapter_worker() {
        use super::super::{
            bittraps,
            shaping_observation::{LocalShapingObserver, Metric},
        };
        let observer = LocalShapingObserver::default();
        let owner = ShapingCleanupOwner::with_local_observer(observer.clone());
        let profile = bittraps::BitTrapsConfig::new(
            2,
            Duration::from_millis(100),
            Duration::from_millis(50),
            8,
            vec![(8, 1)],
        )
        .unwrap();
        let (transport, _peer) = tokio::io::duplex(64);
        let stream = bittraps::attach_authenticated_owned(
            transport,
            profile,
            bittraps::BitTrapsMaterial::from_preprovisioned([1; 32].into()),
            bittraps::BitTrapsMaterial::from_preprovisioned([2; 32].into()),
            cutoff(),
            Some(&owner),
        )
        .unwrap();
        tokio::task::yield_now().await;
        drop(stream);
        let result = owner.cancel_and_join_until(cutoff()).await.unwrap();
        assert_eq!((result.registered, result.joined), (1, 1));
        let s = observer.snapshot();
        assert_eq!(s.metrics[Metric::CleanupNs as usize].count, 1);
        assert_eq!(s.metrics[Metric::Refused as usize].sum, 1);
    }

    #[tokio::test]
    async fn full_owner_refuses_second_worker_before_it_can_be_polled() {
        let owner = ShapingCleanupOwner::new();
        let first = spawn(Some(&owner), 0, std::future::pending::<io::Result<()>>()).unwrap();
        let polls = Arc::new(AtomicUsize::new(0));
        let second_polls = polls.clone();
        let second = spawn(Some(&owner), 0, async move {
            second_polls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        });
        assert!(matches!(second, Err(error) if error.kind() == io::ErrorKind::InvalidInput));
        assert_eq!(polls.load(Ordering::SeqCst), 0);
        drop(first);
        owner.cancel_and_join_until(cutoff()).await.unwrap();
        assert!(spawn(Some(&owner), 0, async { Ok(()) }).is_err());
        assert_eq!(owner.observation().registered, 1);
    }

    #[tokio::test]
    async fn expired_cleanup_refuses_instead_of_claiming_terminal_custody() {
        let owner = ShapingCleanupOwner::new();
        let worker = spawn(Some(&owner), 0, std::future::pending::<io::Result<()>>()).unwrap();
        drop(worker);
        let error = owner
            .cancel_and_join_until(Instant::now())
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(
            owner.cancel_and_join_until(cutoff()).await.unwrap().joined,
            1
        );
    }

    #[tokio::test]
    async fn observed_worker_error_retains_its_kind_for_outer_success_refusal() {
        let owner = ShapingCleanupOwner::new();
        let worker = spawn(Some(&owner), 0, async {
            Err::<(), _>(io::Error::new(
                io::ErrorKind::InvalidData,
                "controlled worker refusal",
            ))
        })
        .unwrap();
        assert_eq!(
            worker.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let observed = owner.cancel_and_join_until(cutoff()).await.unwrap();
        assert_eq!(observed.worker_error, Some(io::ErrorKind::InvalidData));
        assert_eq!(observed.joined, 1);
    }
}
