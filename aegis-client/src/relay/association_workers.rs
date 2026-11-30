//! Indirect workers of one UDP ASSOCIATE.
//!
//! The association owns its per-target flow tasks in a `JoinSet` and aborts
//! and joins them. Transports that a flow runs spawn further workers: HTTP/2
//! and QUIC connection drivers, the dedicated QUIC endpoint of a MASQUE or
//! enrolled QUIC carrier, and the bootstrap and ingress HTTP/2 drivers, pump
//! and request flights of a web-response attempt. Their owners hand them to
//! the association when they are dropped inside its scope: an aborted task, a
//! closed endpoint or a whole web-response attempt, also one that failed or
//! was cancelled before it opened. A per-flow driver spawned inside the scope
//! inherits it, so what that driver drops is handed over as well. The association
//! reaps finished workers while it runs and, after its target tasks, joins
//! everything to a fixed point (workers adopted while earlier ones end are
//! joined too) before it reports shutdown. Outside a scope (TCP sessions,
//! health checks) Drop behaves exactly as before.

use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::task::{AbortHandle, JoinHandle};

tokio::task_local! {
    static SCOPE: Arc<AssociationWorkers>;
}

/// Adopted workers kept for one association. Finished entries are reaped on
/// the association sweep; this cap only bounds a pathological backlog, whose
/// overflow is detached (already aborted/closed) and counted.
const MAX_ADOPTED: usize = 1024;
/// Poll period while joining aborted tasks and sessions.
const JOIN_POLL: Duration = Duration::from_millis(2);

#[derive(Default)]
pub(crate) struct AssociationWorkers {
    adopted: Mutex<Adopted>,
    #[cfg(test)]
    observed: Mutex<Observed>,
}

#[derive(Default)]
struct Adopted {
    tasks: Vec<AbortHandle>,
    endpoints: Vec<quinn::Endpoint>,
    sessions: Vec<aegis_web_carrier::SessionTasks>,
    total: usize,
    detached: usize,
}

impl Adopted {
    fn pending(&self) -> usize {
        self.tasks.len() + self.endpoints.len() + self.sessions.len()
    }

    fn admit(&mut self) -> bool {
        self.total += 1;
        if self.pending() >= MAX_ADOPTED {
            self.detached += 1;
            return false;
        }
        true
    }
}

/// Every endpoint and web-response session ever adopted, for assertions.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct Observed {
    pub(crate) endpoints: Vec<quinn::Endpoint>,
    pub(crate) sessions: Vec<aegis_web_carrier::SessionTasks>,
}

/// What the association's final join observed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct WorkerJoinReport {
    /// Indirect workers adopted over the association's whole life.
    pub adopted_total: usize,
    /// Aborted tasks and sessions ended, and closed endpoints idle, within
    /// their bounds.
    pub joined: usize,
    /// Aborted tasks or sessions still running when the task bound expired.
    pub unfinished: usize,
    /// Closed endpoints still draining when their drain bound expired.
    pub draining: usize,
    /// Detached earlier because the adopted backlog reached its cap.
    pub detached: usize,
}

impl AssociationWorkers {
    /// Run `future` with this association as the adopting owner, including
    /// while the future is dropped by an abort.
    pub(crate) fn scope<F: Future>(self: &Arc<Self>, future: F) -> impl Future<Output = F::Output> {
        SCOPE.scope(Arc::clone(self), future)
    }

    fn adopted(&self) -> std::sync::MutexGuard<'_, Adopted> {
        self.adopted
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    #[cfg(test)]
    pub(crate) fn observed(&self) -> std::sync::MutexGuard<'_, Observed> {
        self.observed
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Drop finished tasks and sessions and endpoints without connections.
    pub(crate) fn reap_finished(&self) {
        let mut adopted = self.adopted();
        adopted.tasks.retain(|task| !task.is_finished());
        adopted.sessions.retain(|session| !session.is_idle());
        adopted
            .endpoints
            .retain(|endpoint| endpoint.open_connections() != 0);
    }

    /// Join every adopted worker, including those adopted while the join
    /// runs. Aborted tasks and web-response sessions get `task_bound` to
    /// finish their cancellation. Each closed QUIC endpoint is waited for
    /// `drain_bound` from its adoption: its driver keeps sending
    /// CONNECTION_CLOSE for about three PTOs and then ends by itself, so a
    /// longer drain is reported as `draining`, never lost or allowed to stall
    /// shutdown.
    pub(crate) async fn join(
        &self,
        task_bound: Duration,
        drain_bound: Duration,
    ) -> WorkerJoinReport {
        let started = tokio::time::Instant::now();
        let mut tasks: Vec<AbortHandle> = Vec::new();
        let mut sessions: Vec<aegis_web_carrier::SessionTasks> = Vec::new();
        let mut drains = tokio::task::JoinSet::new();
        let mut report = WorkerJoinReport::default();
        loop {
            // Fixed point: an ending task may still hand over its endpoint or
            // session, so every pass collects what was adopted meanwhile.
            {
                let mut adopted = self.adopted();
                tasks.append(&mut adopted.tasks);
                sessions.append(&mut adopted.sessions);
                for endpoint in std::mem::take(&mut adopted.endpoints) {
                    drains.spawn(async move {
                        tokio::time::timeout(drain_bound, endpoint.wait_idle())
                            .await
                            .is_ok()
                    });
                }
            }
            let before = tasks.len() + sessions.len();
            tasks.retain(|task| !task.is_finished());
            sessions.retain(|session| !session.is_idle());
            report.joined += before - tasks.len() - sessions.len();
            while let Some(drained) = drains.try_join_next() {
                if matches!(drained, Ok(true)) {
                    report.joined += 1;
                } else {
                    report.draining += 1;
                }
            }
            let elapsed = started.elapsed();
            let producers_done = (tasks.is_empty() && sessions.is_empty()) || elapsed >= task_bound;
            if producers_done && drains.is_empty() && self.adopted().pending() == 0 {
                break;
            }
            if elapsed >= task_bound + drain_bound {
                // Hard stop; what is still waiting is reported, not awaited.
                let pending = self.adopted();
                report.draining += drains.len() + pending.endpoints.len();
                report.unfinished += pending.tasks.len() + pending.sessions.len();
                break;
            }
            tokio::time::sleep(JOIN_POLL).await;
        }
        report.unfinished += tasks.len() + sessions.len();
        let adopted = self.adopted();
        report.adopted_total = adopted.total;
        report.detached = adopted.detached;
        report
    }
}

fn adopt(record: impl FnOnce(&mut Adopted)) {
    if let Ok(owner) = SCOPE.try_with(Arc::clone) {
        let mut adopted = owner.adopted();
        if adopted.admit() {
            record(&mut adopted);
        }
    }
}

/// An aborted indirect task. No effect outside an association scope.
pub(crate) fn adopt_aborted_task(task: AbortHandle) {
    adopt(|adopted| adopted.tasks.push(task));
}

/// A closed dedicated QUIC endpoint whose driver must still drain. No effect
/// outside an association scope.
pub(crate) fn adopt_closed_endpoint(endpoint: &quinn::Endpoint) {
    #[cfg(test)]
    if let Ok(owner) = SCOPE.try_with(Arc::clone) {
        owner.observed().endpoints.push(endpoint.clone());
    }
    adopt(|adopted| adopted.endpoints.push(endpoint.clone()));
}

/// Every task of a dropped web-response attempt, opened or not. No effect
/// outside an association scope.
pub(crate) fn adopt_web_session(tasks: aegis_web_carrier::SessionTasks) {
    #[cfg(test)]
    if let Ok(owner) = SCOPE.try_with(Arc::clone) {
        owner.observed().sessions.push(tasks.clone());
    }
    adopt(|adopted| adopted.sessions.push(tasks));
}

/// Spawn a per-flow connection driver. Inside an association scope the
/// driver inherits it, so what the driver drops (its endpoint guard, a
/// nested driver) is handed to the same association.
pub(crate) fn spawn_in_scope<F>(future: F) -> JoinHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    match SCOPE.try_with(Arc::clone) {
        Ok(owner) => tokio::spawn(SCOPE.scope(owner, future)),
        Err(_) => tokio::spawn(future),
    }
}

/// Test-only adopting worker, matching the transports' connection drivers.
#[cfg(test)]
pub(crate) struct AdoptedWorker(pub(crate) tokio::task::JoinHandle<()>);

#[cfg(test)]
impl Drop for AdoptedWorker {
    fn drop(&mut self) {
        self.0.abort();
        adopt_aborted_task(self.0.abort_handle());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct LateGuard(Option<quinn::Endpoint>);
    impl Drop for LateGuard {
        fn drop(&mut self) {
            // The endpoint is handed over only after a slow cancellation,
            // that is after the association's join has already started.
            std::thread::sleep(Duration::from_millis(150));
            if let Some(endpoint) = self.0.take() {
                endpoint.close(quinn::VarInt::from_u32(0), b"late");
                adopt_closed_endpoint(&endpoint);
            }
        }
    }

    /// Review P2 (finding 47): a worker that ends after the join started can
    /// still hand over an endpoint; the join reaches a fixed point instead of
    /// losing it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn join_collects_an_endpoint_adopted_by_a_driver_that_ends_after_join_starts() {
        let workers = Arc::new(AssociationWorkers::default());
        let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let guard = LateGuard(Some(endpoint));
        let scoped = Arc::clone(&workers);
        tokio::spawn(scoped.scope(async move {
            // A per-flow driver inherits the scope; dropping its owner aborts
            // it and hands the abort handle over, as `Driver` does.
            let driver = AdoptedWorker(spawn_in_scope(async move {
                let _guard = guard;
                std::future::pending::<()>().await;
            }));
            drop(driver);
        }))
        .await
        .unwrap();
        let report = workers
            .join(Duration::from_secs(2), Duration::from_millis(250))
            .await;
        assert_eq!(workers.observed().endpoints.len(), 1, "{report:?}");
        assert_eq!(report.adopted_total, 2, "{report:?}");
        assert_eq!(report.joined, 2, "task and late endpoint: {report:?}");
        assert_eq!(report.unfinished + report.draining + report.detached, 0);
        assert_eq!(workers.adopted().pending(), 0, "nothing left behind");
    }
}
