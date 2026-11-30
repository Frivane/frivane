//! Audit 19: one process-wide admission owner for blocking Brain-state work
//! across every store: flush serialization/seal, private writes, startup
//! decryption and parsing. A bounded number of jobs run; a bounded number of
//! callers wait; beyond that a caller is refused (fail closed: a flush stays
//! dirty, a load fails). A started blocking job cannot be aborted, so its
//! worker share moves into the job and returns only when the job ends. A
//! caller cancelled while waiting leaves nothing spawned.

use std::sync::{Arc, OnceLock};
use tokio::sync::Semaphore;

const MAX_STATE_BLOCKING_WORKERS: usize = 2;
const MAX_STATE_BLOCKING_WAITERS: usize = 64;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum AdmissionFailure {
    Saturated,
    WorkerFailed,
}

#[derive(Clone)]
pub(super) struct StateBlockingAdmission {
    workers: Arc<Semaphore>,
    waiters: Arc<Semaphore>,
    #[cfg_attr(not(test), allow(dead_code))]
    worker_limit: usize,
    #[cfg_attr(not(test), allow(dead_code))]
    waiter_limit: usize,
}

impl StateBlockingAdmission {
    pub(super) fn new(worker_limit: usize, waiter_limit: usize) -> Self {
        Self {
            workers: Arc::new(Semaphore::new(worker_limit)),
            waiters: Arc::new(Semaphore::new(waiter_limit)),
            worker_limit,
            waiter_limit,
        }
    }

    /// Shared by every store in this process.
    pub(super) fn global() -> Self {
        static GLOBAL: OnceLock<StateBlockingAdmission> = OnceLock::new();
        GLOBAL
            .get_or_init(|| Self::new(MAX_STATE_BLOCKING_WORKERS, MAX_STATE_BLOCKING_WAITERS))
            .clone()
    }

    pub(super) async fn run<T, F>(&self, job: F) -> Result<T, AdmissionFailure>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        let waiting = self
            .waiters
            .clone()
            .try_acquire_owned()
            .map_err(|_| AdmissionFailure::Saturated)?;
        let worker = self
            .workers
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| AdmissionFailure::Saturated)?;
        drop(waiting);
        tokio::task::spawn_blocking(move || {
            let _worker = worker;
            job()
        })
        .await
        .map_err(|_| AdmissionFailure::WorkerFailed)
    }

    #[cfg(test)]
    pub(super) fn running(&self) -> usize {
        self.worker_limit - self.workers.available_permits()
    }

    #[cfg(test)]
    pub(super) fn waiting(&self) -> usize {
        self.waiter_limit - self.waiters.available_permits()
    }
}
