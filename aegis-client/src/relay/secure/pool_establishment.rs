//! Retire only the pooled connection used by an interrupted establishment.

use super::{CarrierDriver, CONNECTION_RETIRED};
use std::sync::atomic::Ordering;

pub(super) struct Pending {
    state: Option<std::sync::Arc<std::sync::atomic::AtomicU8>>,
}

impl Pending {
    pub(super) fn new(driver: &CarrierDriver) -> Self {
        Self {
            state: driver.kept.as_ref().map(|shared| shared.state.clone()),
        }
    }

    pub(super) fn finished<T>(&mut self, result: &anyhow::Result<T>) {
        // A local identity/target refusal says nothing about connection health.
        // A timeout also drops this guard when its future is cancelled.
        if result
            .as_ref()
            .err()
            .is_none_or(|error| super::pre_auth_signal(error).is_none())
        {
            self.state = None;
        }
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        if let Some(state) = &self.state {
            // Removing it from issuance does not abort its driver or streams.
            state.store(CONNECTION_RETIRED, Ordering::Release);
        }
    }
}
