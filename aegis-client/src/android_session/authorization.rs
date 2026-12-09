//! One attempt's refusal signal, shared by every flow and the tun owner.
use aegis_client::device_certificate_status::{DeviceRefusal, RefusalLatch};
use aegis_client::session_expiry::SessionExpiry;
use anyhow::Result;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

pub(super) struct Authorization {
    refusal: RefusalLatch,
    stop: Arc<AtomicBool>,
    expiry: SessionExpiry,
    persistence: Option<(std::path::PathBuf, String)>,
}

impl Authorization {
    pub(super) fn new(stop: Arc<AtomicBool>, not_after: u64) -> Self {
        Self {
            refusal: RefusalLatch::default(),
            stop,
            expiry: SessionExpiry::new(not_after),
            persistence: None,
        }
    }

    pub(super) fn with_persistence(mut self, root: &std::path::Path, fingerprint: &str) -> Self {
        self.persistence = Some((root.to_owned(), fingerprint.to_owned()));
        self
    }

    pub(super) fn reason(&self) -> Option<DeviceRefusal> {
        self.refusal.reason()
    }

    pub(super) fn check(&self) -> Result<()> {
        if !self.expiry.live() {
            self.refuse(DeviceRefusal::Expired);
        }
        match self.reason() {
            Some(reason) => Err(reason.into()),
            None => Ok(()),
        }
    }

    fn refuse(&self, reason: DeviceRefusal) {
        self.refusal.refuse(reason);
        self.stop.store(true, Ordering::Release);
    }

    pub(super) fn observe<T>(&self, result: &Result<T>) {
        if let Err(error) = result {
            if let Some(reason) = crate::relay::device_authorization::refusal(error) {
                let reason = self.refusal.refuse(reason);
                if let Some((root, fingerprint)) = &self.persistence {
                    if aegis_client::android_refusal_store::save(root, fingerprint, reason).is_err()
                    {
                        tracing::warn!("device refusal persistence failed");
                    }
                }
                self.refuse(reason);
            }
        }
    }
}

#[cfg(test)]
#[path = "authorization_tests.rs"]
mod tests;
