//! One attempt's refusal signal, shared by every flow and the tun owner.
//! The server's refusal and the certificate's end by this phone's own clock
//! are kept apart: both stop the flows, only the first may end the VPN.
use aegis_client::android_connection_guard::RelayDoubt;
use aegis_client::device_certificate_status::{DeviceRefusal, RefusalLatch};
use aegis_client::session_expiry::SessionExpiry;
use anyhow::Result;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

pub(super) struct Authorization {
    refusal: RefusalLatch,
    server: RefusalLatch,
    doubt: RelayDoubt,
    stop: Arc<AtomicBool>,
    expiry: SessionExpiry,
    persistence: Option<(std::path::PathBuf, String)>,
}

impl Authorization {
    pub(super) fn new(stop: Arc<AtomicBool>, not_after: u64) -> Self {
        Self {
            refusal: RefusalLatch::default(),
            server: RefusalLatch::default(),
            doubt: RelayDoubt::default(),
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

    /// What the authenticated server said about this device, if anything.
    pub(super) fn server_refusal(&self) -> Option<DeviceRefusal> {
        self.server.reason()
    }

    /// Whether the relay still answers this attempt's work.
    pub(super) fn doubt(&self) -> &RelayDoubt {
        &self.doubt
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
        let Err(error) = result else {
            self.doubt.answered();
            return;
        };
        match crate::relay::device_authorization::refusal(error) {
            None => self.doubt.failed(),
            Some(reason) => {
                let reason = self.server.refuse(reason);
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
