//! A finite startup/reconnect budget, independent of the device wall clock.
//! An unconfirmed peer is an outage, never evidence of a device refusal.
use crate::device_certificate_status::DeviceRefusal;
use std::time::Duration;

pub const ACK_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_UNCONFIRMED: u8 = 3;

#[derive(Default)]
pub struct ConnectionGuard {
    unconfirmed: u8,
}

impl ConnectionGuard {
    /// Returns true when another failed confirmation exhausts the budget.
    pub fn unconfirmed(&mut self) -> bool {
        self.unconfirmed = self.unconfirmed.saturating_add(1);
        self.unconfirmed >= MAX_UNCONFIRMED
    }

    /// Only an authenticated ACK starts a fresh budget.
    pub fn confirmed(&mut self) {
        self.unconfirmed = 0;
    }
}

pub fn retry_allowed(code: &str) -> bool {
    code != "connection_unconfirmed" && DeviceRefusal::from_code(code).is_none()
}
