//! Test-only process interruption after a completed mutating operation.
use crate::{Error, Result};

#[derive(Default)]
pub(crate) struct Fault {
    pub steps: u64,
    stop: Option<u64>,
}
impl Fault {
    pub fn new(stop: Option<u64>) -> Result<Self> {
        if stop.is_some() && !cfg!(feature = "lab-crash") {
            return Err(Error::Format);
        }
        Ok(Self { steps: 0, stop })
    }
    pub fn after(&mut self, operation: &str) {
        self.steps += 1;
        if self.stop.is_some() {
            eprintln!("aegis_alma_step index={} operation={operation}", self.steps);
        }
        #[cfg(feature = "lab-crash")]
        if self.stop == Some(self.steps) {
            // The exact current process, never a name search or a reusable child PID.
            unsafe {
                libc::kill(libc::getpid(), libc::SIGKILL);
            }
            std::process::abort();
        }
    }
}
