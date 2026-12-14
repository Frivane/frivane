//! An empty or damaged authority key or certificate is not a passing fault.
//! A restart reads the same bytes again, so `enrollment serve` exits with
//! EX_CONFIG (78) and the installed unit stops (RestartPreventExitStatus=78).
//! 0.3.52 looped every 5 s on "invalid authority outer key" after a power cut
//! left /etc/aegis-own/authority-key.pem at 0 bytes.
use std::fmt;
use std::path::{Path, PathBuf};

/// sysexits.h EX_CONFIG.
pub const EXIT_CONFIG: i32 = 78;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Credential {
    Key,
    Certificate,
}

#[derive(Debug)]
pub struct CredentialFault {
    credential: Credential,
    path: PathBuf,
    empty: bool,
}

impl CredentialFault {
    pub fn new(credential: Credential, path: &Path, bytes: &[u8]) -> Self {
        Self {
            credential,
            path: path.to_owned(),
            empty: bytes.iter().all(u8::is_ascii_whitespace),
        }
    }

    /// The first fault in an error's chain, through any added context.
    pub fn find(error: &anyhow::Error) -> Option<&Self> {
        error.chain().find_map(|cause| cause.downcast_ref::<Self>())
    }
}

impl fmt::Display for CredentialFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (what, repair) = match self.credential {
            Credential::Key => (
                "key",
                "Run the same aegis-provision install or invite command again from your computer; \
                 it restores the authority key from server-key.pem.",
            ),
            Credential::Certificate => (
                "certificate",
                "Remove the server with aegis-provision remove and install it again.",
            ),
        };
        let state = if self.empty {
            "is empty"
        } else {
            "is not a valid PEM file"
        };
        write!(
            f,
            "invalid authority outer {what}: {} {state}. This usually follows a power cut \
             right after installation. Restarting cannot fix it, so the service stops. {repair}",
            self.path.display()
        )
    }
}

impl std::error::Error for CredentialFault {}

#[cfg(test)]
#[path = "enrollment_credential_fault_tests.rs"]
mod tests;
