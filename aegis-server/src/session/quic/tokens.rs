//! Single-use address validation for subsequent connections. This build of
//! Quinn has no default replay log. Keep a bounded set for the token lifetime.
//! On saturation require Retry rather than evicting an unexpired nonce.
use super::*;
use quinn::{TokenLog, TokenReuseError};
use std::time::SystemTime;

// Cover intermittent use across several quarter-hour reconnects.
const LIFETIME: Duration = Duration::from_secs(3600);

#[derive(Default)]
struct Redeemed(Mutex<std::collections::BTreeSet<(SystemTime, u128)>>);

impl TokenLog for Redeemed {
    fn check_and_insert(
        &self,
        nonce: u128,
        issued: SystemTime,
        lifetime: Duration,
    ) -> Result<(), TokenReuseError> {
        let now = SystemTime::now();
        let mut used = self.0.lock().map_err(|_| TokenReuseError)?;
        while used.first().is_some_and(|(expiry, _)| *expiry < now) {
            used.pop_first();
        }
        let expiry = issued.checked_add(lifetime).ok_or(TokenReuseError)?;
        if expiry < now || used.len() >= 65536 || !used.insert((expiry, nonce)) {
            return Err(TokenReuseError);
        }
        Ok(())
    }
}

pub(super) fn configure(config: &mut quinn::ServerConfig) {
    config
        .validation_token
        .sent(1)
        .lifetime(LIFETIME)
        .log(Arc::new(Redeemed::default()));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_validation_is_single_use() {
        let log = Redeemed::default();
        let issued = SystemTime::now();
        let spend = || log.check_and_insert(42, issued, LIFETIME);
        assert!(spend().is_ok());
        assert!(spend().is_err());
        assert!(log
            .check_and_insert(43, SystemTime::UNIX_EPOCH, LIFETIME)
            .is_err());
    }
}
