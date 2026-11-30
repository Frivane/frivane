//! Explicit caller-owned reference privacy scope, shared across reconnects.
//! Reservations are irrevocable, even on Drop before first poll. This is NOT
//! operational DP or a durable ledger. A new scope gets a fresh random identity;
//! a restart cannot represent it as a continuation of the previous receipt.
use super::netshaper::{NetShaperProfile, NETSHAPER_SCOPE};
use crate::research_export::{Event, Outcome, ResearchWork, Trace};
use rand::RngCore;
use std::{
    collections::HashMap,
    io,
    sync::{Arc, LazyLock, Mutex},
};

/// Explicit process-lifetime scope from trusted configuration. Same name means
/// one ledger across connections/roles; entries are bounded and never evicted.
/// A process restart creates a different receipt ID, never a continuation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GaussianBudgetPolicy {
    pub name: String,
    pub rho_limit_n: String,
    pub rho_limit_d: String,
}
type Scopes = HashMap<String, (GaussianBudgetPolicy, GaussianBudget)>;
static SCOPES: LazyLock<Mutex<Scopes>> = LazyLock::new(|| Mutex::new(HashMap::new()));
impl GaussianBudgetPolicy {
    fn limits(&self) -> io::Result<(u128, u128)> {
        let integer = |s: &str| -> io::Result<u128> {
            if s.is_empty()
                || (s.len() > 1 && s.starts_with('0'))
                || !s.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(invalid());
            }
            s.parse().map_err(|_| invalid())
        };
        let (n, d) = (integer(&self.rho_limit_n)?, integer(&self.rho_limit_d)?);
        if self.name.is_empty()
            || self.name.len() > 64
            || !self
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            || d == 0
        {
            return Err(invalid());
        }
        Ok((n, d))
    }
    pub fn validate(&self) -> io::Result<()> {
        self.limits().map(|_| ())
    }
    pub fn budget(&self) -> io::Result<GaussianBudget> {
        let (n, d) = self.limits()?;
        let mut scopes = SCOPES.lock().map_err(|_| invalid())?;
        if let Some((policy, budget)) = scopes.get(&self.name) {
            if policy != self {
                return Err(invalid());
            }
            return Ok(budget.clone());
        }
        if scopes.len() >= 64 {
            return Err(invalid());
        }
        let budget = GaussianBudget::new(n, d)?;
        scopes.insert(self.name.clone(), (self.clone(), budget.clone()));
        Ok(budget)
    }
}

#[derive(Clone)]
pub struct GaussianBudget(Arc<Mutex<State>>);
struct State {
    id: [u8; 32],
    limit: Fraction,
    reserved: Fraction,
    releases: u32,
}
#[derive(Clone, Copy)]
struct Fraction {
    n: u128,
    d: u128,
}
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "Gaussian privacy scope exhausted or invalid",
    )
}
fn gcd(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        (a, b) = (b, a % b);
    }
    a
}
impl Fraction {
    fn new(n: u128, d: u128) -> io::Result<Self> {
        if d == 0 {
            return Err(invalid());
        }
        let g = gcd(n, d);
        Ok(Self { n: n / g, d: d / g })
    }
    fn add(self, other: Self) -> io::Result<Self> {
        let g = gcd(self.d, other.d);
        let n = self
            .n
            .checked_mul(other.d / g)
            .and_then(|n| {
                other
                    .n
                    .checked_mul(self.d / g)
                    .and_then(|m| n.checked_add(m))
            })
            .ok_or_else(invalid)?;
        Self::new(n, self.d.checked_mul(other.d / g).ok_or_else(invalid)?)
    }
    fn within(self, limit: Self) -> io::Result<bool> {
        Ok(self.n.checked_mul(limit.d).ok_or_else(invalid)?
            <= limit.n.checked_mul(self.d).ok_or_else(invalid)?)
    }
}
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct GaussianBudgetReceipt {
    pub scope_id: [u8; 32],
    pub reserved_releases: u32,
    pub rho_numerator: String,
    pub rho_denominator: String,
    pub scope: &'static str,
}
pub struct GaussianReservation {
    export_id: Option<u64>,
    budget: GaussianBudget,
    descriptor: [u8; 32],
    remaining: u32,
}
pub struct GaussianEpochReservation {
    budget: GaussianBudget,
    descriptor: [u8; 32],
}
impl GaussianBudget {
    pub fn new(limit_n: u128, limit_d: u128) -> io::Result<Self> {
        let limit = Fraction::new(limit_n, limit_d)?;
        let mut id = [0; 32];
        rand::rngs::OsRng
            .try_fill_bytes(&mut id)
            .map_err(|_| io::Error::other("privacy scope entropy unavailable"))?;
        Ok(Self(Arc::new(Mutex::new(State {
            id,
            limit,
            reserved: Fraction { n: 0, d: 1 },
            releases: 0,
        }))))
    }
    pub fn reserve(
        &self,
        profile: &NetShaperProfile,
        epochs: u32,
        directions: u8,
    ) -> io::Result<GaussianReservation> {
        if let Some(configured) = profile.configured_budget()? {
            if !Arc::ptr_eq(&self.0, &configured.0) {
                return Err(invalid());
            }
        }
        if epochs == 0 || !(1..=2).contains(&directions) {
            return Err(invalid());
        }
        let count = epochs
            .checked_mul(u32::from(directions))
            .ok_or_else(invalid)?;
        let releases = profile.slots().checked_mul(count).ok_or_else(invalid)?;
        let (n, d) = profile.epoch_rho();
        let cost = Fraction::new(n.checked_mul(u128::from(count)).ok_or_else(invalid)?, d)?;
        let mut state = self.0.lock().map_err(|_| invalid())?;
        let mut trace = Trace::optional(
            crate::shaping_lifecycle::current_export()
                .or_else(crate::research_export::process)
                .as_ref(),
            ResearchWork::NetShaper,
        )?;
        Trace::emit(&mut trace, || Event::Reservation {
            attempt: crate::shaping_lifecycle::current_attempt(),
            profile: profile.descriptor_sha256(),
        })?;
        let export_id = trace.as_ref().map(Trace::id);
        let reserved = state.reserved.add(cost)?;
        let releases = state.releases.checked_add(releases).ok_or_else(invalid)?;
        if !reserved.within(state.limit)? {
            Trace::emit(&mut trace, || Event::Budget {
                scope_id: state.id,
                epochs,
                directions,
                slots: profile.slots(),
                reserved_releases: state.releases,
                charged_n: state.reserved.n.to_string(),
                charged_d: state.reserved.d.to_string(),
                admitted: false,
            })?;
            Trace::emit(&mut trace, || Event::End {
                outcome: Outcome::Incomplete,
                source_eof: false,
                pending: 0,
            })?;
            return Err(invalid());
        }
        state.reserved = reserved;
        state.releases = releases;
        // Reservation is irrevocable even if exporting it fails. Never refund.
        Trace::emit(&mut trace, || Event::Budget {
            scope_id: state.id,
            epochs,
            directions,
            slots: profile.slots(),
            reserved_releases: state.releases,
            charged_n: state.reserved.n.to_string(),
            charged_d: state.reserved.d.to_string(),
            admitted: true,
        })?;
        Trace::emit(&mut trace, || Event::End {
            outcome: Outcome::Complete,
            source_eof: false,
            pending: 0,
        })?;
        Ok(GaussianReservation {
            export_id,
            budget: self.clone(),
            descriptor: profile.descriptor_sha256(),
            remaining: count,
        })
    }
    pub fn receipt(&self) -> GaussianBudgetReceipt {
        let s = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        GaussianBudgetReceipt {
            scope_id: s.id,
            reserved_releases: s.releases,
            rho_numerator: s.reserved.n.to_string(),
            rho_denominator: s.reserved.d.to_string(),
            scope: NETSHAPER_SCOPE,
        }
    }
}
impl GaussianReservation {
    pub(crate) fn export_id(&self) -> Option<u64> {
        self.export_id
    }
    pub fn take_epoch(
        &mut self,
        profile: &NetShaperProfile,
    ) -> io::Result<GaussianEpochReservation> {
        if self.remaining == 0 || self.descriptor != profile.descriptor_sha256() {
            return Err(invalid());
        }
        self.remaining -= 1;
        Ok(GaussianEpochReservation {
            budget: self.budget.clone(),
            descriptor: self.descriptor,
        })
    }
}
impl GaussianEpochReservation {
    pub(crate) fn check(&self, profile: &NetShaperProfile) -> io::Result<()> {
        if self.descriptor != profile.descriptor_sha256() {
            return Err(invalid());
        }
        if let Some(configured) = profile.configured_budget()? {
            if !Arc::ptr_eq(&self.budget.0, &configured.0) {
                return Err(invalid());
            }
        }
        Ok(())
    }
    pub fn receipt(&self) -> GaussianBudgetReceipt {
        self.budget.receipt()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    #[test]
    fn configured_scope_cannot_be_reset_by_drop_reconfigure_or_new_owner() {
        let policy = GaussianBudgetPolicy {
            name: "scope-reset-test".into(),
            rho_limit_n: "1".into(),
            rho_limit_d: "2".into(),
        };
        let b = policy.budget().unwrap();
        let id = b.receipt().scope_id;
        b.reserve(&profile(1), 1, 1).unwrap();
        drop(b);
        let again = policy.budget().unwrap();
        assert_eq!(again.receipt().scope_id, id);
        assert!(again.reserve(&profile(1), 1, 1).is_err());
        let mut changed = policy.clone();
        changed.rho_limit_n = "100".into();
        assert!(changed.budget().is_err());
        changed.rho_limit_n = "01".into();
        assert!(changed.validate().is_err());
        changed = policy;
        changed.name = "".into();
        assert!(changed.validate().is_err());
    }
    fn profile(sigma: u32) -> NetShaperProfile {
        NetShaperProfile::new(
            1,
            Duration::from_millis(10),
            Duration::from_secs(1),
            Duration::from_millis(1),
            1,
            1,
            sigma,
            1,
            1,
        )
        .unwrap()
    }
    #[test]
    fn exact_mixed_denominators_transactional_refusal_and_single_use_grants() {
        let b = GaussianBudget::new(5, 8).unwrap();
        let a = profile(1); // 1/2
        let c = profile(2); // 1/8
        let mut r = b.reserve(&a, 1, 1).unwrap();
        assert!(r.take_epoch(&c).is_err());
        r.take_epoch(&a).unwrap();
        assert!(r.take_epoch(&a).is_err());
        assert!(b.reserve(&a, 1, 1).is_err());
        b.reserve(&c, 1, 1).unwrap();
        let receipt = b.receipt();
        assert_eq!(receipt.rho_numerator, "5");
        assert_eq!(receipt.rho_denominator, "8");
        assert_eq!(receipt.reserved_releases, 2);
        assert!(b.reserve(&a, u32::MAX, 2).is_err());
        assert!(b.reserve(&a, 0, 1).is_err());
        assert!(b.reserve(&a, 1, 0).is_err());
        assert_eq!(b.receipt(), receipt);
    }
    #[test]
    fn concurrent_retry_owners_share_one_irrevocable_budget() {
        let b = GaussianBudget::new(1, 1).unwrap();
        let p = profile(1);
        let admitted = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..16)
                .map(|_| scope.spawn(|| b.reserve(&p, 1, 1).is_ok()))
                .collect();
            handles
                .into_iter()
                .map(|h| usize::from(h.join().unwrap()))
                .sum::<usize>()
        });
        assert_eq!(admitted, 2);
        assert_eq!(b.receipt().reserved_releases, 2);
    }
}
