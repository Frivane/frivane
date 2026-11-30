//! Fair admission for unauthenticated enrollment connections.
//!
//! Anyone can complete the authority's outer TLS, HTTP/2 and inner
//! enrollment handshakes: the invitation or device proof arrives only after
//! them. Capacity is therefore held by unauthenticated peers, and a single
//! network source must not be able to hold all of it (security-audit finding
//! 32). The same bound protects the relay's variant-B enrollment forwarder,
//! keyed by the end-client address the relay trusts.
//!
//! * A source holds at most `per_source` of `capacity` slots.
//! * When the pool is full, or the newcomer's source is at its bound, the
//!   newcomer displaces one *displaceable* holder: admitted at least `grace`
//!   ago and not inside a protected step (issuer signing). The victim comes
//!   from the source holding the most slots, provided that source holds more
//!   than the newcomer's source; otherwise from the newcomer's own source.
//!   Ties go to the oldest holder. Without such a victim the newcomer is
//!   refused, exactly as a full pool refused it before.
//!
//! A displaced lease leaves the accounting at once, so neither bound ever
//! grows, and its owner is signalled to drop the connection the same way its
//! deadline would. A displaced owner that has not yet seen the signal is
//! still refused a protected step, so it never starts signing. Nothing here
//! changes TLS, HTTP/2 or response shapes.
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::Instant;

/// One network source: an IPv4 address or an IPv6 /64 (one subscriber
/// allocation). IPv4-mapped IPv6 is the IPv4 address. A relay forwarder
/// supplies the end-client address it trusts, or `Unknown` without one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Source {
    V4([u8; 4]),
    V6Prefix([u8; 8]),
    Unknown,
}

impl Source {
    pub(crate) fn of(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(ip) => Self::V4(ip.octets()),
            IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
                Some(ip) => Self::V4(ip.octets()),
                None => {
                    let mut prefix = [0; 8];
                    prefix.copy_from_slice(&ip.octets()[..8]);
                    Self::V6Prefix(prefix)
                }
            },
        }
    }

    pub(crate) fn of_client(ip: Option<IpAddr>) -> Self {
        ip.map_or(Self::Unknown, Self::of)
    }
}

struct Holder {
    source: Source,
    admitted: Instant,
    protected: usize,
    displaced: Arc<Notify>,
}

#[derive(Default)]
struct State {
    next: u64,
    holders: HashMap<u64, Holder>,
    held: HashMap<Source, usize>,
    contended: bool,
}

impl State {
    fn held(&self, source: Source) -> usize {
        self.held.get(&source).copied().unwrap_or(0)
    }

    fn remove(&mut self, id: u64) -> Option<Holder> {
        let holder = self.holders.remove(&id)?;
        if let Some(count) = self.held.get_mut(&holder.source) {
            *count -= 1;
            if *count == 0 {
                self.held.remove(&holder.source);
            }
        }
        Some(holder)
    }
}

fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(|error| error.into_inner())
}

pub(crate) struct FairAdmission {
    state: Arc<Mutex<State>>,
    capacity: usize,
    per_source: usize,
    grace: Duration,
    component: &'static str,
}

/// Outcome of one admission decision, for logs and tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Decision {
    Admitted,
    Displaced,
    Refused,
}

impl FairAdmission {
    pub(crate) fn new(
        capacity: usize,
        per_source: usize,
        grace: Duration,
        component: &'static str,
    ) -> Self {
        assert!(per_source > 0 && per_source <= capacity);
        Self {
            state: Arc::default(),
            capacity,
            per_source,
            grace,
            component,
        }
    }

    pub(crate) fn admit(&self, source: Source) -> Option<Lease> {
        self.admit_at(source, Instant::now()).0
    }

    fn admit_at(&self, source: Source, now: Instant) -> (Option<Lease>, Decision) {
        let mut state = lock(&self.state);
        let held = state.held(source);
        let at_bound = held >= self.per_source;
        let decision = if at_bound || state.holders.len() >= self.capacity {
            let displaceable = |holder: &Holder| {
                holder.protected == 0
                    && now.saturating_duration_since(holder.admitted) >= self.grace
            };
            let victim = state
                .holders
                .iter()
                .filter(|(_, holder)| {
                    displaceable(holder)
                        && (holder.source == source
                            || (!at_bound && state.held(holder.source) > held))
                })
                .max_by_key(|(id, holder)| {
                    (
                        state.held(holder.source),
                        std::cmp::Reverse(holder.admitted),
                        std::cmp::Reverse(**id),
                    )
                })
                .map(|(id, _)| *id);
            match victim {
                Some(id) => {
                    if let Some(victim) = state.remove(id) {
                        victim.displaced.notify_one();
                    }
                    Decision::Displaced
                }
                None => Decision::Refused,
            }
        } else {
            Decision::Admitted
        };
        self.note(&mut state, decision);
        if decision == Decision::Refused {
            return (None, decision);
        }
        let id = state.next;
        state.next += 1;
        let displaced = Arc::new(Notify::new());
        state.holders.insert(
            id,
            Holder {
                source,
                admitted: now,
                protected: 0,
                displaced: displaced.clone(),
            },
        );
        *state.held.entry(source).or_default() += 1;
        (
            Some(Lease {
                id,
                state: self.state.clone(),
                displaced,
            }),
            decision,
        )
    }

    /// One warning per contention episode; the episode ends once the pool is
    /// back under half. No peer address or source is logged.
    fn note(&self, state: &mut State, decision: Decision) {
        match decision {
            Decision::Admitted => {
                if state.contended && state.holders.len() < self.capacity / 2 {
                    state.contended = false;
                }
            }
            Decision::Displaced | Decision::Refused => {
                tracing::debug!(
                    event_code = "enrollment_admission_contended",
                    component = self.component,
                    displaced = decision == Decision::Displaced,
                    "enrollment capacity contended"
                );
                if !state.contended {
                    state.contended = true;
                    tracing::warn!(
                        event_code = "enrollment_admission_contended",
                        component = self.component,
                        capacity = self.capacity,
                        per_source = self.per_source,
                        holders = state.holders.len(),
                        sources = state.held.len(),
                        "enrollment capacity is contended; quiet holders are displaced and \
                         sources over their share are refused"
                    );
                }
            }
        }
    }
}

/// One admitted connection. Dropping it releases the slot.
pub(crate) struct Lease {
    id: u64,
    state: Arc<Mutex<State>>,
    displaced: Arc<Notify>,
}

impl Lease {
    /// Completes once a newcomer has displaced this holder.
    pub(crate) async fn displaced(&self) {
        self.displaced.notified().await;
    }

    /// Guard for a step that must not be displaced (issuer signing), decided
    /// under the admission lock. `None` once a newcomer has displaced this
    /// holder, so a stale lease never starts the step; while the guard
    /// lives, the holder cannot be displaced.
    pub(crate) fn protect_if_live(&self) -> Option<Protected> {
        let mut state = lock(&self.state);
        let holder = state.holders.get_mut(&self.id)?;
        holder.protected += 1;
        Some(Protected {
            id: self.id,
            state: self.state.clone(),
        })
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        lock(&self.state).remove(self.id);
    }
}

pub(crate) struct Protected {
    id: u64,
    state: Arc<Mutex<State>>,
}

impl Drop for Protected {
    fn drop(&mut self) {
        if let Some(holder) = lock(&self.state).holders.get_mut(&self.id) {
            holder.protected = holder.protected.saturating_sub(1);
        }
    }
}

#[cfg(test)]
#[path = "enrollment_admission_tests.rs"]
mod tests;
