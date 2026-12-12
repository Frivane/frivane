//! TCP connections held per network source (IPv4 address or IPv6 /64).
//!
//! A TCP source is real, so a source at its bound is refused and nobody else
//! is replaced. The bound is wide, because a carrier-grade NAT puts many
//! honest users behind one IPv4 address.
use crate::source_prefix::Source;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

type Held = Arc<Mutex<HashMap<Source, usize>>>;

pub(super) struct SourceConnections {
    held: Held,
    per_source: usize,
}

/// One counted connection. Dropping it returns the count.
pub(super) struct SourceConnection {
    held: Held,
    source: Source,
}

impl SourceConnections {
    pub(super) fn new(per_source: usize) -> Self {
        Self {
            held: Held::default(),
            per_source,
        }
    }

    pub(super) fn try_acquire(&self, peer: IpAddr) -> Option<SourceConnection> {
        let source = Source::of(peer);
        let mut held = self.held.lock().unwrap_or_else(|error| error.into_inner());
        let count = held.get(&source).copied().unwrap_or(0);
        if count >= self.per_source {
            return None;
        }
        held.insert(source, count + 1);
        Some(SourceConnection {
            held: self.held.clone(),
            source,
        })
    }
}

impl Drop for SourceConnection {
    fn drop(&mut self) {
        let mut held = self.held.lock().unwrap_or_else(|error| error.into_inner());
        if let Some(count) = held.get_mut(&self.source) {
            *count -= 1;
            if *count == 0 {
                held.remove(&self.source);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_source_is_bounded_and_its_slots_come_back() {
        let connections = SourceConnections::new(2);
        let ip = |text: &str| -> IpAddr { text.parse().unwrap() };
        let first = connections.try_acquire(ip("2001:db8:1:2::1")).unwrap();
        let _second = connections.try_acquire(ip("2001:db8:1:2::2")).unwrap();
        assert!(connections.try_acquire(ip("2001:db8:1:2::3")).is_none());
        let other = connections.try_acquire(ip("2001:db8:1:3::1")).unwrap();
        drop(first);
        assert!(connections.try_acquire(ip("2001:db8:1:2::3")).is_some());
        drop(other);
        assert_eq!(connections.held.lock().unwrap().len(), 1);
    }
}
