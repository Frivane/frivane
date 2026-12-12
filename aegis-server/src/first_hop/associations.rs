//! Bounded table of UDP associations. Pure data: no sockets and no clock.
//!
//! The source address of a datagram is free to forge, so a full table must
//! not mean that new clients are dropped until somebody goes idle. An
//! association is *proven* once its client has sent a datagram after it was
//! sent a reply. A forger that cannot read replies can still guess the moment,
//! so this only orders replacement and is not authentication.
//!
//! * One network prefix (IPv4 /24, IPv6 /64) holds at most `per_prefix`.
//!   Forging inside one's own network is the easiest kind, and the bound is
//!   wide enough for many clients behind one carrier-grade NAT.
//! * When the prefix or the whole table is full, a newcomer replaces the
//!   oldest unproven association there, then the proven one that has been
//!   silent for longest, if that is at least `stale`.
//! * An unproven association younger than `grace` is not replaced. Without
//!   that, a fast flood would push out every honest client before its first
//!   round trip. It also bounds how many sessions per second can be opened
//!   through a full table.
//!
//! Every operation is O(log capacity).
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::time::Instant;

#[derive(Clone, Copy, Debug)]
pub(super) struct Bounds {
    pub capacity: usize,
    pub per_prefix: usize,
    pub grace: Duration,
    pub stale: Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Prefix {
    V4([u8; 3]),
    V6([u8; 8]),
}

impl Prefix {
    fn of(peer: SocketAddr) -> Self {
        match peer.ip().to_canonical() {
            IpAddr::V4(ip) => {
                let [a, b, c, _] = ip.octets();
                Self::V4([a, b, c])
            }
            IpAddr::V6(ip) => {
                let [a, b, c, d, e, f, g, h, ..] = ip.octets();
                Self::V6([a, b, c, d, e, f, g, h])
            }
        }
    }
}

/// Position in an order. The generation breaks ties and names the entry.
type Position = (Instant, u64, SocketAddr);

/// Members of the table or of one prefix, oldest first in both sets.
#[derive(Default)]
struct Order {
    /// By creation.
    unproven: BTreeSet<Position>,
    /// By the last datagram from the client.
    proven: BTreeSet<Position>,
}

impl Order {
    fn len(&self) -> usize {
        self.unproven.len() + self.proven.len()
    }

    fn set(&mut self, proven: bool) -> &mut BTreeSet<Position> {
        if proven {
            &mut self.proven
        } else {
            &mut self.unproven
        }
    }

    fn victim(&self, now: Instant, bounds: &Bounds) -> Option<SocketAddr> {
        let old = |set: &BTreeSet<Position>, age: Duration| {
            set.first()
                .filter(|(since, ..)| now.saturating_duration_since(*since) >= age)
                .map(|(.., peer)| *peer)
        };
        old(&self.unproven, bounds.grace).or_else(|| old(&self.proven, bounds.stale))
    }
}

struct Entry<T> {
    value: T,
    generation: u64,
    /// Creation while unproven, then the last recorded client datagram.
    since: Instant,
    proven: bool,
}

pub(super) struct Associations<T> {
    bounds: Bounds,
    entries: HashMap<SocketAddr, Entry<T>>,
    all: Order,
    prefixes: HashMap<Prefix, Order>,
    generation: u64,
}

impl<T> Associations<T> {
    pub(super) fn new(bounds: Bounds) -> Self {
        Self {
            bounds,
            entries: HashMap::new(),
            all: Order::default(),
            prefixes: HashMap::new(),
            generation: 0,
        }
    }

    /// The association of a datagram that just arrived from `peer`.
    /// `answered` tells whether a reply was already sent to this client.
    pub(super) fn touch(
        &mut self,
        peer: SocketAddr,
        now: Instant,
        answered: impl FnOnce(&T) -> bool,
    ) -> Option<&T> {
        let entry = self.entries.get_mut(&peer)?;
        let proven = entry.proven || answered(&entry.value);
        // Positions of a busy client need no update for every datagram.
        let fresh = now.saturating_duration_since(entry.since) < self.bounds.stale / 16;
        if proven && !(entry.proven && fresh) {
            let from = (entry.since, entry.generation, peer);
            let to = (now, entry.generation, peer);
            let was = std::mem::replace(&mut entry.proven, true);
            entry.since = now;
            let prefix = self.prefixes.entry(Prefix::of(peer)).or_default();
            for order in [&mut self.all, prefix] {
                order.set(was).remove(&from);
                order.set(true).insert(to);
            }
        }
        self.entries.get(&peer).map(|entry| &entry.value)
    }

    /// Insert a new client and return its generation, or `None` when nothing
    /// may be replaced. A replaced value is dropped, which ends its session.
    pub(super) fn insert(&mut self, peer: SocketAddr, value: T, now: Instant) -> Option<u64> {
        debug_assert!(!self.entries.contains_key(&peer));
        let prefix = Prefix::of(peer);
        let own = self.prefixes.get(&prefix);
        let victim = if own.map_or(0, Order::len) >= self.bounds.per_prefix {
            Some(own?.victim(now, &self.bounds)?)
        } else if self.entries.len() >= self.bounds.capacity {
            Some(self.all.victim(now, &self.bounds)?)
        } else {
            None
        };
        if let Some(victim) = victim {
            self.take(victim);
        }
        self.generation += 1;
        let generation = self.generation;
        let position = (now, generation, peer);
        self.all.unproven.insert(position);
        self.prefixes
            .entry(prefix)
            .or_default()
            .unproven
            .insert(position);
        self.entries.insert(
            peer,
            Entry {
                value,
                generation,
                since: now,
                proven: false,
            },
        );
        Some(generation)
    }

    /// A session ended. Ignored if the client has a newer association.
    pub(super) fn remove(&mut self, peer: SocketAddr, generation: u64) {
        if self
            .entries
            .get(&peer)
            .is_some_and(|entry| entry.generation == generation)
        {
            self.take(peer);
        }
    }

    fn take(&mut self, peer: SocketAddr) {
        let Some(entry) = self.entries.remove(&peer) else {
            return;
        };
        let position = (entry.since, entry.generation, peer);
        self.all.set(entry.proven).remove(&position);
        let prefix = Prefix::of(peer);
        if let Some(order) = self.prefixes.get_mut(&prefix) {
            order.set(entry.proven).remove(&position);
            if order.len() == 0 {
                self.prefixes.remove(&prefix);
            }
        }
    }
}

#[cfg(test)]
#[path = "associations_tests.rs"]
mod tests;
