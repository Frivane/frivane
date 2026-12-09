//! Idle outer connections kept after the last authenticated stream.
//!
//! The client pool holds four direct carriers. Without a matching cap, one
//! device certificate can occupy every `max_connections` slot for the whole
//! post-auth hold. Active streams are never closed here. A connection with
//! no device certificate (legacy token, handshake still in admission) is
//! not counted. The first fingerprint bound to a connection wins; a CDN
//! origin that multiplexes several devices stays one hold.

use std::sync::{Mutex, OnceLock};

/// Matches the client's outer pool. A fifth idle connection for the same
/// device certificate is told to close; the four newer ones stay.
pub(crate) const MAX_IDLE_HOLDS_PER_DEVICE: usize = 4;

struct Entry {
    id: u64,
    device: Option<[u8; 32]>,
    streams: usize,
    /// HTTP 200 is out, and device authentication has not finished.
    pending: usize,
    close: tokio::sync::watch::Sender<bool>,
}

#[derive(Default)]
pub(crate) struct Ledger {
    next: u64,
    entries: Vec<Entry>,
}

impl Ledger {
    pub(crate) fn open(&mut self) -> (u64, tokio::sync::watch::Receiver<bool>) {
        self.next = self.next.saturating_add(1);
        let (close, watch) = tokio::sync::watch::channel(false);
        let id = self.next;
        self.entries.push(Entry {
            id,
            device: None,
            streams: 0,
            pending: 0,
            close,
        });
        (id, watch)
    }

    pub(crate) fn bind(&mut self, id: u64, device: [u8; 32]) {
        let Some(entry) = self.entries.iter_mut().find(|entry| entry.id == id) else {
            return;
        };
        if entry.device.is_none() {
            entry.device = Some(device);
        }
        let bound = entry.device;
        if let Some(device) = bound {
            self.evict(device);
        }
    }

    pub(crate) fn opened(&mut self, id: u64) {
        if let Some(entry) = self.entries.iter_mut().find(|entry| entry.id == id) {
            entry.streams = entry.streams.saturating_add(1);
        }
    }

    fn begin_admission(&mut self, id: u64) {
        if let Some(entry) = self.entries.iter_mut().find(|entry| entry.id == id) {
            entry.pending = entry.pending.saturating_add(1);
        }
    }

    fn end_admission(&mut self, id: u64) {
        let device = self
            .entries
            .iter_mut()
            .find(|entry| entry.id == id)
            .and_then(|entry| {
                entry.pending = entry.pending.saturating_sub(1);
                (entry.pending == 0 && entry.streams == 0)
                    .then_some(entry.device)
                    .flatten()
            });
        if let Some(device) = device {
            self.evict(device);
        }
    }

    pub(crate) fn closed(&mut self, id: u64) {
        let device = self
            .entries
            .iter_mut()
            .find(|entry| entry.id == id)
            .and_then(|entry| {
                entry.streams = entry.streams.saturating_sub(1);
                if entry.streams == 0 && entry.pending == 0 {
                    entry.device
                } else {
                    None
                }
            });
        if let Some(device) = device {
            self.evict(device);
        }
    }

    pub(crate) fn release(&mut self, id: u64) {
        self.entries.retain(|entry| entry.id != id);
    }

    fn evict(&mut self, device: [u8; 32]) {
        let idle: Vec<u64> = self
            .entries
            .iter()
            .filter(|entry| {
                entry.device == Some(device)
                    && entry.streams == 0
                    && entry.pending == 0
                    && !*entry.close.borrow()
            })
            .map(|entry| entry.id)
            .collect();
        let overflow = idle.len().saturating_sub(MAX_IDLE_HOLDS_PER_DEVICE);
        for id in idle.into_iter().take(overflow) {
            if let Some(entry) = self.entries.iter().find(|entry| entry.id == id) {
                let _ = entry.close.send(true);
            }
        }
    }

    #[cfg(test)]
    fn signalled(&self, id: u64) -> bool {
        self.entries
            .iter()
            .find(|entry| entry.id == id)
            .is_some_and(|entry| *entry.close.borrow())
    }
}

fn shared() -> &'static Mutex<Ledger> {
    static LEDGER: OnceLock<Mutex<Ledger>> = OnceLock::new();
    LEDGER.get_or_init(|| Mutex::new(Ledger::default()))
}

fn with_ledger(body: impl FnOnce(&mut Ledger)) {
    let mut ledger = shared().lock().unwrap_or_else(|error| error.into_inner());
    body(&mut ledger);
}

pub(crate) fn bind(id: u64, device: [u8; 32]) {
    with_ledger(|ledger| ledger.bind(id, device));
}

pub(crate) fn opened(id: u64) {
    with_ledger(|ledger| ledger.opened(id));
}

pub(crate) fn begin_admission(id: u64) {
    with_ledger(|ledger| ledger.begin_admission(id));
}

pub(crate) fn end_admission(id: u64) {
    with_ledger(|ledger| ledger.end_admission(id));
}

pub(crate) fn closed(id: u64) {
    with_ledger(|ledger| ledger.closed(id));
}

/// One outer connection. Drop releases the slot even if the peer vanishes
/// before the close signal is observed.
pub(crate) struct Registration {
    id: u64,
    closed: tokio::sync::watch::Receiver<bool>,
}

impl Registration {
    pub(crate) fn register() -> Self {
        let (id, closed) = {
            let mut ledger = shared().lock().unwrap_or_else(|error| error.into_inner());
            ledger.open()
        };
        Self { id, closed }
    }

    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    /// Resolves when this connection is the one past the per-device cap.
    /// Cancel-safe: `watch::Receiver::wait_for` keeps the last seen version.
    pub(crate) async fn until_closed(&mut self) {
        if *self.closed.borrow() {
            return;
        }
        let _ = self.closed.wait_for(|closed| *closed).await;
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        with_ledger(|ledger| ledger.release(self.id));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn idle(ledger: &mut Ledger, device: [u8; 32]) -> (u64, tokio::sync::watch::Receiver<bool>) {
        let (id, watch) = ledger.open();
        ledger.opened(id);
        ledger.bind(id, device);
        ledger.closed(id);
        (id, watch)
    }

    #[test]
    fn a_fifth_idle_connection_closes_the_oldest() {
        let mut ledger = Ledger::default();
        let device = [7u8; 32];
        let mut held = Vec::new();
        for _ in 0..4 {
            held.push(idle(&mut ledger, device));
        }
        assert!(held.iter().all(|(_, watch)| !*watch.borrow()));
        let (fifth, fifth_watch) = idle(&mut ledger, device);
        assert!(ledger.signalled(held[0].0));
        assert!(!*held[1].1.borrow());
        assert!(!*fifth_watch.borrow());
        let _ = fifth;
    }

    #[test]
    fn a_stream_in_admission_is_not_an_idle_hold() {
        let mut ledger = Ledger::default();
        let device = [9u8; 32];
        let (busy, busy_watch) = ledger.open();
        ledger.bind(busy, device);
        ledger.begin_admission(busy);
        let mut idle_holds = Vec::new();
        for _ in 0..5 {
            idle_holds.push(idle(&mut ledger, device));
        }
        assert!(!*busy_watch.borrow());
        assert!(ledger.signalled(idle_holds[0].0));
    }

    #[test]
    fn an_open_stream_is_not_an_idle_hold() {
        let mut ledger = Ledger::default();
        let device = [8u8; 32];
        let (busy, busy_watch) = ledger.open();
        ledger.bind(busy, device);
        ledger.opened(busy);
        let mut idle_holds = Vec::new();
        for _ in 0..4 {
            idle_holds.push(idle(&mut ledger, device));
        }
        assert!(!*busy_watch.borrow());
        assert!(idle_holds.iter().all(|(_, watch)| !*watch.borrow()));
    }

    #[test]
    fn an_unbound_connection_does_not_count() {
        let mut ledger = Ledger::default();
        for _ in 0..8 {
            let (id, watch) = ledger.open();
            ledger.opened(id);
            ledger.closed(id);
            assert!(!*watch.borrow());
        }
    }

    #[test]
    fn devices_do_not_share_the_cap() {
        let mut ledger = Ledger::default();
        for device in [[1u8; 32], [2u8; 32]] {
            for _ in 0..4 {
                let (_, watch) = idle(&mut ledger, device);
                assert!(!*watch.borrow());
            }
        }
    }
}
