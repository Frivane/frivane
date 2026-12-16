//! Established-session accounting: the global, per-peer and per-device counts
//! under one lock, and displacement of a device's own longest-quiet session
//! when that device is at its quota.
//!
//! After an address change the relay still holds the device's sessions from
//! its previous address: nothing from that address reaches the relay any more
//! to close them, so they last until their transport times out. Meanwhile the
//! device reopens its flows from the new address and reaches its quota with
//! sessions that are already dead. Which address a session came from says
//! little: an address may come back (A, B, A), sit behind a mobile NAT, or be
//! one of an IPv4 and IPv6 pair in use at once. Traffic says more. So a device
//! at its quota displaces its own session that has carried no traffic for the
//! longest time, whatever its address, if that session has been quiet for at
//! least [`QUIET`]. When every session of the device carried traffic within
//! [`QUIET`], the device is refused for its quota as before. Another device's
//! sessions are never touched, and displacement only replaces a slot, so no
//! bound is ever exceeded. A session whose own stream shows little of its
//! traffic (QUIC datagrams) also counts its connection's receipts from the
//! client: those stop when the client's address is gone.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::SessionQuota;

/// A session quiet for less than this is never displaced.
pub const QUIET: Duration = Duration::from_secs(5);

/// Authenticated device identity: SHA-256 of its verified leaf certificate.
pub(super) type DeviceKey = [u8; 32];

#[derive(Default)]
pub(super) struct SessionLedger {
    pub(super) total: usize,
    pub(super) peers: HashMap<Option<IpAddr>, usize>,
    pub(super) devices: HashMap<DeviceKey, usize>,
    live: HashMap<DeviceKey, DeviceSessions>,
    sequence: u64,
}

/// One device's live sessions by admission number, with the peer each is
/// charged to.
type DeviceSessions = BTreeMap<u64, (Option<IpAddr>, Arc<SessionState>)>;

struct SessionState {
    /// Milliseconds since the pool's epoch at the session's last traffic.
    active: AtomicU64,
    displaced: AtomicBool,
    notify: tokio::sync::Notify,
}

fn release_count<K: std::hash::Hash + Eq>(counts: &mut HashMap<K, usize>, key: &K) {
    if let Some(count) = counts.get_mut(key) {
        *count -= 1;
        if *count == 0 {
            counts.remove(key);
        }
    }
}

impl SessionLedger {
    /// Nothing charged and no session left behind.
    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.total == 0 && self.peers.is_empty() && self.devices.is_empty() && self.live.is_empty()
    }

    /// The device's session quiet for longest, if quiet for `QUIET` or more.
    fn quietest(&self, device: &DeviceKey, now: u64) -> Option<u64> {
        let quiet = QUIET.as_millis() as u64;
        self.live
            .get(device)?
            .iter()
            .map(|(sequence, (_, state))| (state.active.load(Ordering::Acquire), *sequence))
            .filter(|(active, _)| now.saturating_sub(*active) >= quiet)
            .min()
            .map(|(_, sequence)| sequence)
    }

    /// Return the counts of one live session; None if it is gone already.
    fn release(&mut self, device: &DeviceKey, sequence: u64) -> Option<Arc<SessionState>> {
        let sessions = self.live.get_mut(device)?;
        let (peer, state) = sessions.remove(&sequence)?;
        if sessions.is_empty() {
            self.live.remove(device);
        }
        self.total -= 1;
        release_count(&mut self.peers, &peer);
        release_count(&mut self.devices, device);
        Some(state)
    }
}

/// Global, per-peer and per-device established-session accounting under one
/// lock, so every bound is checked and charged atomically.
#[derive(Clone)]
pub(super) struct SessionPool {
    pub(super) ledger: Arc<Mutex<SessionLedger>>,
    pub(super) quota: SessionQuota,
    epoch: Instant,
}

/// One established-session slot. Dropping it returns the global, peer and
/// device counts together. The only other release is displacement by the
/// same device at its quota, which the holder learns from
/// [`SessionPermit::displaced`] and must answer by ending the session.
pub struct SessionPermit {
    ledger: Arc<Mutex<SessionLedger>>,
    device: DeviceKey,
    sequence: u64,
    state: Arc<SessionState>,
    epoch: Instant,
}

fn since(epoch: Instant) -> u64 {
    epoch.elapsed().as_millis() as u64
}

impl SessionPool {
    pub(super) fn new(quota: SessionQuota) -> Self {
        // An hour before now, so a test can date a session back.
        let epoch = Instant::now()
            .checked_sub(Duration::from_secs(3600))
            .unwrap_or_else(Instant::now);
        Self {
            ledger: Arc::new(Mutex::new(SessionLedger::default())),
            quota,
            epoch,
        }
    }

    pub(super) fn acquire(
        &self,
        peer: Option<IpAddr>,
        per_peer: usize,
        device: DeviceKey,
    ) -> io::Result<SessionPermit> {
        let quota = self.quota;
        let now = since(self.epoch);
        let mut ledger = self.ledger.lock().unwrap_or_else(|e| e.into_inner());
        let mut device_held = ledger.devices.get(&device).copied().unwrap_or(0);
        let mut displace = None;
        if device_held >= quota.per_device {
            displace = Some(
                ledger
                    .quietest(&device, now)
                    .ok_or_else(super::device_quota)?,
            );
            device_held -= 1;
        }
        // The displaced session's peer count is returned only if the
        // admission goes ahead.
        let displaced_peer =
            displace.and_then(|sequence| ledger.live.get(&device)?.get(&sequence).map(|(p, _)| *p));
        let peer_held = ledger.peers.get(&peer).copied().unwrap_or(0)
            - usize::from(displaced_peer == Some(peer));
        if peer_held >= per_peer {
            return Err(super::capacity());
        }
        // A device below its floor may take any free slot. Every other
        // admission leaves the reserved slots for such devices.
        let open = if device_held < quota.reserved_per_device {
            quota.total
        } else {
            quota.total - quota.reserved
        };
        if ledger.total - usize::from(displace.is_some()) >= open {
            return Err(super::capacity());
        }
        if let Some(state) = displace.and_then(|sequence| ledger.release(&device, sequence)) {
            state.displaced.store(true, Ordering::Release);
            state.notify.notify_one();
        }
        ledger.sequence += 1;
        let sequence = ledger.sequence;
        ledger.total += 1;
        *ledger.peers.entry(peer).or_default() += 1;
        *ledger.devices.entry(device).or_default() += 1;
        let state = Arc::new(SessionState {
            active: AtomicU64::new(now),
            displaced: AtomicBool::new(false),
            notify: tokio::sync::Notify::new(),
        });
        ledger
            .live
            .entry(device)
            .or_default()
            .insert(sequence, (peer, state.clone()));
        Ok(SessionPermit {
            ledger: self.ledger.clone(),
            device,
            sequence,
            state,
            epoch: self.epoch,
        })
    }

    pub(super) fn held(&self) -> usize {
        self.ledger.lock().unwrap_or_else(|e| e.into_inner()).total
    }
}

impl SessionPermit {
    /// Completes once the same device displaced this session at its quota;
    /// its counts are already returned. Pending forever otherwise. The error
    /// is the idle timeout's, so a displaced session ends exactly as an idle
    /// one does and nothing outside tells the two apart.
    pub async fn displaced(&self) -> io::Error {
        loop {
            let notified = self.state.notify.notified();
            if self.state.displaced.load(Ordering::Acquire) {
                return super::idle_timeout();
            }
            notified.await;
        }
    }

    pub fn is_displaced(&self) -> bool {
        self.state.displaced.load(Ordering::Acquire)
    }

    /// The session carried traffic now.
    pub fn touch(&self) {
        self.state
            .active
            .store(since(self.epoch), Ordering::Release);
    }

    /// `io`, touching this session on every byte read or written. For a
    /// stream whose writes stall when the client is gone (TCP, HTTP/2 and
    /// QUIC streams under flow control).
    pub fn touching<'a, S>(&'a self, io: &'a mut S) -> Touching<'a, S> {
        Touching {
            io,
            permit: self,
            writes: true,
        }
    }

    /// `io`, touching this session only on bytes read from the client. For a
    /// stream whose writes succeed whether or not the client is there
    /// (datagrams).
    pub fn touching_reads<'a, S>(&'a self, io: &'a mut S) -> Touching<'a, S> {
        Touching {
            io,
            permit: self,
            writes: false,
        }
    }

    /// Touch this session whenever `received` has grown since the last look,
    /// once every `every`. Never returns; run it beside the session.
    pub async fn touch_on_receipts(&self, mut received: impl FnMut() -> u64, every: Duration) {
        let mut seen = received();
        loop {
            tokio::time::sleep(every).await;
            let now = received();
            if now != seen {
                seen = now;
                self.touch();
            }
        }
    }

    /// Date the last traffic back by `quiet`.
    #[cfg(test)]
    pub(super) fn quiet_for(&self, quiet: Duration) {
        let at = since(self.epoch).saturating_sub(quiet.as_millis() as u64);
        self.state.active.store(at, Ordering::Release);
    }
}

impl Drop for SessionPermit {
    fn drop(&mut self) {
        self.ledger
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .release(&self.device, self.sequence);
    }
}

/// A stream whose reads and writes count as its session's traffic.
pub struct Touching<'a, S> {
    io: &'a mut S,
    permit: &'a SessionPermit,
    writes: bool,
}

impl<S: AsyncRead + Unpin> AsyncRead for Touching<'_, S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buffer.filled().len();
        let result = Pin::new(&mut *self.io).poll_read(cx, buffer);
        if buffer.filled().len() > before {
            self.permit.touch();
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Touching<'_, S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut *self.io).poll_write(cx, bytes);
        if self.writes && matches!(result, Poll::Ready(Ok(n)) if n > 0) {
            self.permit.touch();
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.io).poll_shutdown(cx)
    }
}
