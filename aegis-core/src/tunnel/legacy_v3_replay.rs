//! Bounded memory of legacy v3 session nonces.
//!
//! Current clients already draw a fresh 16-byte session nonce inside every
//! sealed request. This window remembers those nonces per caller-supplied key
//! id. It does not change the wire format. [`super::open_tunnel_request`] still
//! accepts the same bytes twice; the relay admits the nonce before it opens a
//! target.
//!
//! A repeated nonce yields [`FrameRefusal::Replay`]. That result names only
//! this frame. The window does not revoke the key, drop another frame, ban a
//! peer, or write a log. The auth secret is not stored. The key id must be the
//! public label of the matching key, never the secret itself.
//!
//! The frame carries no timestamp. Retention is how long this process remembers
//! a nonce after first accepting it. A captured frame that this process has
//! not yet seen is still accepted once. After expiry or eviction that same
//! frame can be accepted again: that is the residual of a bounded window.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::{decode_tunnel_request, OpenedTunnelRequest};
use crate::error::AegisError;

/// Hard cap on remembered keys. A larger [`Bounds::max_keys`] is rejected.
pub const MAX_KEYS: usize = 64;
/// Hard cap on remembered nonces for one key.
pub const MAX_NONCES_PER_KEY: usize = 4096;
/// Hard cap on a key id. Longer ids are refused and not stored.
pub const MAX_KEY_ID_LEN: usize = 64;
/// Hard cap on retention. A longer [`Bounds::retain`] is rejected.
pub const MAX_RETAIN: Duration = Duration::from_secs(24 * 60 * 60);

/// Bounds the relay installs. A ninth key, or nonce 1025 on one key, evicts
/// the oldest entry. A frame evicted or retained past 15 minutes can be
/// accepted again. Restarting the process forgets every nonce.
pub const PROPOSED_KEYS: usize = 8;
pub const PROPOSED_NONCES_PER_KEY: usize = 1024;
pub const PROPOSED_RETAIN: Duration = Duration::from_secs(15 * 60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bounds {
    pub max_keys: usize,
    pub max_nonces_per_key: usize,
    pub retain: Duration,
}

#[derive(Debug, PartialEq, Eq)]
pub enum BoundsError {
    Keys,
    Nonces,
    Retain,
}

impl std::fmt::Display for BoundsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Keys => "legacy v3 replay key cap is empty or above the hard maximum",
            Self::Nonces => "legacy v3 replay nonce cap is empty or above the hard maximum",
            Self::Retain => "legacy v3 replay retention is empty or above the hard maximum",
        })
    }
}

impl std::error::Error for BoundsError {}

/// Why one frame was not admitted. `Replay` is not an authentication failure.
#[derive(Debug)]
pub enum FrameRefusal {
    Open(AegisError),
    Replay,
}

impl std::fmt::Display for FrameRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Open(err) => write!(f, "{err}"),
            Self::Replay => f.write_str("legacy v3 frame already seen"),
        }
    }
}

impl std::error::Error for FrameRefusal {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Open(err) => Some(err),
            Self::Replay => None,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum AdmitError {
    KeyId,
    Replay,
}

impl std::fmt::Display for AdmitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::KeyId => "legacy v3 replay key id is empty or longer than 64 bytes",
            Self::Replay => "legacy v3 frame already seen",
        })
    }
}

impl std::error::Error for AdmitError {}

struct Seen {
    nonce: [u8; 16],
    at: Instant,
}

struct Slot {
    order: VecDeque<Seen>,
    present: HashSet<[u8; 16]>,
}

struct State {
    slots: HashMap<Vec<u8>, Slot>,
    oldest_first: VecDeque<Vec<u8>>,
}

/// Process-local set of session nonces already accepted for each key id.
///
/// `Debug` does not read the map. A key id and a nonce stay out of logs.
pub struct Window {
    bounds: Bounds,
    inner: Mutex<State>,
}

impl std::fmt::Debug for Window {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Window([redacted])")
    }
}

impl Window {
    pub fn try_new(bounds: Bounds) -> Result<Self, BoundsError> {
        if bounds.max_keys == 0 || bounds.max_keys > MAX_KEYS {
            return Err(BoundsError::Keys);
        }
        if bounds.max_nonces_per_key == 0 || bounds.max_nonces_per_key > MAX_NONCES_PER_KEY {
            return Err(BoundsError::Nonces);
        }
        if bounds.retain.is_zero() || bounds.retain > MAX_RETAIN {
            return Err(BoundsError::Retain);
        }
        Ok(Self {
            bounds,
            inner: Mutex::new(State {
                slots: HashMap::new(),
                oldest_first: VecDeque::new(),
            }),
        })
    }

    /// Remember `nonce` for `key_id`, or refuse a nonce still inside the window.
    ///
    /// The check and the insert are one critical section. A second caller of
    /// the same pair loses. The refusal does not remove the first admission.
    pub fn admit(&self, key_id: &[u8], nonce: &[u8; 16], now: Instant) -> Result<(), AdmitError> {
        let id = owned_key(key_id).ok_or(AdmitError::KeyId)?;
        let mut state = self.lock();
        state.expire(self.bounds.retain, now);
        if state.contains(&id, nonce) {
            return Err(AdmitError::Replay);
        }
        state.insert(id, *nonce, now, &self.bounds);
        Ok(())
    }

    /// Authenticate one v3 frame and admit its session nonce.
    ///
    /// A frame that fails the existing tag check is not remembered, so a peer
    /// without the secret cannot evict a real nonce. On [`FrameRefusal::Replay`]
    /// the caller must fail this frame only: do not open the target, do not
    /// treat it as a bad credential, and do not close another session.
    pub fn open_once(
        &self,
        frame: &[u8],
        auth_secret: &[u8],
        key_id: &[u8],
        now: Instant,
    ) -> Result<OpenedTunnelRequest, FrameRefusal> {
        let id = owned_key(key_id).ok_or_else(bad_key_id)?;
        let (opened, nonce) =
            decode_tunnel_request(frame, auth_secret).map_err(FrameRefusal::Open)?;
        self.admit(&id, &nonce, now).map_err(|err| match err {
            AdmitError::Replay => FrameRefusal::Replay,
            AdmitError::KeyId => bad_key_id(),
        })?;
        Ok(opened)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.inner.lock().unwrap_or_else(|err| err.into_inner())
    }

    #[cfg(test)]
    fn stored_nonces(&self) -> usize {
        let state = self.lock();
        state.slots.values().map(|slot| slot.order.len()).sum()
    }
}

fn bad_key_id() -> FrameRefusal {
    FrameRefusal::Open(AegisError::Config(
        "legacy v3 replay key id is empty or longer than 64 bytes".into(),
    ))
}

fn owned_key(key_id: &[u8]) -> Option<Vec<u8>> {
    if key_id.is_empty() || key_id.len() > MAX_KEY_ID_LEN {
        None
    } else {
        Some(key_id.to_vec())
    }
}

fn expired(at: Instant, retain: Duration, now: Instant) -> bool {
    match at.checked_add(retain) {
        Some(until) => now >= until,
        None => false,
    }
}

impl State {
    fn expire(&mut self, retain: Duration, now: Instant) {
        let mut empty = Vec::new();
        for (id, slot) in &mut self.slots {
            drop_expired(slot, retain, now);
            if slot.order.is_empty() {
                empty.push(id.clone());
            }
        }
        for id in empty {
            self.slots.remove(&id);
            self.oldest_first.retain(|item| item != &id);
        }
    }

    fn contains(&self, id: &[u8], nonce: &[u8; 16]) -> bool {
        self.slots
            .get(id)
            .is_some_and(|slot| slot.present.contains(nonce))
    }

    fn insert(&mut self, id: Vec<u8>, nonce: [u8; 16], now: Instant, bounds: &Bounds) {
        if self.slots.contains_key(&id) {
            self.push_nonce(&id, nonce, now, bounds.max_nonces_per_key);
            self.touch(&id);
            return;
        }
        while self.slots.len() >= bounds.max_keys {
            if !self.evict_oldest_key() {
                break;
            }
        }
        let mut slot = Slot {
            order: VecDeque::new(),
            present: HashSet::new(),
        };
        slot.present.insert(nonce);
        slot.order.push_back(Seen { nonce, at: now });
        self.slots.insert(id.clone(), slot);
        self.oldest_first.push_back(id);
    }

    fn push_nonce(&mut self, id: &[u8], nonce: [u8; 16], now: Instant, cap: usize) {
        let Some(slot) = self.slots.get_mut(id) else {
            return;
        };
        while slot.order.len() >= cap {
            let Some(old) = slot.order.pop_front() else {
                break;
            };
            slot.present.remove(&old.nonce);
        }
        slot.present.insert(nonce);
        slot.order.push_back(Seen { nonce, at: now });
    }

    fn touch(&mut self, id: &[u8]) {
        if let Some(pos) = self.oldest_first.iter().position(|item| item == id) {
            self.oldest_first.remove(pos);
        }
        self.oldest_first.push_back(id.to_vec());
    }

    fn evict_oldest_key(&mut self) -> bool {
        while let Some(id) = self.oldest_first.pop_front() {
            if self.slots.remove(&id).is_some() {
                return true;
            }
        }
        let Some(id) = self.slots.keys().next().cloned() else {
            return false;
        };
        self.slots.remove(&id);
        true
    }
}

fn drop_expired(slot: &mut Slot, retain: Duration, now: Instant) {
    while slot
        .order
        .front()
        .is_some_and(|seen| expired(seen.at, retain, now))
    {
        let Some(seen) = slot.order.pop_front() else {
            break;
        };
        slot.present.remove(&seen.nonce);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tunnel::{
        open_tunnel_request, open_tunnel_request_with_kind, seal_tunnel_datagram_request,
        seal_tunnel_request, TunnelRequest,
    };
    use std::sync::{Arc, Barrier};
    use std::thread;

    const SECRET: &[u8] = b"secret-token-value";

    fn bounds(keys: usize, nonces: usize, retain: Duration) -> Bounds {
        Bounds {
            max_keys: keys,
            max_nonces_per_key: nonces,
            retain,
        }
    }

    fn window(keys: usize, nonces: usize) -> Window {
        Window::try_new(bounds(keys, nonces, Duration::from_secs(600))).unwrap()
    }

    fn request() -> TunnelRequest {
        TunnelRequest {
            host: "replay.example".into(),
            port: 443,
        }
    }

    fn nonce(byte: u8) -> [u8; 16] {
        [byte; 16]
    }

    #[test]
    fn second_open_is_refused_and_the_first_request_stays() {
        let now = Instant::now();
        let seen = window(4, 8);
        let frame = seal_tunnel_request(&request(), SECRET).unwrap();
        let first = seen.open_once(&frame, SECRET, b"current", now).unwrap();
        assert_eq!(first.request, request());
        let second = seen.open_once(&frame, SECRET, b"current", now).unwrap_err();
        assert!(matches!(second, FrameRefusal::Replay));
        assert_eq!(first.request.host, "replay.example");
        let again = seal_tunnel_request(&request(), SECRET).unwrap();
        assert!(seen.open_once(&again, SECRET, b"current", now).is_ok());
    }

    #[test]
    fn default_open_still_accepts_the_same_frame_twice() {
        let frame = seal_tunnel_request(&request(), SECRET).unwrap();
        assert_eq!(open_tunnel_request(&frame, SECRET).unwrap(), request());
        assert_eq!(open_tunnel_request(&frame, SECRET).unwrap(), request());
        let seen = window(2, 2);
        assert!(seen
            .open_once(&frame, SECRET, b"current", Instant::now())
            .is_ok());
        assert!(matches!(
            seen.open_once(&frame, SECRET, b"current", Instant::now()),
            Err(FrameRefusal::Replay)
        ));
    }

    #[test]
    fn datagram_frame_is_refused_the_second_time() {
        let now = Instant::now();
        let seen = window(2, 4);
        let frame = seal_tunnel_datagram_request(&request(), SECRET).unwrap();
        let first = seen.open_once(&frame, SECRET, b"current", now).unwrap();
        assert_eq!(first.kind, crate::tunnel::TunnelRequestKind::Datagram);
        assert!(matches!(
            seen.open_once(&frame, SECRET, b"current", now),
            Err(FrameRefusal::Replay)
        ));
        assert!(open_tunnel_request_with_kind(&frame, SECRET).is_ok());
        assert!(open_tunnel_request_with_kind(&frame, SECRET).is_ok());
    }

    #[test]
    fn eviction_forgets_only_the_oldest_nonce() {
        let now = Instant::now();
        let seen = window(1, 2);
        let n1 = nonce(1);
        let n2 = nonce(2);
        let n3 = nonce(3);
        seen.admit(b"current", &n1, now).unwrap();
        seen.admit(b"current", &n2, now).unwrap();
        assert!(matches!(
            seen.admit(b"current", &n1, now),
            Err(AdmitError::Replay)
        ));
        seen.admit(b"current", &n3, now).unwrap();
        assert_eq!(seen.stored_nonces(), 2);
        assert!(matches!(
            seen.admit(b"current", &n2, now),
            Err(AdmitError::Replay)
        ));
        assert!(matches!(
            seen.admit(b"current", &n3, now),
            Err(AdmitError::Replay)
        ));
        seen.admit(b"current", &n1, now).unwrap();
        assert_eq!(seen.stored_nonces(), 2);
    }

    #[test]
    fn replay_does_not_refresh_a_nonce() {
        let now = Instant::now();
        let seen = window(1, 2);
        let n1 = nonce(1);
        let n2 = nonce(2);
        let n3 = nonce(3);
        seen.admit(b"current", &n1, now).unwrap();
        seen.admit(b"current", &n2, now).unwrap();
        assert!(seen.admit(b"current", &n1, now).is_err());
        seen.admit(b"current", &n3, now).unwrap();
        assert!(matches!(
            seen.admit(b"current", &n2, now),
            Err(AdmitError::Replay)
        ));
        seen.admit(b"current", &n1, now).unwrap();
    }

    #[test]
    fn retention_expires_without_sleeping() {
        let start = Instant::now();
        let retain = Duration::from_secs(10);
        let seen = Window::try_new(bounds(1, 1, retain)).unwrap();
        let n1 = nonce(9);
        seen.admit(b"current", &n1, start).unwrap();
        let still = start + retain - Duration::from_nanos(1);
        assert!(matches!(
            seen.admit(b"current", &n1, still),
            Err(AdmitError::Replay)
        ));
        let later = start + retain;
        seen.admit(b"current", &n1, later).unwrap();
        assert_eq!(seen.stored_nonces(), 1);
    }

    #[test]
    fn keys_do_not_share_a_nonce_and_the_oldest_key_is_evicted() {
        let now = Instant::now();
        let seen = window(2, 2);
        let n1 = nonce(1);
        seen.admit(b"current", &n1, now).unwrap();
        seen.admit(b"legacy", &n1, now).unwrap();
        assert!(matches!(
            seen.admit(b"current", &n1, now),
            Err(AdmitError::Replay)
        ));
        assert!(matches!(
            seen.admit(b"legacy", &n1, now),
            Err(AdmitError::Replay)
        ));
        seen.admit(b"third", &nonce(3), now).unwrap();
        assert!(matches!(
            seen.admit(b"legacy", &n1, now),
            Err(AdmitError::Replay)
        ));
        seen.admit(b"current", &n1, now).unwrap();
    }

    #[test]
    fn a_later_admit_keeps_that_key() {
        let now = Instant::now();
        let seen = window(2, 2);
        seen.admit(b"current", &nonce(1), now).unwrap();
        seen.admit(b"legacy", &nonce(2), now).unwrap();
        seen.admit(b"current", &nonce(4), now).unwrap();
        seen.admit(b"third", &nonce(3), now).unwrap();
        assert!(matches!(
            seen.admit(b"current", &nonce(1), now),
            Err(AdmitError::Replay)
        ));
        seen.admit(b"legacy", &nonce(2), now).unwrap();
    }

    #[test]
    fn a_bad_frame_does_not_occupy_the_only_slot() {
        let now = Instant::now();
        let seen = window(1, 1);
        let frame = seal_tunnel_request(&request(), SECRET).unwrap();
        assert!(matches!(
            seen.open_once(&frame, b"other-secret", b"current", now),
            Err(FrameRefusal::Open(_))
        ));
        assert_eq!(seen.stored_nonces(), 0);
        assert!(seen.open_once(&frame, SECRET, b"current", now).is_ok());
        assert!(matches!(
            seen.open_once(&frame, b"other-secret", b"current", now),
            Err(FrameRefusal::Open(_))
        ));
        assert_eq!(seen.stored_nonces(), 1);
        assert!(matches!(
            seen.open_once(&frame, SECRET, b"current", now),
            Err(FrameRefusal::Replay)
        ));
    }

    #[test]
    fn debug_names_the_window_and_not_its_contents() {
        let now = Instant::now();
        let seen = window(2, 4);
        let key = b"secret-token-value";
        let n1 = nonce(0xab);
        seen.admit(key, &n1, now).unwrap();
        let rendered = format!("{seen:?}");
        assert_eq!(rendered, "Window([redacted])");
        assert!(!rendered.contains("secret-token-value"));
        assert!(!rendered.as_bytes().windows(16).any(|part| part == n1));
        assert!(!rendered.contains("max_keys"));
        assert!(!rendered.contains("oldest_first"));
    }

    #[test]
    fn refusal_text_has_no_secret_and_no_nonce() {
        let now = Instant::now();
        let seen = window(2, 2);
        let frame = seal_tunnel_request(&request(), SECRET).unwrap();
        let (_, nonce) = super::decode_tunnel_request(&frame, SECRET).unwrap();
        let err = seen
            .open_once(&frame, SECRET, b"current", now)
            .ok()
            .and_then(|_| seen.open_once(&frame, SECRET, b"current", now).err())
            .unwrap();
        let rendered = format!("{err} {err:?}");
        assert!(!rendered.contains("secret-token-value"));
        assert!(!rendered.contains("replay.example"));
        assert!(!rendered.as_bytes().windows(16).any(|part| part == nonce));
        assert!(rendered.contains("already seen"));
    }

    #[test]
    fn empty_and_overlong_key_ids_are_refused_and_store_nothing() {
        let now = Instant::now();
        let seen = window(1, 1);
        let n1 = nonce(1);
        assert!(matches!(seen.admit(b"", &n1, now), Err(AdmitError::KeyId)));
        assert!(matches!(
            seen.admit(&[7u8; MAX_KEY_ID_LEN + 1], &n1, now),
            Err(AdmitError::KeyId)
        ));
        assert_eq!(seen.stored_nonces(), 0);
        let frame = seal_tunnel_request(&request(), SECRET).unwrap();
        assert!(matches!(
            seen.open_once(&frame, SECRET, b"", now),
            Err(FrameRefusal::Open(_))
        ));
        assert_eq!(seen.stored_nonces(), 0);
    }

    #[test]
    fn bounds_reject_empty_and_unbounded_values() {
        assert_eq!(
            Window::try_new(bounds(0, 1, Duration::from_secs(1))).unwrap_err(),
            BoundsError::Keys
        );
        assert_eq!(
            Window::try_new(bounds(MAX_KEYS + 1, 1, Duration::from_secs(1))).unwrap_err(),
            BoundsError::Keys
        );
        assert_eq!(
            Window::try_new(bounds(1, 0, Duration::from_secs(1))).unwrap_err(),
            BoundsError::Nonces
        );
        assert_eq!(
            Window::try_new(bounds(1, MAX_NONCES_PER_KEY + 1, Duration::from_secs(1))).unwrap_err(),
            BoundsError::Nonces
        );
        assert_eq!(
            Window::try_new(bounds(1, 1, Duration::ZERO)).unwrap_err(),
            BoundsError::Retain
        );
        assert_eq!(
            Window::try_new(bounds(1, 1, MAX_RETAIN + Duration::from_nanos(1))).unwrap_err(),
            BoundsError::Retain
        );
        assert!(Window::try_new(bounds(
            PROPOSED_KEYS,
            PROPOSED_NONCES_PER_KEY,
            PROPOSED_RETAIN
        ))
        .is_ok());
    }

    #[test]
    fn memory_stays_at_the_nonce_cap() {
        let now = Instant::now();
        let seen = window(1, 4);
        for byte in 0..20 {
            seen.admit(b"current", &nonce(byte), now).unwrap();
        }
        assert_eq!(seen.stored_nonces(), 4);
        assert!(matches!(
            seen.admit(b"current", &nonce(19), now),
            Err(AdmitError::Replay)
        ));
        seen.admit(b"current", &nonce(0), now).unwrap();
    }

    #[test]
    fn concurrent_opens_of_one_frame_have_one_winner() {
        let now = Instant::now();
        let seen = Arc::new(window(2, 8));
        let frame = Arc::new(seal_tunnel_request(&request(), SECRET).unwrap());
        let barrier = Arc::new(Barrier::new(8));
        let wins = thread::scope(|scope| {
            let mut joins = Vec::new();
            for _ in 0..8 {
                let seen = Arc::clone(&seen);
                let frame = Arc::clone(&frame);
                let barrier = Arc::clone(&barrier);
                joins.push(scope.spawn(move || {
                    barrier.wait();
                    seen.open_once(&frame, SECRET, b"current", now).is_ok()
                }));
            }
            joins
                .into_iter()
                .map(|join| join.join().unwrap())
                .filter(|&won| won)
                .count()
        });
        assert_eq!(wins, 1);
        assert_eq!(seen.stored_nonces(), 1);
        assert!(matches!(
            seen.open_once(&frame, SECRET, b"current", now),
            Err(FrameRefusal::Replay)
        ));
    }

    #[test]
    fn concurrent_distinct_nonces_all_fit() {
        let now = Instant::now();
        let seen = Arc::new(window(1, 8));
        let barrier = Arc::new(Barrier::new(8));
        let wins = thread::scope(|scope| {
            let mut joins = Vec::new();
            for byte in 0..8 {
                let seen = Arc::clone(&seen);
                let barrier = Arc::clone(&barrier);
                joins.push(scope.spawn(move || {
                    barrier.wait();
                    seen.admit(b"current", &nonce(byte), now).is_ok()
                }));
            }
            joins
                .into_iter()
                .map(|join| join.join().unwrap())
                .filter(|&won| won)
                .count()
        });
        assert_eq!(wins, 8);
        assert_eq!(seen.stored_nonces(), 8);
    }
}
