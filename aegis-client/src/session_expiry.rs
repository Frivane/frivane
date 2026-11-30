//! The exact end of a running session at its device certificate's
//! `not_after` (audit 32 review). The 5 s protected-store monitor stays the
//! renewal and issuance check; this deadline stops forwarding itself, on a
//! monotonic clock, at the certificate's end.
//!
//! Two clocks bound it: the monotonic deadline (exact while the host runs)
//! and the wall clock (a host suspended across the end wakes up expired).
//! Either one past the end means expired.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::time::Instant;

/// How soon an idle session and the expiry signal notice a forward jump of
/// the wall clock past `not_after`. Forwarding itself is checked on every
/// poll, so this bounds only teardown of a session that does no I/O.
pub const WALL_RECHECK: Duration = Duration::from_secs(1);

/// One session's certificate end, as a monotonic deadline (and the wall
/// clock instant it was derived from). Copy: every forwarding owner holds
/// its own.
#[derive(Clone, Copy, Debug)]
pub struct SessionExpiry {
    deadline: Instant,
    not_after_unix: u64,
    /// The wall clock (`SystemTime::now` outside tests).
    wall: fn() -> SystemTime,
}

impl SessionExpiry {
    /// `not_after_unix` measured against `now` (the wall clock).
    pub fn at(not_after_unix: u64, now: SystemTime) -> Self {
        Self::measured(not_after_unix, now, SystemTime::now)
    }

    /// Tests: the same expiry read against an injected wall clock, so a
    /// forward jump (host sleep, an NTP step) can be made mid-session.
    #[doc(hidden)]
    pub fn with_wall_clock(not_after_unix: u64, wall: fn() -> SystemTime) -> Self {
        Self::measured(not_after_unix, wall(), wall)
    }

    fn measured(not_after_unix: u64, now: SystemTime, wall: fn() -> SystemTime) -> Self {
        let end = UNIX_EPOCH + Duration::from_secs(not_after_unix);
        let left = end.duration_since(now).unwrap_or(Duration::ZERO);
        Self {
            deadline: Instant::now() + left,
            not_after_unix,
            wall,
        }
    }

    pub fn new(not_after_unix: u64) -> Self {
        Self::at(not_after_unix, SystemTime::now())
    }

    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    pub fn not_after_unix(&self) -> u64 {
        self.not_after_unix
    }

    /// Whether forwarding may still happen now: before the monotonic
    /// deadline and before `not_after` on the wall clock. Cheap enough for
    /// every packet (two clock reads).
    pub fn live(&self) -> bool {
        Instant::now() < self.deadline && !self.wall_clock_past_end()
    }

    fn wall_clock_past_end(&self) -> bool {
        (self.wall)()
            .duration_since(UNIX_EPOCH)
            .map_or(true, |now| now.as_secs() >= self.not_after_unix)
    }

    /// Resolves at the certificate's end: at the monotonic deadline, or
    /// within `WALL_RECHECK` of the wall clock passing `not_after` (a forward
    /// jump: host sleep, an NTP step). `live()` is re-read on every wake.
    pub async fn expired(&self) {
        let expiry = *self;
        let mut deadline = std::pin::pin!(tokio::time::sleep_until(expiry.deadline));
        let mut recheck = std::pin::pin!(tokio::time::sleep(WALL_RECHECK));
        std::future::poll_fn(|cx| expiry.poll_expired(cx, deadline.as_mut(), recheck.as_mut()))
            .await
    }

    fn poll_expired(
        &self,
        cx: &mut Context<'_>,
        mut deadline: Pin<&mut tokio::time::Sleep>,
        mut recheck: Pin<&mut tokio::time::Sleep>,
    ) -> Poll<()> {
        if !self.live() || deadline.as_mut().poll(cx).is_ready() {
            return Poll::Ready(());
        }
        while recheck.as_mut().poll(cx).is_ready() {
            if !self.live() {
                return Poll::Ready(());
            }
            recheck.as_mut().reset(Instant::now() + WALL_RECHECK);
        }
        Poll::Pending
    }

    /// `future`, cancelled at the certificate's end. `live()` (monotonic and
    /// wall clock) is checked on every wake and before every poll of
    /// `future`, so after the end, however it is reached, `future` is never
    /// polled again and does no further I/O.
    pub async fn bound<F: Future>(&self, future: F) -> Option<F::Output> {
        let expiry = *self;
        let mut future = std::pin::pin!(future);
        let mut deadline = std::pin::pin!(tokio::time::sleep_until(expiry.deadline));
        let mut recheck = std::pin::pin!(tokio::time::sleep(WALL_RECHECK));
        std::future::poll_fn(|cx| {
            if expiry
                .poll_expired(cx, deadline.as_mut(), recheck.as_mut())
                .is_ready()
            {
                return Poll::Ready(None);
            }
            future.as_mut().poll(cx).map(Some)
        })
        .await
    }

    /// One packet read from a blocking device, admitted only while the
    /// certificate is live before the read and still live after it: a read
    /// that crosses the end hands nothing on.
    pub fn admit<T>(
        &self,
        read: impl FnOnce() -> std::io::Result<Option<T>>,
    ) -> std::io::Result<Option<T>> {
        if !self.live() {
            return Err(expired_error());
        }
        let packet = read()?;
        if !self.live() {
            return Err(expired_error());
        }
        Ok(packet)
    }

    /// The same deadline on the std monotonic clock, for blocking packet
    /// threads.
    pub fn std_deadline(&self) -> std::time::Instant {
        std::time::Instant::now() + self.deadline.saturating_duration_since(Instant::now())
    }
}

/// What a packet path returns once the certificate has ended.
pub fn expired_error() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        "device certificate expired; the tunnel is stopped until the device is enrolled again",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        atomic::{AtomicU32, Ordering},
        Arc,
    };

    fn ten_seconds_left() -> SessionExpiry {
        let now = SystemTime::now();
        let not_after = now.duration_since(UNIX_EPOCH).unwrap().as_secs() + 10;
        // Measured from the same instant so the deadline is exactly the
        // remaining fraction of the tenth second.
        SessionExpiry::at(not_after, now)
    }

    /// Audit 32 review (reviewer_a): forwarding continued after the certificate's
    /// end until the next 5 s monitor tick. On an injected (paused) clock,
    /// a forwarding loop bounded by the session expiry must forward nothing
    /// once the deadline has passed, and the expiry signal fires at the
    /// deadline itself.
    #[tokio::test(start_paused = true)]
    async fn forwarding_stops_exactly_at_not_after() {
        let expiry = ten_seconds_left();
        let forwarded = Arc::new(AtomicU32::new(0));
        let counter = forwarded.clone();
        let session = tokio::spawn(async move {
            expiry
                .bound(async move {
                    loop {
                        counter.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                })
                .await
        });
        let before_end = expiry.deadline() - Duration::from_millis(1);
        tokio::time::sleep_until(before_end).await;
        assert!(expiry.live(), "still valid one millisecond before the end");
        assert!(forwarded.load(Ordering::SeqCst) > 0);
        tokio::time::sleep_until(expiry.deadline()).await;
        tokio::task::yield_now().await;
        assert!(
            !expiry.live(),
            "nothing may be forwarded at or after not_after"
        );
        let at_end = forwarded.load(Ordering::SeqCst);
        // Well before the next monitor tick would have run.
        tokio::time::advance(Duration::from_secs(4)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            forwarded.load(Ordering::SeqCst),
            at_end,
            "the session forwarded after its certificate ended"
        );
        assert_eq!(session.await.unwrap(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn the_expiry_signal_fires_at_not_after_not_at_a_later_tick() {
        let expiry = ten_seconds_left();
        let fired = tokio::spawn(async move {
            expiry.expired().await;
            Instant::now()
        });
        // Auto-advance visits every timer in order, so the task observes the
        // instant its own timer fired.
        tokio::time::sleep_until(expiry.deadline() + Duration::from_millis(1)).await;
        let at = tokio::time::timeout(Duration::from_millis(1), fired)
            .await
            .expect("the expiry signal did not fire at the deadline")
            .unwrap();
        assert!(at >= expiry.deadline());
        assert!(at < expiry.deadline() + Duration::from_millis(5));
    }

    /// An injected wall clock (seconds since the epoch) per test.
    static JUMP_WALL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    fn jump_wall() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(JUMP_WALL.load(Ordering::SeqCst))
    }
    static SIGNAL_WALL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    fn signal_wall() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(SIGNAL_WALL.load(Ordering::SeqCst))
    }
    static READ_WALL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    fn read_wall() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(READ_WALL.load(Ordering::SeqCst))
    }

    /// Audit 32 round 3 (reviewer_a): the wall clock jumps forward past
    /// not_after mid-session (host sleep, an NTP step) while the monotonic
    /// deadline is still an hour away. The bounded session must stop
    /// forwarding at its next step, not at the monotonic deadline or the
    /// next monitor tick.
    #[tokio::test(start_paused = true)]
    async fn a_forward_wall_clock_jump_stops_a_bounded_session() {
        JUMP_WALL.store(1_900_000_000, Ordering::SeqCst);
        let expiry = SessionExpiry::with_wall_clock(1_900_000_000 + 3600, jump_wall);
        let forwarded = Arc::new(AtomicU32::new(0));
        let counter = forwarded.clone();
        let session = tokio::spawn(async move {
            expiry
                .bound(async move {
                    loop {
                        counter.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                })
                .await
        });
        tokio::time::sleep(Duration::from_millis(1050)).await;
        assert!(forwarded.load(Ordering::SeqCst) > 0);
        // The host wakes two hours later on the wall clock.
        JUMP_WALL.store(1_900_000_000 + 7200, Ordering::SeqCst);
        assert!(!expiry.live());
        let at_jump = forwarded.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(
            forwarded.load(Ordering::SeqCst),
            at_jump,
            "the session forwarded after the wall clock passed not_after"
        );
        assert!(
            session.is_finished(),
            "the session outlived the wall-clock end"
        );
        assert_eq!(session.await.unwrap(), None);
    }

    static NOTIFY_WALL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    fn notify_wall() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(NOTIFY_WALL.load(Ordering::SeqCst))
    }

    /// Audit 32 round 3, reviewer_a's acceptance shape: paused Tokio, the
    /// injected wall clock advanced past not_after while the monotonic
    /// deadline is still ahead, then a Notify-driven forward attempt. The
    /// bounded body is never polled again.
    #[tokio::test(start_paused = true)]
    async fn after_a_wall_clock_jump_the_body_is_never_polled_again() {
        NOTIFY_WALL.store(1_900_000_000, Ordering::SeqCst);
        let expiry = SessionExpiry::with_wall_clock(1_900_000_000 + 3600, notify_wall);
        let notify = Arc::new(tokio::sync::Notify::new());
        let polled = Arc::new(AtomicU32::new(0));
        let (wake, counter) = (notify.clone(), polled.clone());
        let session = tokio::spawn(async move {
            expiry
                .bound(async move {
                    loop {
                        wake.notified().await;
                        counter.fetch_add(1, Ordering::SeqCst);
                    }
                })
                .await
        });
        for _ in 0..3 {
            tokio::task::yield_now().await;
        }
        notify.notify_one();
        for _ in 0..3 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            polled.load(Ordering::SeqCst),
            1,
            "one forward before the jump"
        );
        NOTIFY_WALL.store(1_900_000_000 + 7200, Ordering::SeqCst);
        notify.notify_one();
        for _ in 0..3 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            polled.load(Ordering::SeqCst),
            1,
            "the body was polled after the wall clock passed not_after"
        );
        assert!(tokio::time::Instant::now() < expiry.deadline());
        assert_eq!(session.await.unwrap(), None);
    }

    /// The expiry signal (the supervisor's end and the gate's flows) also
    /// follows a forward wall-clock jump within a short bound.
    #[tokio::test(start_paused = true)]
    async fn the_expiry_signal_follows_a_forward_wall_clock_jump() {
        SIGNAL_WALL.store(1_900_000_000, Ordering::SeqCst);
        let expiry = SessionExpiry::with_wall_clock(1_900_000_000 + 3600, signal_wall);
        let fired = tokio::spawn(async move { expiry.expired().await });
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!fired.is_finished());
        SIGNAL_WALL.store(1_900_000_000 + 7200, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(
            fired.is_finished(),
            "the expiry signal waited for the monotonic deadline"
        );
    }

    /// Audit 32 round 3 (reviewer_a): a blocking packet read that crosses the
    /// certificate's end must not hand its packet on.
    #[test]
    fn a_packet_read_across_the_end_is_dropped() {
        READ_WALL.store(1_900_000_000, Ordering::SeqCst);
        let expiry = SessionExpiry::with_wall_clock(1_900_000_000 + 1, read_wall);
        assert!(expiry.admit(|| Ok(Some(1u8))).unwrap().is_some());
        let crossed = expiry.admit(|| {
            // The read returns after the end.
            READ_WALL.store(1_900_000_000 + 2, Ordering::SeqCst);
            Ok(Some(2u8))
        });
        assert_eq!(
            crossed
                .expect_err("a packet read across the end was handed on")
                .kind(),
            std::io::ErrorKind::TimedOut
        );
        assert_eq!(
            expiry.admit(|| Ok(Some(3u8))).unwrap_err().kind(),
            std::io::ErrorKind::TimedOut
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_already_ended_certificate_forwards_nothing() {
        let expiry = SessionExpiry::at(5, SystemTime::now());
        assert!(!expiry.live());
        let polled = Arc::new(AtomicU32::new(0));
        let counter = polled.clone();
        let out = expiry
            .bound(async move {
                counter.fetch_add(1, Ordering::SeqCst);
            })
            .await;
        assert_eq!(out, None);
        assert_eq!(polled.load(Ordering::SeqCst), 0);
    }
}
