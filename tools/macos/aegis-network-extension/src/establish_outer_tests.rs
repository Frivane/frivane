//! What a re-pin leaves of a standalone session's permits, against the two
//! bounds of the relay: 16 inner handshakes and 32 unauthenticated dials.
use super::*;

const SHORT: Duration = Duration::from_millis(5);

fn standalone(epoch: &AuthBackoff) -> Arc<EstablishLimiter> {
    let limiter = EstablishLimiter::new(epoch.clone());
    limiter.bind_standalone();
    limiter
}

/// `flows` dials in their outer handshake, of which the first `asked` then
/// asked for their carrier.
async fn dials(
    limiter: &Arc<EstablishLimiter>,
    flows: usize,
    asked: usize,
) -> Vec<(Option<OuterDial>, EstablishPermit)> {
    let mut held = Vec::new();
    for n in 0..flows {
        let permit = limiter.acquire(Purpose::Flow, SHORT).await.unwrap();
        let outer = permit.outer_dial();
        let outer = if n < asked {
            assert!(outer.ask());
            None
        } else {
            Some(outer)
        };
        held.push((outer, permit));
    }
    held
}

#[tokio::test]
async fn a_stranded_dial_that_never_asked_holds_no_handshake() {
    // Of ten stranded flows: those that asked, and the permits left.
    for (asked, permits) in [(0, 6), (8, 6), (9, 5), (10, 4)] {
        let epoch = AuthBackoff::default();
        let first = standalone(&epoch);
        let mut held = dials(&first, 10, asked).await;
        let now = Instant::now();
        epoch.strand_current(now);
        let next = standalone(&epoch);
        assert_eq!(next.effective_permits(now), permits, "{asked}");
        assert_eq!(
            next.effective_permits(now + STRANDED_HS_HOLD),
            14,
            "{asked}"
        );
        // It cannot ask any more: the count stays true.
        for outer in held.iter_mut().filter_map(|(outer, _)| outer.take()) {
            assert!(!outer.ask(), "a stranded dial asked for a carrier");
        }
    }
}

/// The two renewals and, beyond the whole ACK reserve, the flows.
fn dialed(permits: usize) -> usize {
    crate::provider_session_body::ACK_IN_FLIGHT + permits.saturating_sub(ACK_RESERVE)
}

/// A session at every permit dials what `dialed` says, and no more.
#[tokio::test]
async fn a_standalone_session_leaves_two_permits_idle() {
    let limiter = standalone(&AuthBackoff::default());
    let mut held = Vec::new();
    for _ in 0..crate::provider_session_body::ACK_IN_FLIGHT {
        held.push(limiter.acquire(Purpose::Ack, SHORT).await.unwrap());
    }
    while let Ok(permit) = limiter.acquire(Purpose::Flow, SHORT).await {
        held.push(permit);
    }
    assert_eq!(
        held.len(),
        dialed(limiter.effective_permits(Instant::now()))
    );
    assert_eq!(held.len(), 12);
}

/// A quiet network change costs the next session no more than it did.
#[tokio::test]
async fn few_stranded_dials_leave_what_the_older_hold_left() {
    let epoch = AuthBackoff::default();
    let first = standalone(&epoch);
    let _held = dials(&first, 2, 0).await;
    let now = Instant::now();
    epoch.strand_current(now);
    assert_eq!(standalone(&epoch).effective_permits(now), 12);
}

#[tokio::test]
async fn a_dial_leaves_the_count_when_it_asks_or_ends() {
    let epoch = AuthBackoff::default();
    let limiter = standalone(&epoch);
    let mut held = dials(&limiter, 4, 1).await;
    assert_eq!(limiter.state().outer, 3);
    drop(held.pop());
    assert_eq!(limiter.state().outer, 2);
    held.clear();
    assert_eq!(limiter.state().outer, 0);
    assert_eq!(limiter.active(), (0, 0));
}

/// Every usable permit in use at every re-pin, up to three re-pins at any
/// seconds of 40: what the relay may still hold of the stranded dials for its
/// 30 s, and all the new session opens, stay within 32. After one re-pin the
/// sum stays within 16 for 6 s, for two such devices behind one address; and
/// after 6 s no session opens more than it did.
#[test]
fn re_pins_at_every_permit_stay_within_the_relays_thirty_two() {
    let began = Instant::now();
    let at = |second: u64| began + Duration::from_secs(second);
    let mut fullest = 0;
    for (second, third) in (0..40).flat_map(|b| (b..40).map(move |c| (b, c))) {
        let mut book = OuterBook::default();
        let mut pins: Vec<(u64, usize)> = Vec::new();
        for now in 0..80 {
            for _ in [0, second, third].iter().filter(|pin| **pin == now) {
                let opens = dialed(book.room(recent(&pins, now), at(now)).0);
                book.strand(opens, opens, at(now));
                pins.push((now, opens));
            }
            let room = book.room(recent(&pins, now), at(now)).0;
            let live = pins.iter().filter(|(pin, _)| pin + 30 > now);
            let sum = live.map(|pin| pin.1).sum::<usize>() + dialed(room);
            fullest = fullest.max(sum);
            assert!(sum <= RELAY_OUTER_PER_IP, "{second} {third} {now}: {sum}");
            if now < second && now < 6 {
                assert!(sum <= RELAY_OUTER_PER_IP / 2, "{now}: {sum}");
            }
            if recent(&pins, now) == 0 {
                assert!(room <= DEFAULT_RELAY_HANDSHAKES_PER_IP - HANDSHAKE_SKEW);
            }
        }
    }
    assert_eq!(fullest, RELAY_OUTER_PER_IP, "the bound is never reached");
}

/// What the older hold counts of `pins` at `now`.
fn recent(pins: &[(u64, usize)], now: u64) -> usize {
    let live = pins.iter().filter(|(pin, _)| pin + 6 > now);
    live.map(|pin| pin.1).sum()
}

/// Dials that all asked for their carrier: they and the new ones stay within
/// the relay's 16 handshakes, as before.
#[test]
fn asked_dials_stay_within_the_relays_sixteen() {
    let now = Instant::now();
    for asked in 0..=14 {
        let mut book = OuterBook::default();
        book.strand(0, asked, now);
        let opens = book.room(asked, now).0;
        assert!(asked + opens <= DEFAULT_RELAY_HANDSHAKES_PER_IP - HANDSHAKE_SKEW);
    }
}
