//! QUIC dials a re-pin stranded before they asked the relay for a carrier.
//!
//! aegis-server (0.3.51) counts an enrolled QUIC dial twice per peer IP:
//!
//! * from its validated Initial until the device is authenticated, at most
//!   its 30 s `read_timeout_ms`, against `max_unauthenticated_connections_per_ip`
//!   (32; session/quic.rs, `source_permit`);
//! * against `max_handshakes_per_peer` (16) only from the CONNECT on
//!   (session/quic/enrolled.rs calls `serve_carrier_with_mode`, the one place
//!   that takes the permit).
//!
//! A dial that was still in its outer handshake when the epoch was re-pinned
//! can so never hold one of the 16: [`OuterDial::ask`] refuses its CONNECT.
//! Counting it there for `STRANDED_HS_HOLD` made the first flows on the new
//! network wait out nearly their whole budget. But it does hold one of the 32
//! when its network went away before its CONNECTION_CLOSE could leave, and
//! that count did not exist: sessions re-pinned again and again went over it,
//! and the relay refused the next session's first dial.
//!
//! A standalone session uses all its permits but the [`IDLE`] two of the
//! pre-warms it never dials: at most ten flows and two renewals. With the
//! stranded dials of the last 31 s it opens
//!
//! * never more than the 32, the skew kept for its two renewals, which go out
//!   whatever is stranded: only a fourth re-pin within 31 s of sessions using
//!   every permit leaves them no room;
//! * for the first 6 s, what the older hold allowed or else [`FIRST`]; after
//!   one re-pin both together stay within half of the 32, so two devices
//!   behind one address may change networks at the same time;
//! * after that no more than it did before.
//!
//! A client cannot see the others behind its address: three of them using
//! every permit pass the 32 with no re-pin at all. Here each opens at most
//! four dials that the older hold refused, and only in those 6 s.
#![cfg_attr(not(feature = "enrolled-quic"), allow(dead_code))]
use super::*;

/// `max_unauthenticated_connections_per_ip` of a relay that keeps its default.
const RELAY_OUTER_PER_IP: usize = 32;
/// The relay's `read_timeout_ms` from the validated Initial, and a margin.
pub(super) const OUTER_HOLD: Duration = Duration::from_secs(31);

/// Permits a standalone session never uses: it dials no pre-warms.
const IDLE: usize = crate::provider_session_body::PREWARM_SLOTS;
/// Permits for the first flows after a re-pin: the ACK reserve and two.
const FIRST: usize = ACK_RESERVE + 2;

/// The epoch's stranded dials, each group counted until its instant.
#[derive(Default)]
pub(super) struct OuterBook {
    /// Counted in `stranded_hs` although they never asked for a carrier.
    spared: Vec<(usize, Instant)>,
    /// Every stranded dial, at the relay's outer bound.
    held: Vec<(usize, Instant)>,
}

impl OuterBook {
    /// A re-pin at `now` stranded `all` dials, `spared` of them unasked.
    pub(super) fn strand(&mut self, spared: usize, all: usize, now: Instant) {
        self.spared.push((spared, now + STRANDED_HS_HOLD));
        self.held.push((all, now + OUTER_HOLD));
    }

    /// The permits of a standalone session while `stranded` handshakes count
    /// in all, and when that may next change.
    pub(super) fn room(&mut self, stranded: usize, now: Instant) -> (usize, Option<Instant>) {
        const INNER: usize = DEFAULT_RELAY_HANDSHAKES_PER_IP - HANDSHAKE_SKEW;
        for group in [&mut self.spared, &mut self.held] {
            group.retain(|(_, until)| *until > now);
        }
        let count = |group: &[(usize, Instant)]| group.iter().map(|(n, _)| n).sum::<usize>();
        let older = INNER.saturating_sub(stranded);
        let held = count(&self.held);
        if held == 0 {
            return (older, None);
        }
        let outer = (RELAY_OUTER_PER_IP - HANDSHAKE_SKEW + IDLE).saturating_sub(held);
        let room = if self.spared.is_empty() {
            outer
        } else {
            let first = if held <= INNER - IDLE {
                RELAY_OUTER_PER_IP / 2 + IDLE - held
            } else {
                outer
            };
            older.max(first.min(FIRST)).min(outer)
        };
        let asked = stranded.saturating_sub(count(&self.spared));
        let ends = self.spared.iter().chain(&self.held);
        (
            room.min(INNER.saturating_sub(asked)),
            ends.map(|(_, until)| *until).min(),
        )
    }
}

/// One dial's outer handshake, from its permit until it asks for a carrier.
/// It drops before the permit does: counted late, never early.
pub(crate) struct OuterDial(Option<Arc<EstablishLimiter>>);

impl EstablishPermit {
    pub(crate) fn outer_dial(&self) -> OuterDial {
        self.limiter.state().outer += 1;
        OuterDial(Some(self.limiter.clone()))
    }
}

impl OuterDial {
    /// Whether the dial may send its CONNECT now: not once a re-pin counted
    /// it as one that never will.
    pub(crate) fn ask(mut self) -> bool {
        self.end().is_some_and(|stranded| !stranded)
    }

    fn end(&mut self) -> Option<bool> {
        let limiter = self.0.take()?;
        let mut state = limiter.state();
        state.outer = state.outer.saturating_sub(1);
        Some(state.stranded)
    }
}

impl Drop for OuterDial {
    fn drop(&mut self) {
        self.end();
    }
}

#[cfg(test)]
#[path = "establish_outer_tests.rs"]
mod tests;
