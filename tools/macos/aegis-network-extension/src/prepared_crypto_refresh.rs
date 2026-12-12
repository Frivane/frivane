//! PolicyAck renewals of a session on enrolled QUIC.
//!
//! A renewal that dials pays the whole establishment (address validation,
//! outer TLS, H3, inner mTLS) several times a lease, so a path on which a
//! dial takes longer than the lease ended the session while its open
//! connections still worked. The relay keeps a channel for further requests
//! when asked to (request version 2, `RefreshStream`): each renewal there is
//! one round trip, with its own nonce, bound to the same issuance and judged
//! by the relay anew, exactly as on a channel of its own.
//!
//! The first ACK of a session does not come here. A kept channel serves one
//! renewal at a time; one that fails or is busy costs its renewal a dial,
//! whose channel is kept in turn. So the parallel renewal the monitor sends
//! after one in flight never waits on the same connection. A slow one
//! (`kept_wait`) is dialed beside, and the first answer counts; the monitor
//! renews that wait earlier, so a channel gone silent leaves its dial the
//! time it had when every renewal dialed.
//!
//! A relay that does not know version 2 ends the channel unanswered, which
//! spends that dial. So the question goes on a dial the lease does not need:
//! one beside an ordinary renewal, or one on a path that dials fast.
use super::*;
use aegis_client::policy_ack_exchange::RefreshStream;

/// Channels kept: one for each renewal the monitor may have in flight.
const KEPT: usize = 2;
/// The relay ends a channel idle for `REFRESH_REQUEST_TIMEOUT` (3 s).
const KEPT_IDLE: Duration = Duration::from_secs(2);
/// The relay refuses a request `REFRESH_MIN_INTERVAL` (100 ms) after the
/// last. Counted from the answer, so no delay on the path can halve it.
const KEPT_SPACING: Duration = Duration::from_millis(150);
/// A dial this fast leaves room for another before the lease ends.
const FAST_DIAL: Duration = Duration::from_millis(500);
/// A relay that ends this many first requests without an answer does not
/// know them: the session asks it on a channel each, as before.
const REFUSALS: u8 = 2;

/// How long a renewal waits on a kept channel, after its last `exchange`,
/// before it dials beside it.
fn kept_wait(exchange: Duration) -> Duration {
    (exchange * 2).clamp(Duration::from_millis(200), Duration::from_millis(750))
}

struct Kept {
    stream: RefreshStream<crate::authorized_stream::AuthorizedRecordStream>,
    driver: ChannelDriver,
    answered: tokio::time::Instant,
    exchange: Duration,
}

impl Kept {
    /// One renewal here; None once the channel fails.
    async fn renew(
        mut self,
        expected: IssuanceBinding<'_>,
    ) -> Option<(Self, AuthenticatedRelayObservation)> {
        let started = tokio::time::Instant::now();
        let valid_until = tokio::select! {
            answered = self.stream.refresh(expected) => answered.ok()?,
            () = &mut self.driver => return None,
        };
        let observed = renewed(valid_until, started);
        self.answered = tokio::time::Instant::now();
        self.exchange = observed.exchange_elapsed;
        Some((self, observed))
    }
}

#[derive(Default)]
struct State {
    free: Vec<Kept>,
    known: bool,
    asking: bool,
    refusals: u8,
    /// Ordinary renewals being dialed, and whether the last was fast.
    plain: usize,
    fast: bool,
}

/// The session's kept channels, and whether its relay keeps any.
#[derive(Default)]
pub(super) struct Refreshes(Mutex<State>);

/// The one renewal asking a relay, not known to keep channels, to do so.
/// Others ask the old way meanwhile, so the question costs no lease.
struct Asking<'a>(&'a Refreshes);
impl Drop for Asking<'_> {
    fn drop(&mut self) {
        self.0.state().asking = false;
    }
}

/// An ordinary renewal being dialed.
struct Plain<'a>(&'a Refreshes);
impl Drop for Plain<'_> {
    fn drop(&mut self) {
        self.0.state().plain -= 1;
    }
}

impl Refreshes {
    fn plain(&self) -> Plain<'_> {
        self.state().plain += 1;
        Plain(self)
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(|held| held.into_inner())
    }

    /// The channel answered last, unless it is too quiet or too recent.
    fn take(&self) -> Option<Kept> {
        let mut state = self.state();
        state
            .free
            .retain(|kept| kept.answered.elapsed() < KEPT_IDLE);
        let ready = |kept: &Kept| kept.answered.elapsed() >= KEPT_SPACING;
        let index = state.free.iter().rposition(ready)?;
        Some(state.free.remove(index))
    }

    fn keep(&self, kept: Kept) {
        let mut state = self.state();
        if state.free.len() == KEPT {
            state.free.remove(0);
        }
        state.free.push(kept);
    }

    /// Whether this dial asks for a kept channel (Some), with the guard of a
    /// relay not yet known to keep one.
    fn ask(&self) -> Option<Option<Asking<'_>>> {
        let mut state = self.state();
        if state.known {
            return Some(None);
        }
        let spare = state.fast || state.plain > 0;
        if state.asking || state.refusals >= REFUSALS || !spare {
            return None;
        }
        state.asking = true;
        Some(Some(Asking(self)))
    }

    fn refused(&self) {
        let mut state = self.state();
        if !state.known {
            state.refusals = state.refusals.saturating_add(1);
        }
    }
}

impl PreparedCryptoInputs {
    /// One renewal by `deadline`: on a kept channel when one is free, else
    /// on a dial of its own. Whether it was a kept one comes back with it.
    pub(crate) async fn renew_on_quic(
        &self,
        interface: &crate::relay_socket::RelayInterface,
        pins: &crate::provider_session_body::EpochPins,
        generation: u64,
        gate: &crate::held_relay_services::WorkGate,
        expected: IssuanceBinding<'_>,
        deadline: tokio::time::Instant,
    ) -> io::Result<(AuthenticatedRelayObservation, bool)> {
        let mut late = None;
        while let Some(kept) = self.refreshes.take() {
            let wait = kept_wait(kept.exchange);
            let mut asked = Box::pin(kept.renew(expected));
            match tokio::time::timeout(wait, &mut asked).await {
                Ok(Some((kept, observed))) => {
                    self.refreshes.keep(kept);
                    return Ok((observed, true));
                }
                Ok(None) => crate::apple::log_code(ACK_STAGE, "kept_channel_lost"),
                Err(_) => {
                    crate::apple::log_code(ACK_STAGE, "kept_channel_slow");
                    late = Some(asked);
                    break;
                }
            }
        }
        let mut dial =
            Box::pin(self.renew_on_dial(interface, pins, generation, gate, expected, deadline));
        let Some(mut late) = late else {
            return Ok((dial.await?, false));
        };
        let (kept, observed) = tokio::select! {
            answered = &mut late => match answered {
                Some(answered) => answered,
                None => return Ok((dial.await?, false)),
            },
            dialed = &mut dial => match dialed {
                Ok(observed) => return Ok((observed, false)),
                // The caller's deadline bounds the wait.
                Err(error) => late.await.ok_or(error)?,
            },
        };
        self.refreshes.keep(kept);
        Ok((observed, true))
    }

    /// One renewal on a dial of its own, whose channel is then kept if the
    /// relay keeps any.
    async fn renew_on_dial(
        &self,
        interface: &crate::relay_socket::RelayInterface,
        pins: &crate::provider_session_body::EpochPins,
        generation: u64,
        gate: &crate::held_relay_services::WorkGate,
        expected: IssuanceBinding<'_>,
        deadline: tokio::time::Instant,
    ) -> io::Result<AuthenticatedRelayObservation> {
        // A shaped record schedule covers one request; keep nothing there.
        let shaped = self.policy.settings().relay.authenticated_shaping.is_some();
        let asking = (!shaped).then(|| self.refreshes.ask()).flatten();
        let Some(asking) = asking else {
            let _plain = self.refreshes.plain();
            let started = tokio::time::Instant::now();
            let held = self.quic_carrier(interface, pins, generation, gate).await?;
            let observed = self.observe_ack_on_held(held, expected, deadline).await?;
            self.refreshes.state().fast = started.elapsed() <= FAST_DIAL;
            return Ok(observed);
        };
        let held = self.quic_carrier(interface, pins, generation, gate).await?;
        let AckReadyChannel {
            inner, mut driver, ..
        } = self.establish_on_held(held, ACK_STAGE).await?;
        let started = tokio::time::Instant::now();
        let opened = tokio::select! {
            opened = RefreshStream::open(inner, expected) => opened.map_err(|error| {
                self.refreshes.refused();
                exchange_stage(ACK_STAGE, "refresh_open")(error)
            }),
            () = &mut driver => {
                self.refreshes.refused();
                Err(stage(ACK_STAGE, "refresh_driver_ended")(()))
            }
        };
        drop(asking);
        let (stream, valid_until) = opened?;
        let observed = renewed(valid_until, started);
        self.refreshes.state().known = true;
        self.refreshes.keep(Kept {
            stream,
            driver,
            answered: tokio::time::Instant::now(),
            exchange: observed.exchange_elapsed,
        });
        Ok(observed)
    }
}

impl AuthenticatedRelayObservation {
    /// How much earlier the next renewal starts: the wait on a kept channel.
    pub(crate) fn kept_wait(&self) -> Duration {
        match self.inner {
            Some(_) => Duration::ZERO,
            None => kept_wait(self.exchange_elapsed),
        }
    }
}

/// The observation of a renewal whose channel went back to the others.
fn renewed(
    valid_until: tokio::time::Instant,
    started: tokio::time::Instant,
) -> AuthenticatedRelayObservation {
    AuthenticatedRelayObservation {
        inner: None,
        driver: Box::pin(std::future::ready(())),
        driver_done: true,
        valid_until,
        exchange_elapsed: started.elapsed(),
        conn: None,
    }
}
