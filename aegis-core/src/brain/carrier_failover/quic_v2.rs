//! QUIC version learning uses only local handshake and same-session H2 evidence.
use super::*;

pub const VERSION: u32 = 0x6b33_43cf;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Selection {
    V1,
    Probe,
    Remembered,
}

#[derive(Clone, Debug, Default)]
pub(super) struct State {
    timeouts: u8,
    remembered: bool,
    pending: bool,
    level: u8,
    until: Option<Instant>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Saved {
    timeouts: u8,
    remembered: bool,
    level: u8,
    remaining_ms: Option<u64>,
}

impl State {
    pub(super) fn is_empty(&self) -> bool {
        self.timeouts == 0 && !self.remembered && self.level == 0 && self.until.is_none()
    }
    pub(super) fn save(&self, now: Instant) -> Saved {
        Saved {
            timeouts: self.timeouts,
            remembered: self.remembered,
            level: self.level,
            remaining_ms: self.until.map(|until| {
                u64::try_from(until.saturating_duration_since(now).as_millis()).unwrap_or(u64::MAX)
            }),
        }
    }
}

impl Saved {
    pub(super) fn restore(
        self,
        settings: &CarrierFailoverSettings,
        now: Instant,
        elapsed: u64,
    ) -> Result<State, String> {
        if self.level > 32
            || self
                .remaining_ms
                .is_some_and(|ms| ms > settings.max_cooldown_ms)
        {
            return Err("QUIC version memory refused".into());
        }
        Ok(State {
            timeouts: self.timeouts,
            remembered: self.remembered,
            level: self.level,
            until: self
                .remaining_ms
                .map(|ms| now + Duration::from_millis(ms.saturating_sub(elapsed))),
            pending: false,
        })
    }
}

impl CarrierFailover {
    /// A non-timeout (success, reset or trust refusal) interrupts the sequence.
    pub fn quic_v1_result(
        &mut self,
        network: NetworkKey,
        carrier: usize,
        timeout: bool,
        now: Instant,
    ) {
        if network == NetworkKey::UNKNOWN || carrier >= self.carriers {
            return;
        }
        let state = &mut self.network(network, now).quic_v2[carrier];
        state.timeouts = if timeout {
            state.timeouts.saturating_add(1)
        } else {
            0
        };
    }

    /// Reserves one trial. H2 evidence must be supplied anew by this session;
    /// it is never imported from disk or another session. Unknown networks fail closed.
    #[allow(clippy::too_many_arguments)]
    pub fn quic_v2_select(
        &mut self,
        network: NetworkKey,
        carrier: usize,
        enabled: bool,
        allowed: bool,
        threshold: u8,
        h2_same_session: bool,
        now: Instant,
    ) -> Selection {
        if !enabled
            || !allowed
            || threshold == 0
            || network == NetworkKey::UNKNOWN
            || carrier >= self.carriers
        {
            return Selection::V1;
        }
        let state = &mut self.network(network, now).quic_v2[carrier];
        if state.pending || state.until.is_some_and(|until| now < until) {
            return Selection::V1;
        }
        // An overlapping H2 session must not repeat a probe that already
        // succeeded. Reuse is selected by the next real QUIC attempt.
        if h2_same_session && state.remembered {
            return Selection::V1;
        }
        let selection = if state.remembered {
            Selection::Remembered
        } else if h2_same_session && state.timeouts >= threshold {
            explain(aegis_explain::Reason::QuicV1BlockedH2Ok);
            Selection::Probe
        } else {
            return Selection::V1;
        };
        state.pending = selection == Selection::Probe;
        explain(match selection {
            Selection::Remembered => aegis_explain::Reason::QuicV2Remembered,
            _ => aegis_explain::Reason::QuicV2Probe,
        });
        selection
    }

    /// A dropped trial releases its reservation without inventing an outcome.
    pub fn quic_v2_cancel(&mut self, network: NetworkKey, carrier: usize, now: Instant) {
        if carrier < self.carriers {
            self.network(network, now).quic_v2[carrier].pending = false;
        }
    }

    pub fn quic_v2_result(
        &mut self,
        network: NetworkKey,
        carrier: usize,
        success: bool,
        now: Instant,
    ) {
        if network == NetworkKey::UNKNOWN || carrier >= self.carriers {
            return;
        }
        let settings = self.settings.clone();
        let state = &mut self.network(network, now).quic_v2[carrier];
        if !state.pending && !state.remembered {
            return;
        }
        state.pending = false;
        state.remembered = success;
        state.timeouts = 0;
        if success {
            state.level = 0;
            state.until = None;
        } else {
            state.until = Some(now + settings.cooldown(state.level));
            state.level = state.level.saturating_add(1).min(32);
        }
    }
}

fn explain(reason: aegis_explain::Reason) {
    aegis_explain::emit(
        aegis_explain::Module::Brain,
        aegis_explain::Decision::Selected,
        reason,
        aegis_explain::Metrics::default(),
    );
}

#[cfg(test)]
mod tests;
