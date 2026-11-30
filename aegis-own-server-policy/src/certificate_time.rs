//! Versioned clock model. Callers supply observed time; no wall clock or IO here.
use serde::{Deserialize, Serialize};

pub const POLICY: &str = "aegis.own-server.certificate-time.v2";
pub const STATUS_SCHEMA: &str = "aegis.own-server.status.v2";
pub const DAY: u64 = 86400;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Ca,
    ServerLeaf,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    NotYetValid,
    Valid,
    Expiring,
    Critical,
    Expired,
}

impl State {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotYetValid => "not_yet_valid",
            Self::Valid => "valid",
            Self::Expiring => "expiring",
            Self::Critical => "critical",
            Self::Expired => "expired",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observation {
    pub state: State,
    pub seconds_left: u64,
    pub warning_secs: u64,
    pub critical_secs: u64,
    pub renew_at: u64,
    pub renewal_due: bool,
}

pub fn observe(start: u64, end: u64, kind: Kind, now: u64) -> Result<Observation, &'static str> {
    let lifetime = end
        .checked_sub(start)
        .filter(|span| *span >= 3)
        .ok_or("invalid certificate validity window")?;
    let (warning_secs, critical_secs) = match kind {
        Kind::Ca => (180 * DAY, 120 * DAY),
        Kind::ServerLeaf => (
            lifetime.div_ceil(5).min(30 * DAY),
            lifetime.div_ceil(10).min(14 * DAY),
        ),
    };
    let seconds_left = end.saturating_sub(now);
    let state = if now >= end {
        State::Expired
    } else if now < start {
        State::NotYetValid
    } else if seconds_left <= critical_secs {
        State::Critical
    } else if seconds_left <= warning_secs {
        State::Expiring
    } else {
        State::Valid
    };
    // ceil(2L/3) = L-floor(L/3): no multiplication/addition overflow.
    let renew_at = end - lifetime / 3;
    Ok(Observation {
        state,
        seconds_left,
        warning_secs,
        critical_secs,
        renew_at,
        renewal_due: now >= renew_at,
    })
}

#[cfg(test)]
mod tests;
