//! Server-only route window model. No profile mutation, clock, IO or authorization.
use crate::certificate_time::DAY;

pub const DEFAULT_GRACE_DAYS: u8 = 14;
pub const MAX_GRACE_DAYS: u8 = 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    Primary,
    Alias { remaining_secs: u64 },
    Rejected,
}

#[derive(Debug)]
pub struct RouteGrace {
    primary: String,
    alias: String,
    activated_at: u64,
    deadline: u64,
    duration: u64,
    last_wall: u64,
    last_elapsed: u64,
    closed: bool,
}

impl RouteGrace {
    pub fn activate(
        primary: &str,
        alias: &str,
        now: u64,
        days: Option<u8>,
        old_credential_not_after: u64,
    ) -> Result<Self, &'static str> {
        let days = days.unwrap_or(DEFAULT_GRACE_DAYS);
        if now == 0
            || days == 0
            || days > MAX_GRACE_DAYS
            || primary == alias
            || !route_path(primary)
            || !route_path(alias)
            || old_credential_not_after <= now
        {
            return Err("invalid route grace activation");
        }
        let end = now
            .checked_add(u64::from(days) * DAY)
            .ok_or("route grace expiry overflow")?;
        let deadline = end.min(old_credential_not_after);
        Ok(Self {
            primary: primary.into(),
            alias: alias.into(),
            activated_at: now,
            deadline,
            duration: deadline - now,
            last_wall: now,
            last_elapsed: 0,
            closed: false,
        })
    }

    /// Some(elapsed) is supplied ONLY by the actor retaining the activation's
    /// monotonic anchor. A deserialized counter/new Instant is not continuity.
    /// No continuity proof (restart) must close the alias, never restart grace.
    pub fn admit(&mut self, path: &str, now: u64, continuous_elapsed: Option<u64>) -> Admission {
        let remaining = match continuous_elapsed {
            Some(elapsed)
                if !self.closed
                    && now >= self.activated_at
                    && now >= self.last_wall
                    && elapsed >= self.last_elapsed
                    && now < self.deadline
                    && elapsed < self.duration =>
            {
                self.last_wall = now;
                self.last_elapsed = elapsed;
                (self.deadline - now).min(self.duration - elapsed)
            }
            _ => {
                self.closed = true;
                0
            }
        };
        if path == self.primary {
            Admission::Primary
        } else if path == self.alias && remaining > 0 {
            Admission::Alias {
                remaining_secs: remaining,
            }
        } else {
            Admission::Rejected
        }
    }
}

/// Syntax only: owner activation must separately validate canonical wire paths.
/// None in an old profile must be resolved to its exact fixed path by that caller,
/// not interpreted here as a catalogue, wildcard, or an additional alias.
fn route_path(path: &str) -> bool {
    (3..=256).contains(&path.len())
        && path.starts_with('/')
        && !path.ends_with('/')
        && path[1..]
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
}

#[cfg(test)]
mod tests;
