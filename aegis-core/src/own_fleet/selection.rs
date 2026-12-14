use super::{Error, Fleet, Server};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// Only a network/transport failure before inner device authentication.
    TransportBeforeAuthentication,
    /// The server at this address failed its identity check before device
    /// authentication (outer or inner CA pin, ECH, server key). Only the outer
    /// hello reached it. Skip it for the rest of this cycle and go on.
    Trust,
    /// This device cannot use the server entry at all (local profile, missing
    /// pin or prepared input). Stop the session, as before.
    Configuration,
    /// A refusal by an authenticated peer. Stop the session.
    Authorization,
    /// No replay of bytes after authentication; a later session may try anew.
    AfterAuthentication,
}

/// A bounded attempt cycle: preferred server first, then wrap in manifest order.
/// No repeated server, backoff timer, network I/O or replay of application bytes.
pub struct AttemptCycle<'a> {
    fleet: &'a Fleet,
    servers: Vec<Server>,
    start: usize,
    offset: usize,
    last_now: u64,
    stopped: bool,
    foreign: Vec<String>,
}

impl Fleet {
    pub fn attempts(
        &self,
        now: u64,
        preferred_id: Option<&str>,
    ) -> Result<AttemptCycle<'_>, Error> {
        self.check_time(now)?;
        self.require_direct_topology()?;
        self.cycle(self.servers.clone(), now, preferred_id)
    }

    /// Chain-aware consumers receive ingress endpoints with exit TLS identity.
    pub fn connection_attempts(
        &self,
        now: u64,
        preferred_id: Option<&str>,
    ) -> Result<AttemptCycle<'_>, Error> {
        self.cycle(self.connection_plan(now)?, now, preferred_id)
    }

    fn cycle(
        &self,
        servers: Vec<Server>,
        now: u64,
        preferred_id: Option<&str>,
    ) -> Result<AttemptCycle<'_>, Error> {
        if servers.is_empty() {
            return Err(Error::Format);
        }
        let start = preferred_id
            .and_then(|id| servers.iter().position(|server| server.id == id))
            .unwrap_or(0);
        Ok(AttemptCycle {
            fleet: self,
            servers,
            start,
            offset: 0,
            last_now: now,
            stopped: false,
            foreign: Vec::new(),
        })
    }
}

impl AttemptCycle<'_> {
    pub fn current(&mut self, now: u64) -> Result<Option<&Server>, Error> {
        if self.stopped {
            return Ok(None);
        }
        if now < self.last_now || self.fleet.check_time(now).is_err() {
            self.stopped = true;
            return Err(Error::Time);
        }
        self.last_now = now;
        Ok(Some(
            &self.servers[(self.start + self.offset) % self.servers.len()],
        ))
    }

    pub fn failed(&mut self, failure: Failure, now: u64) -> Result<Option<&Server>, Error> {
        // Check expiry/clock before advancing, and latch any time refusal.
        if self.current(now)?.is_none() {
            return Ok(None);
        }
        match failure {
            Failure::TransportBeforeAuthentication => {}
            Failure::Trust => {
                let id = self.servers[(self.start + self.offset) % self.servers.len()]
                    .id
                    .clone();
                self.foreign.push(id);
            }
            Failure::Configuration | Failure::Authorization | Failure::AfterAuthentication => {
                self.stopped = true;
                return Ok(None);
            }
        }
        self.offset += 1;
        if self.offset == self.servers.len() {
            self.stopped = true;
            return Ok(None);
        }
        self.current(now)
    }
}

impl AttemptCycle<'_> {
    /// Servers skipped in this cycle because a foreign server answered.
    pub fn foreign(&self) -> &[String] {
        &self.foreign
    }

    /// Every server of the cycle failed its identity check: most likely the
    /// device's own network intercepts. There is nothing to fall back to.
    pub fn all_foreign(&self) -> bool {
        self.foreign.len() == self.servers.len()
    }
}
