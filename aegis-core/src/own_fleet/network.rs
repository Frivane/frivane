//! Verified input and fail-closed ordering for a privileged network owner.
//! This module grants no OS authority and executes no kernel operations.
use super::{Checkpoint, Error, Fleet};
use std::{
    collections::BTreeSet,
    net::{IpAddr, SocketAddr},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Protocol {
    Tcp,
    Udp,
}

/// A whole signed generation. No bundle destination is merged into it.
/// Enrollment is TCP; relay protocols must come from the admitted template.
/// Fields are private so an unverified address cannot be appended later.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inventory {
    checkpoint: Checkpoint,
    expires: u64,
    relay: Vec<SocketAddr>,
    enrollment: Vec<SocketAddr>,
    routes: Vec<IpAddr>,
    protocols: Vec<Protocol>,
}

impl Inventory {
    pub fn from_fleet(fleet: &Fleet, now: u64, protocols: &[Protocol]) -> Result<Self, Error> {
        fleet.check_time(now)?;
        let connections = fleet.connection_plan(now)?;
        if protocols.is_empty() {
            return Err(Error::Format);
        }
        let mut checkpoint = fleet.checkpoint().ok_or(Error::Trust)?.clone();
        checkpoint.last_seen_unix_secs = now;
        let (_, expires) = fleet.validity.ok_or(Error::Trust)?;
        let relay: BTreeSet<_> = connections.iter().map(|server| server.relay).collect();
        let enrollment: BTreeSet<_> = connections.iter().map(|server| server.enrollment).collect();
        let routes = relay
            .iter()
            .chain(&enrollment)
            .map(SocketAddr::ip)
            .collect::<BTreeSet<_>>();
        Ok(Self {
            checkpoint,
            expires,
            relay: relay.into_iter().collect(),
            enrollment: enrollment.into_iter().collect(),
            routes: routes.into_iter().collect(),
            protocols: protocols
                .iter()
                .copied()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
        })
    }

    pub fn expires_at(&self) -> u64 {
        self.expires
    }

    pub fn checkpoint(&self) -> &Checkpoint {
        &self.checkpoint
    }
    pub fn relay(&self) -> &[SocketAddr] {
        &self.relay
    }
    pub fn enrollment(&self) -> &[SocketAddr] {
        &self.enrollment
    }
    pub fn routes(&self) -> &[IpAddr] {
        &self.routes
    }
    pub fn protocols(&self) -> &[Protocol] {
        &self.protocols
    }

    pub fn validate_time(&self, now: u64) -> Result<(), Error> {
        if now < self.checkpoint.last_seen_unix_secs || now >= self.expires {
            Err(Error::Time)
        } else {
            Ok(())
        }
    }
}

/// Implement only inside the network authority, under one exclusive lifecycle
/// lock. It must independently verify signature, local trust and checkpoint;
/// worker state is an untrusted delivery channel, not an authority.
///
/// Closing must install a kernel block AND drain/revoke old sockets. It must
/// survive owner death and host restart without accidentally reopening traffic.
/// Routes and firewall are replaced while closed; nftables/PF rules must use
/// one native transaction and preserve unrelated management/LAN restrictions.
/// persist must fsync the generation and recovery record. open must verify the
/// kernel readback and release the block atomically, accepting only sockets of
/// that generation. Any error leaves the block installed. No method is an
/// unconditional cleanup action.
pub trait NetworkOwner {
    type Error;
    fn close_and_drain(&mut self) -> Result<(), Self::Error>;
    fn replace_routes(&mut self, next: &Inventory) -> Result<(), Self::Error>;
    fn replace_firewall(&mut self, next: &Inventory) -> Result<(), Self::Error>;
    fn persist(&mut self, next: &Inventory) -> Result<(), Self::Error>;
    fn open(&mut self, next: &Inventory) -> Result<(), Self::Error>;
}

#[derive(Debug, PartialEq, Eq)]
pub enum UpdateError<E> {
    Fleet(Error),
    Backend(E),
}

/// A kernel block bridges non-atomic route changes. A failure after close
/// intentionally requires explicit recovery; it never broadens the old rules.
pub fn replace<O: NetworkOwner>(
    owner: &mut O,
    next: &Inventory,
    mut clock: impl FnMut() -> u64,
) -> Result<(), UpdateError<O::Error>> {
    let last = clock();
    next.validate_time(last).map_err(UpdateError::Fleet)?;
    owner.close_and_drain().map_err(UpdateError::Backend)?;
    owner.replace_routes(next).map_err(UpdateError::Backend)?;
    owner.replace_firewall(next).map_err(UpdateError::Backend)?;
    owner.persist(next).map_err(UpdateError::Backend)?;
    let now = clock();
    if now < last {
        return Err(UpdateError::Fleet(Error::Time));
    }
    next.validate_time(now).map_err(UpdateError::Fleet)?;
    owner.open(next).map_err(UpdateError::Backend)
}
