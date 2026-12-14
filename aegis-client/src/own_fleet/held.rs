//! In-memory admission for platforms which retain identity/CA descriptors.
//! No path opens, JNI, Apple calls, network effects or implicit publication.
use super::{Binding, State};
use aegis_core::own_fleet::{
    network::{Inventory, Protocol},
    opener::{self, AttemptEvidence, AttemptFailure, OpenError, Opened, ServerOpener},
    Failure, Fleet, Server,
};
use anyhow::{ensure, Result};
use std::future::Future;

pub struct HeldFleet {
    state: State,
}

impl HeldFleet {
    /// `binding` is the separately imported owner's trust from the platform
    /// store, already matched to the held bundle digest and device CA. Never
    /// take it from a network response or from `state` itself.
    pub fn admit(binding: &Binding, state: State, now: u64) -> Result<Self> {
        ensure!(state.binding == *binding, "held fleet binding changed");
        state.verify(now)?;
        Ok(Self { state })
    }

    pub fn state(&self) -> &State {
        &self.state
    }

    /// Build a candidate; the old snapshot remains intact on every failure.
    /// The caller must commit platform network policy and durable Store state
    /// together before replacing the active snapshot. This is not a commit.
    pub fn updated(&self, bytes: &[u8], now: u64) -> Result<Self> {
        let mut state = self.state.clone();
        state.update(bytes, now)?;
        Ok(Self { state })
    }

    /// Preload every server using held CA/key bytes. Missing roots and private
    /// carrier declarations must fail here, before any policy is published.
    pub fn prepare<P>(
        &self,
        now: u64,
        mut prepare: impl FnMut(&Server) -> Result<P>,
    ) -> Result<PreparedFleet<P>> {
        let fleet = self.state.verify(now)?;
        let inputs = fleet
            .connection_plan(now)?
            .into_iter()
            .map(|server| Ok((server.id.clone(), prepare(&server)?)))
            .collect::<Result<Vec<_>>>()?;
        Ok(PreparedFleet {
            fleet,
            preferred: self.state.preferred.clone(),
            inputs,
        })
    }

    /// Call at inner authentication and durably publish through the platform's
    /// own Store lock. Ending the application stream is not the success event.
    pub fn succeeded(&self, id: &str, now: u64) -> Result<Self> {
        let mut state = self.state.clone();
        state.succeeded(id, now)?;
        Ok(Self { state })
    }
}

pub struct PreparedFleet<P> {
    fleet: Fleet,
    preferred: Option<String>,
    inputs: Vec<(String, P)>,
}

pub trait HeldTransport<P>: Send {
    type Output;
    type Error;

    fn open(
        &mut self,
        server: &Server,
        held: &P,
        authentication: &AttemptEvidence,
    ) -> impl Future<Output = Result<Self::Output, AttemptFailure<Self::Error>>> + Send;
}

#[derive(Debug)]
pub enum HeldError<E> {
    MissingServer,
    Transport(E),
}

struct Adapter<'a, P, O> {
    prepared: &'a PreparedFleet<P>,
    transport: &'a mut O,
}

impl<P: Sync, O: HeldTransport<P>> ServerOpener for Adapter<'_, P, O> {
    type Output = O::Output;
    type Error = HeldError<O::Error>;

    async fn open(
        &mut self,
        server: &Server,
        authentication: &AttemptEvidence,
    ) -> Result<Self::Output, AttemptFailure<Self::Error>> {
        let index = self
            .prepared
            .inputs
            .iter()
            .position(|(id, _)| id == &server.id)
            .ok_or(AttemptFailure {
                error: HeldError::MissingServer,
                failure: Failure::Configuration,
            })?;
        self.transport
            .open(server, &self.prepared.inputs[index].1, authentication)
            .await
            .map_err(|error| AttemptFailure {
                error: HeldError::Transport(error.error),
                failure: error.failure,
            })
    }
}

impl<P: Sync> PreparedFleet<P> {
    pub fn inventory(&self, now: u64, protocols: &[Protocol]) -> Result<Inventory> {
        Ok(Inventory::from_fleet(&self.fleet, now, protocols)?)
    }

    /// The caller must retain the matching network generation/Store lease for
    /// the whole attempt. Revoking that lease must cancel the attempt too.
    pub async fn open<O: HeldTransport<P>>(
        &self,
        transport: &mut O,
        clock: impl FnMut() -> u64,
    ) -> Result<Opened<O::Output>, OpenError<HeldError<O::Error>>> {
        let mut adapter = Adapter {
            prepared: self,
            transport,
        };
        opener::open(&self.fleet, self.preferred.as_deref(), &mut adapter, clock).await
    }
}
