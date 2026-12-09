//! The shared fleet opener under the same retained identity and network epoch.
//! Every candidate is preloaded before this path; no worker path is reopened.
use super::*;
use crate::own_fleet::{AttemptEvidence, AttemptFailure, HeldTransport};
use crate::runtime_binding::DerivedRuntimeBinding;
use aegis_client::online_expectation::OnlineExpectation;
use aegis_core::own_fleet::{Failure, Server};

// The opener must return the pre-ACK binding with its authenticated channel.
// A fresh post-ACK derivation would lose the comparison across the exchange.
struct Initial {
    channel: crate::prepared_crypto::AuthenticatedRelayObservation,
    peer: std::net::SocketAddr,
    requested: RequestClock,
    permit: EstablishPermit,
    binding: (DerivedRuntimeBinding, OnlineExpectation),
}

struct Transport<'a, 'h> {
    session: &'a mut PreparedLocalSession,
    candidates: &'a mut [Option<crate::prepared_crypto::PreparedCryptoInputs>],
    current: usize,
    saved: &'a SavedProviderIntent,
    interface: Option<RelayInterface>,
    pin: u64,
    halt: &'a Halt<'h>,
    steps: &'a Steps,
    limiter: &'a Arc<EstablishLimiter>,
    gate: &'a Arc<WorkGate>,
    authenticated: Option<String>,
}

impl HeldTransport<usize> for Transport<'_, '_> {
    type Output = Initial;
    type Error = Exit;

    async fn open(
        &mut self,
        server: &Server,
        &index: &usize,
        evidence: &AttemptEvidence,
    ) -> Result<Self::Output, AttemptFailure<Exit>> {
        let result = self.attempt(index, evidence).await;
        if evidence.authenticated() {
            self.authenticated = Some(server.id.clone());
        }
        result.map_err(|error| AttemptFailure {
            failure: if self.session.carrier_failed() {
                Failure::TransportBeforeAuthentication
            } else {
                Failure::Authorization
            },
            error,
        })
    }
}

impl Transport<'_, '_> {
    async fn attempt(
        &mut self,
        index: usize,
        evidence: &AttemptEvidence,
    ) -> Step<<Self as HeldTransport<usize>>::Output> {
        if index != self.current {
            let next = self
                .candidates
                .get_mut(index)
                .and_then(Option::take)
                .ok_or(Exit::Refused("fleet_crypto_refused"))?;
            let old = std::mem::replace(&mut self.session.crypto, Arc::new(next));
            self.candidates[self.current] =
                Some(Arc::try_unwrap(old).map_err(|_| Exit::Refused("fleet_crypto_shared"))?);
            self.current = index;
        }
        let authentication = Arc::new(AttemptEvidence::default());
        Arc::get_mut(&mut self.session.crypto)
            .ok_or(Exit::Refused("fleet_crypto_shared"))?
            .fleet_evidence = Some(authentication.clone());
        self.session.bind_shaping(self.gate.shaping());
        // Fleet ordering is owned by the shared opener; carriers retain their
        // signed order within each server and do not share a profile learner.
        let carriers = self
            .session
            .carrier_plan(crate::carrier_network::current())
            .map_err(|_| Exit::Refused("fleet_carriers_refused"))?;
        let order = carriers.order().to_vec();
        for (attempt, &carrier) in order.iter().enumerate() {
            self.session
                .select_carrier(carrier, carriers.ticket(carrier))
                .map_err(|_| Exit::Refused("fleet_crypto_shared"))?;
            self.session.clear_pre_auth_fault();
            let peer = self
                .session
                .pinned_peer()
                .map_err(|_| Exit::Refused("fleet_peer_refused"))?;
            self.bind_interface(peer)?;
            let opened = self.open_one(peer).await;
            if authentication.authenticated() {
                evidence.mark_authenticated();
            }
            match opened {
                Ok(opened) => return Ok(opened),
                Err(Exit::Refused(_))
                    if !evidence.authenticated()
                        && self.session.carrier_failed()
                        && attempt + 1 < order.len() =>
                {
                    continue
                }
                Err(error) => return Err(error),
            }
        }
        refused("fleet_carriers_exhausted")
    }

    fn bind_interface(&mut self, peer: std::net::SocketAddr) -> Step<()> {
        let (interface, pin) = self.steps.session_interface(peer).map_err(|code| {
            self.session
                .carrier_fault(crate::carrier_failover::dial_signal(false));
            crate::apple::log_code("session_relay_interface", code);
            Exit::Refused(code)
        })?;
        self.interface = Some(interface);
        self.pin = pin;
        Ok(())
    }

    async fn open_one(
        &mut self,
        peer: std::net::SocketAddr,
    ) -> Step<<Self as HeldTransport<usize>>::Output> {
        let interface = self
            .interface
            .as_ref()
            .ok_or(Exit::Refused("fleet_interface_missing"))?;
        let (first, permit) = first_dial(
            self.limiter,
            self.session,
            peer,
            interface,
            None,
            &self.steps.pinned,
            self.pin,
            self.gate,
        )
        .await?;
        let carried = first_carrier(
            self.limiter,
            self.session,
            first,
            None,
            interface,
            &self.steps.pinned,
            self.pin,
        )
        .await?;
        let Carried::Held(held, deadline) = carried else {
            return refused("fleet_carrier_refused");
        };
        let ns = self
            .halt
            .control
            .bridge()
            .clock_ns()
            .map_err(|_| Exit::Refused("session_clock_failed"))?;
        let requested = RequestClock {
            ns,
            at: tokio::time::Instant::now(),
        };
        let binding = self
            .session
            .derive_runtime(self.saved)
            .map_err(|_| Exit::Refused("session_binding_refused"))?;
        let channel = self
            .session
            .crypto
            .observe_ack_on_held(held, binding.1.binding(), deadline)
            .await
            .map_err(|error| {
                self.session.crypto.note_outer_failure(&error, true);
                self.limiter.judge(Purpose::Ack, &error);
                Exit::Refused("session_ack_refused")
            })?;
        Ok(Initial {
            channel,
            peer,
            requested,
            permit,
            binding,
        })
    }
}

type OpenResult = Result<
    crate::own_fleet::Opened<Initial>,
    crate::own_fleet::OpenError<crate::own_fleet::HeldError<Exit>>,
>;

struct SessionRuntime<'a, 'h> {
    runtime: Runtime,
    limiter: Arc<EstablishLimiter>,
    gate: Arc<WorkGate>,
    interface: Option<RelayInterface>,
    pin: u64,
    halt: &'a Halt<'h>,
    steps: &'a Steps,
}

impl SessionRuntime<'_, '_> {
    fn open(
        &mut self,
        session: &mut PreparedLocalSession,
        saved: &SavedProviderIntent,
        fleet: &mut crate::own_fleet::provider::ProviderFleet,
    ) -> OpenResult {
        let mut transport = Transport {
            session,
            candidates: &mut fleet.candidates,
            current: 0,
            saved,
            interface: None,
            pin: 0,
            halt: self.halt,
            steps: self.steps,
            limiter: &self.limiter,
            gate: &self.gate,
            authenticated: None,
        };
        let result = self.runtime.block_on(async {
            tokio::select! {
                biased;
                _ = self.halt.wait() => Err(crate::own_fleet::OpenError::Attempt(crate::own_fleet::HeldError::Transport(Exit::Stopped))),
                result = fleet.prepared.open(&mut transport, || aegis_core::secure_channel::registry::unix_now().unwrap_or(0)) => result,
            }
        });
        let authenticated = transport.authenticated.take();
        let interface = transport.interface.take();
        let pin = transport.pin;
        drop(transport);
        self.interface = interface;
        self.pin = pin;
        if let Some(id) = authenticated {
            let now = aegis_core::secure_channel::registry::unix_now().unwrap_or(0);
            if session.remember_fleet(&id, now).is_err() {
                crate::apple::log_code("own_fleet", "preference_write_refused");
            }
        }
        result
    }

    fn observed(
        self,
        session: PreparedLocalSession,
        saved: SavedProviderIntent,
        initial: Initial,
    ) -> Step<()> {
        let Initial {
            channel,
            peer,
            requested,
            permit,
            binding,
        } = initial;
        let observed = session
            .observed(
                saved,
                binding,
                channel,
                peer,
                self.interface
                    .ok_or(Exit::Refused("fleet_interface_missing"))?,
            )
            .map_err(|_| Exit::Refused("session_ack_refused"))?;
        permit.succeeded();
        let mut pool = Pool::new(self.limiter.clone(), None);
        let wake = self.limiter.wake_generation();
        let (observed, result) = run_observed(
            &self.runtime,
            observed,
            self.halt.control.bridge(),
            (requested, wake),
            (&mut pool, self.gate.clone()),
            (self.pin, None),
            self.halt,
            self.steps,
        );
        self.runtime.block_on(pool.join(self.steps));
        let identity = observed.map(|observed| {
            let identity = observed.close_transport_keep_store();
            self.steps.mark("transport_close");
            identity
        });
        close_gate(&self.runtime, &self.gate);
        drop(self.runtime);
        self.steps.mark("runtime_drop");
        drop(identity);
        self.steps.mark("identity_drop");
        result
    }
}

pub(super) fn run(
    mut session: PreparedLocalSession,
    saved: SavedProviderIntent,
    halt: &Halt<'_>,
    steps: &Steps,
) -> Step<()> {
    let mut fleet = session.fleet.take().ok_or(Exit::Refused("fleet_missing"))?;
    if session.crypto.template_peer().ip() != saved.policy.relay() {
        return refused("session_peer_mismatch");
    }
    let guard = GuardEndpoints::pool(&fleet.pins, session.authority_address())
        .ok_or(Exit::Refused("fleet_inventory_refused"))?;
    steps.pinned.set_guard(guard);
    if session.derive_runtime(&saved).is_err() {
        return refused("session_binding_refused");
    }
    let runtime = Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Exit::Refused("session_runtime_failed"))?;
    let mut context = SessionRuntime {
        runtime,
        limiter: EstablishLimiter::new(steps.pinned.auth_backoff()),
        gate: WorkGate::new(),
        interface: None,
        pin: 0,
        halt,
        steps,
    };
    match context.open(&mut session, &saved, &mut fleet) {
        Ok(opened) => context.observed(session, saved, opened.value),
        Err(error) => {
            close_gate(&context.runtime, &context.gate);
            drop(context.runtime);
            steps.mark("runtime_drop");
            drop(session);
            steps.mark("identity_drop");
            match error {
                crate::own_fleet::OpenError::Attempt(crate::own_fleet::HeldError::Transport(
                    Exit::Stopped,
                )) => Err(Exit::Stopped),
                _ => refused("fleet_open_refused"),
            }
        }
    }
}
