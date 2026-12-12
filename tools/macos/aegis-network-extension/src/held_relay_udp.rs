//! UDP-only carrier selection. The Brain plans signed pins for each new UDP
//! association. Existing TCP and UDP owners keep their original connections;
//! no application packet is replayed during fallback or preferred-pin recovery.
use super::{web::Lane, *};
use aegis_core::carrier_program::CarrierChannel;
use std::collections::HashMap;

/// Answers in a row without datagrams after which a pin is left alone, and
/// for how long. One such answer proves nothing: a relay decides when it
/// reads the request, and calls datagrams absent if the packet with this
/// client's SETTINGS was lost on the way and the request overtook it.
const ABSENT_IN_A_ROW: u8 = 2;
const ABSENT_REST: Duration = Duration::from_secs(60);

#[derive(Default)]
pub(super) struct Routes {
    services: Mutex<Vec<(usize, Arc<HeldRelayServices>)>>,
    /// Pins whose relay answered and offered no usable datagrams.
    absent: Mutex<HashMap<usize, Absent>>,
}

/// One pin's answers without datagrams since it last offered them.
#[derive(Default)]
pub(super) struct Absent {
    in_a_row: u8,
    rests_until: Option<Instant>,
}

impl Absent {
    pub(super) fn answered(&mut self, now: Instant) {
        self.in_a_row = self.in_a_row.saturating_add(1);
        if self.in_a_row >= ABSENT_IN_A_ROW {
            self.rests_until = now.checked_add(ABSENT_REST);
        }
    }

    /// Whether the pin is not asked for UDP at `now`.
    pub(super) fn rests(&self, now: Instant) -> bool {
        self.rests_until.is_some_and(|until| now < until)
    }
}

impl HeldRelayServices {
    fn udp_service(&self, index: usize) -> io::Result<Arc<Self>> {
        let routes = self.udp_routes.as_ref().ok_or_else(denied)?;
        let mut services = routes
            .services
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some((_, service)) = services.iter().find(|(held, _)| *held == index) {
            return Ok(service.clone());
        }
        let crypto = self.crypto.udp_view(index)?;
        let base = self
            .pool
            .as_ref()
            .map(|pool| pool.for_transport(Transport::Udp).clone())
            .or_else(|| {
                services.iter().find_map(|(_, service)| {
                    service
                        .pool
                        .as_ref()
                        .map(|p| p.for_transport(Transport::Udp).clone())
                })
            });
        let (interface, pins, generation) = if let Some(web) = &self.web {
            (web.interface.clone(), web.pins.clone(), web.generation)
        } else if let Some(pool) = &base {
            let (pins, generation) = pool.udp_epoch();
            (pool.interface().clone(), pins, generation)
        } else {
            return Err(denied());
        };
        let peer = crypto.pinned_peer()?;
        let mut service = if crypto.selected_channel()? == CarrierChannel::MasqueQuic {
            Self::new_web(
                self.events.clone(),
                self.bridge.clone(),
                crypto,
                peer,
                interface,
                (pins, generation),
                (self.limiter.clone(), self.gate.clone()),
            )?
        } else {
            let pool = if let Some(base) = &base {
                base.udp_route(crypto)?
            } else {
                FlowPool::new(
                    peer,
                    interface,
                    crypto,
                    (self.limiter.clone(), self.gate.clone()),
                    (pins, generation),
                )?
            };
            Self::new(self.events.clone(), self.bridge.clone(), pool)?
        };
        service.udp_routes = None;
        let service = Arc::new(service);
        services.push((index, service.clone()));
        Ok(service)
    }

    /// `view` of what each pin answered when asked for UDP.
    pub(super) fn udp_absent<T>(
        &self,
        view: impl FnOnce(&mut HashMap<usize, Absent>) -> T,
    ) -> Option<T> {
        let absent = &self.udp_routes.as_ref()?.absent;
        Some(view(
            &mut absent.lock().unwrap_or_else(PoisonError::into_inner),
        ))
    }

    /// Whether `index` offered no UDP lately and is not asked now.
    fn udp_rests(&self, index: usize) -> bool {
        let rests = |known: &mut HashMap<usize, Absent>| {
            let now = Instant::now();
            known.get(&index).is_some_and(|pin| pin.rests(now))
        };
        self.udp_absent(rests).unwrap_or(false)
    }

    pub(super) async fn open_udp_traced(
        &self,
        host: String,
        port: u16,
        lane: Lane,
    ) -> Result<(Inner, CarrierGuard, LiveFlow), Failed> {
        let plan = self
            .crypto
            .carrier_plan(crate::carrier_network::current())
            .map_err(|e| (e, Outcome::Closed))?;
        let admission = self
            .crypto
            .admit_endpoint_bandit()
            .map_err(|e| (e, Outcome::Closed))?;
        let order = if let Some(admission) = &admission {
            admission
                .ranked_carriers(Instant::now())
                .map_err(|e| (e, Outcome::Closed))?
        } else {
            plan.order().to_vec()
        };
        let mut last = (denied(), Outcome::Closed);
        // Whether a pin ahead of this one was left without a fault of its
        // own. Then the one that opens is no choice of a carrier: recorded,
        // it would be remembered and the next start would put TCP on it too.
        let mut passed_over = false;
        for index in order {
            if !matches!(
                self.crypto.udp_channel(index),
                Ok(CarrierChannel::MasqueQuic
                    | CarrierChannel::DirectH2
                    | CarrierChannel::OwnHttpsBridge)
            ) {
                continue;
            }
            if self.udp_rests(index) {
                passed_over = true;
                last = (
                    io::Error::new(io::ErrorKind::Unsupported, "udp_not_offered"),
                    Outcome::Closed,
                );
                continue;
            }
            let service = self.udp_service(index).map_err(|e| (e, Outcome::Closed))?;
            let ticket = plan.ticket(index);
            let deadline = tokio::time::Instant::now() + self.crypto.connect_timeout();
            let learner = if let Some(admission) = &admission {
                match admission
                    .begin(index, deadline)
                    .map_err(|e| (e, Outcome::Closed))?
                {
                    Some(ticket) => Some(Arc::new(ticket)),
                    None => continue,
                }
            } else {
                None
            };
            let result = match &service.web {
                Some(web) => {
                    let purpose = (Transport::Udp, lane);
                    Box::pin(service.open_web_traced(web, purpose, host.clone(), port)).await
                }
                None => Box::pin(service.open_traced(Transport::Udp, host.clone(), port)).await,
            };
            match result {
                Ok((inner, guard, live)) => {
                    if service.web.is_some() && lane == Lane::Flow {
                        self.udp_absent(|known| known.remove(&index));
                    }
                    // A dropped ticket records neither health nor a fault.
                    let ticket = ticket.filter(|_| !passed_over);
                    if let Some(ticket) = &ticket {
                        ticket.opened();
                    }
                    return Ok((
                        inner,
                        CarrierGuard::Udp(Box::new(Guard {
                            inner: guard,
                            learner,
                            ticket,
                        })),
                        live,
                    ));
                }
                // No fault of its pin, so TCP and the next session stay on
                // it, and no proof of it either: no payload passed, and a
                // privacy schedule refuses before any packet. The dropped
                // tickets record neither.
                Err(error) if PreparedCryptoInputs::udp_unsupported_error(&error.0) => {
                    self.udp_absent(|known| {
                        known.entry(index).or_default().answered(Instant::now());
                    });
                    crate::apple::log_fields(
                        "udp_pin",
                        &["no_datagrams", &format!("carrier:{index}")],
                    );
                    passed_over = true;
                    last = error;
                }
                // Time the queue had spent is no fault of the pin either, but
                // this flow still goes on to the next one.
                Err(error) if PreparedCryptoInputs::udp_short_error(&error.0) => {
                    passed_over = true;
                    last = error;
                }
                Err(error) if PreparedCryptoInputs::udp_retryable_error(&error.0) => {
                    if let Some(ticket) = ticket {
                        ticket.fault(crate::carrier_failover::dial_signal(true));
                    }
                    if let Some(learner) = learner {
                        learner.pre_auth_failure();
                    }
                    last = error;
                }
                Err(error) => {
                    if let Some(learner) = learner {
                        learner.terminal_failure();
                    }
                    return Err(error);
                }
            }
        }
        Err(last)
    }
}

pub(super) struct Guard {
    pub(super) inner: CarrierGuard,
    learner: Option<Arc<aegis_client::endpoint_learner::AttemptTicket>>,
    ticket: Option<Arc<crate::carrier_failover::CarrierTicket>>,
}
impl Drop for Guard {
    fn drop(&mut self) {
        if let Some(ticket) = &self.ticket {
            ticket.closed(false);
        }
    }
}
impl CarrierGuard {
    pub(super) fn udp_learner(&self) -> Option<Arc<aegis_client::endpoint_learner::AttemptTicket>> {
        match self {
            Self::Udp(guard) => guard.learner.clone(),
            _ => None,
        }
    }
}
