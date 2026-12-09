//! UDP-only carrier selection. The Brain plans signed pins for each new UDP
//! association. Existing TCP and UDP owners keep their original connections;
//! no application packet is replayed during fallback or preferred-pin recovery.
use super::*;
use aegis_core::carrier_program::CarrierChannel;

#[derive(Default)]
pub(super) struct Routes {
    services: Mutex<Vec<(usize, Arc<HeldRelayServices>)>>,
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

    pub(super) async fn open_udp_traced(
        &self,
        host: String,
        port: u16,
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
        for index in order {
            if !matches!(
                self.crypto.udp_channel(index),
                Ok(CarrierChannel::MasqueQuic
                    | CarrierChannel::DirectH2
                    | CarrierChannel::OwnHttpsBridge)
            ) {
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
            let result = Box::pin(service.open_traced(Transport::Udp, host.clone(), port)).await;
            match result {
                Ok((inner, guard, live)) => {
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
