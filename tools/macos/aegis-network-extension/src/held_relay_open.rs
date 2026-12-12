//! Establish a target on a pooled carrier under the session admission budget.
use super::{web::Lane, *};

impl HeldRelayServices {
    /// `open`, with the outcome of a failure.
    pub(super) async fn open_traced(
        &self,
        transport: Transport,
        host: String,
        port: u16,
    ) -> Result<(Inner, CarrierGuard, LiveFlow), Failed> {
        #[cfg(feature = "udp-quic-datagram")]
        if transport == Transport::Udp
            && self.udp_routes.is_some()
            && self.crypto.udp_routing_enabled()
        {
            return self.open_udp_traced(host, port, Lane::Flow).await;
        }
        if let Some(web) = &self.web {
            return self
                .open_web_traced(web, (transport, Lane::Flow), host, port)
                .await;
        }
        #[cfg(feature = "sfu-media-vp8")]
        if let Some(sfu) = &self.sfu {
            return self.open_sfu_traced(sfu, transport, host, port).await;
        }
        let pool = self
            .pool
            .as_ref()
            .ok_or_else(|| (denied(), Outcome::Closed))?
            .for_transport(transport);
        if host.is_empty() || port == 0 {
            return Err((denied(), Outcome::Refused(Refusal::Other)));
        }
        let budget = Duration::from_millis(self.crypto.signed_relay().connect_timeout_ms);
        let deadline = tokio::time::Instant::now() + budget;
        let mut retried = false;
        // S16i-2: its place in the queue for a live place, then the place
        // itself, taken with its first reserved stream.
        let mut ticket = self.limiter.live_ticket();
        let mut live: Option<LiveFlow> = None;
        loop {
            if live.is_none() {
                self.limiter
                    .live_ready(&ticket, deadline.into_std())
                    .await
                    .map_err(|_| (denied(), Outcome::Refused(Refusal::LiveCap)))?;
            }
            let mut slot = pool.reserve(deadline).await.map_err(|error| {
                let outcome = reserve_outcome(&error);
                #[cfg(feature = "udp-quic-datagram")]
                if PreparedCryptoInputs::udp_retryable_error(&error) {
                    return (error, outcome);
                }
                (denied(), outcome)
            })?;
            let held = match live.take() {
                Some(held) => held,
                None => match self.limiter.take_live(&mut ticket) {
                    Some(held) => held,
                    None => {
                        // The cap narrowed meanwhile: the stream goes back.
                        drop(slot);
                        continue;
                    }
                },
            };
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            let mut permit = self
                .limiter
                .acquire(Purpose::Flow, self.limiter.flow_wait(left))
                .await
                .map_err(|_| (denied(), Outcome::Refused(Refusal::PermitWait)))?;
            // A stream that waited for its permit until its connection no
            // longer takes one would race the relay's deadline, and one
            // reserved before a strike or the fallback narrowed the pool, or
            // a capacity refusal its connection, would share its
            // connection's handshakes beyond the narrower pool (S16h-8b,
            // 8c, 8d): give it back and take a fresh one.
            let mode = self.limiter.pool_mode();
            if !slot.reusable(mode) || !slot.fits(mode) {
                drop(permit);
                drop(slot);
                live = Some(held);
                continue;
            }
            let srtt = slot.conn().srtt();
            // S16h-8b, strike level 2: a handshake only on a connection
            // whose path proved its life within PROOF_FRESH; one that does
            // not is a connection loss before this stream sent a byte.
            let unproven = self.limiter.pool_mode().needs_proof()
                && !slot.conn().proven_within(PROOF_FRESH).await;
            let opened = if unproven {
                crate::apple::log_code("pool_proof", "none");
                Err(conn_lost())
            } else {
                self.establish(&mut slot, transport, (&host, port), &mut permit, deadline)
                    .await
            };
            // Judged before the permit (or its unanswered-Open count) returns,
            // so no probe-blocked waiter starts ahead of a backoff; an
            // accepted Open verifies the identity.
            match opened {
                Ok((inner, stream_id)) => {
                    permit.succeeded();
                    return Ok((inner, CarrierGuard::Pool(slot.into_guard(stream_id)), held));
                }
                Err(error) => {
                    // A stream lost while the relay may have been in its
                    // inner handshake, to a cause it may never have seen:
                    // one entry of the epoch's strike ledger (S16h-8b).
                    if slot.take_strike(is_conn_lost(&error)) {
                        self.limiter.strike();
                    }
                    let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if is_conn_lost(&error)
                        && !permit.is_written()
                        && !retried
                        && left >= srtt * 2 + RETRY_MARGIN
                    {
                        retried = true;
                        crate::apple::log_code("pool_conn_lost", "retry");
                        drop(permit);
                        drop(slot);
                        live = Some(held);
                        continue;
                    }
                    if is_conn_lost(&error) {
                        let why = if permit.is_written() {
                            "after_open"
                        } else {
                            "no_retry"
                        };
                        crate::apple::log_code("pool_conn_lost", why);
                    }
                    self.limiter.judge(Purpose::Flow, &error);
                    drop(permit);
                    let outcome = Outcome::Refused(refusal(&error, slot.noted()));
                    return Err((error, outcome));
                }
            }
        }
    }
}
