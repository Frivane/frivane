use super::*;

impl HeldRelayServices {
    pub(super) async fn open_web_traced(
        &self,
        web: &WebBackend,
        transport: Transport,
        host: String,
        port: u16,
    ) -> Result<(Inner, CarrierGuard, LiveFlow), Failed> {
        if host.is_empty() || port == 0 || web.pins.generation() != web.generation {
            return Err((denied(), Outcome::Closed));
        }
        #[cfg(feature = "enrolled-quic")]
        let quic = match self.crypto.selected_channel() {
            Ok(aegis_core::carrier_program::CarrierChannel::MasqueQuic) => true,
            Ok(aegis_core::carrier_program::CarrierChannel::WebResponse) => false,
            _ => return Err((denied(), Outcome::Closed)),
        };
        #[cfg(feature = "enrolled-quic")]
        if quic && transport != Transport::Tcp && !cfg!(feature = "udp-quic-datagram") {
            return Err((denied(), Outcome::Refused(Refusal::Other)));
        }
        let deadline = tokio::time::Instant::now()
            + Duration::from_millis(self.crypto.signed_relay().connect_timeout_ms);
        let mut ticket = self.limiter.live_ticket();
        self.limiter
            .live_ready(&ticket, deadline.into_std())
            .await
            .map_err(|_| (denied(), Outcome::Refused(Refusal::LiveCap)))?;
        let live = self
            .limiter
            .take_live(&mut ticket)
            .ok_or_else(|| (denied(), Outcome::Refused(Refusal::LiveCap)))?;
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        let mut permit = self
            .limiter
            .acquire(Purpose::Flow, self.limiter.flow_wait(left))
            .await
            .map_err(|_| (denied(), Outcome::Refused(Refusal::PermitWait)))?;
        let opened = async {
            #[cfg(feature = "enrolled-quic")]
            if quic {
                return self
                    .crypto
                    .open_target_on_quic(
                        &web.interface,
                        &web.pins,
                        web.generation,
                        &self.gate,
                        transport,
                        (host, port),
                        &mut permit,
                        deadline,
                    )
                    .await;
            }
            let tcp = tokio::time::timeout_at(deadline, connect_bound(self.peer, &web.interface))
                .await
                .map_err(|_| denied())??;
            self.crypto
                .open_target_on_web(
                    tcp,
                    &web.interface,
                    &web.pins,
                    web.generation,
                    transport,
                    (host, port),
                    &mut permit,
                    deadline,
                )
                .await
        }
        .await;
        match opened {
            Ok(flow) => {
                permit.succeeded();
                Ok((flow.inner, CarrierGuard::Web(flow.terminal), live))
            }
            Err(error) => {
                self.limiter.judge(Purpose::Flow, &error);
                Err((error, Outcome::Refused(Refusal::Other)))
            }
        }
    }
}
