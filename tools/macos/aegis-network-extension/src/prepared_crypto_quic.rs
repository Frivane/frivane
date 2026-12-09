use super::*;

#[derive(Debug)]
struct UdpUnavailable(io::Error);
impl std::fmt::Display for UdpUnavailable {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, out)
    }
}
impl std::error::Error for UdpUnavailable {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}
fn udp_unavailable(error: io::Error) -> io::Error {
    io::Error::new(error.kind(), UdpUnavailable(error))
}

impl PreparedCryptoInputs {
    #[cfg(feature = "udp-quic-datagram")]
    pub(crate) fn udp_retryable_error(error: &io::Error) -> bool {
        crate::establish_limit::any_in_chain(error, &mut |inner| inner.is::<UdpUnavailable>())
    }

    #[cfg(feature = "udp-quic-datagram")]
    pub(crate) fn udp_unavailable_error(error: io::Error) -> io::Error {
        udp_unavailable(error)
    }

    #[cfg(feature = "enrolled-quic")]
    pub(crate) async fn quic_carrier(
        &self,
        interface: &crate::relay_socket::RelayInterface,
        pins: &crate::provider_session_body::EpochPins,
        generation: u64,
        gate: &crate::held_relay_services::WorkGate,
    ) -> io::Result<HeldOuter> {
        self.quic_carrier_with_datagrams(interface, pins, generation, gate, self.connect_timeout())
            .await
            .map(|(outer, _)| outer)
    }

    pub(super) async fn quic_carrier_with_datagrams(
        &self,
        interface: &crate::relay_socket::RelayInterface,
        pins: &crate::provider_session_body::EpochPins,
        generation: u64,
        gate: &crate::held_relay_services::WorkGate,
        budget: Duration,
    ) -> io::Result<(HeldOuter, Option<secure_channel::quic_datagram::Binding>)> {
        if self.selected_channel()? != CarrierChannel::MasqueQuic {
            return Err(refused());
        }
        let carrier = self.carrier();
        self.direct_peer(carrier.peer())?;
        // The signed role admits direct enrolled H3 only. It cannot borrow
        // another carrier's bridge key, ECH configuration or legacy token.
        if carrier.relay().https_bridge.is_some()
            || !carrier.relay().auth_token.is_empty()
            || carrier.relay().ech_config_list.is_some()
            || carrier.relay().ech_config_list_base64.is_some()
            || carrier.relay().masque_server.is_some()
            || carrier.relay().masque_server_name.is_some()
        {
            return Err(refused());
        }
        let held = crate::quic_carrier::connect(
            self.quic.as_ref().ok_or_else(refused)?.as_ref(),
            carrier.peer(),
            &carrier.relay().server_name,
            interface,
            pins,
            generation,
            gate,
            budget.min(Duration::from_millis(carrier.relay().connect_timeout_ms)),
        )
        .await
        .map_err(|error| {
            if let Some(timed_out) =
                aegis_client::prepared_enrolled_quic::pre_auth_transport_failure(&error)
            {
                self.carrier_fault(crate::carrier_failover::dial_signal(timed_out));
                #[cfg(feature = "udp-quic-datagram")]
                if self.udp_only {
                    return udp_unavailable(handshake_refusal(&error));
                }
            }
            handshake_refusal(&error)
        })?;
        let binding = held.datagrams();
        let (stream, driver) = held.into_parts();
        let terminal: ChannelDriver = crate::quic_carrier::own_driver(driver, gate)?;
        Ok((HeldOuter::Quic(own(stream), terminal), binding))
    }

    /// One target on its own authenticated H3 owner. No target or application
    /// byte is replayed, and this TCP fallback does not acquire UDP targets.
    #[cfg(feature = "enrolled-quic")]
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn open_target_on_quic(
        &self,
        interface: &crate::relay_socket::RelayInterface,
        pins: &crate::provider_session_body::EpochPins,
        generation: u64,
        gate: &crate::held_relay_services::WorkGate,
        transport: Transport,
        (host, port): (String, u16),
        permit: &mut EstablishPermit,
        deadline: tokio::time::Instant,
    ) -> io::Result<WebFlow> {
        if host.is_empty()
            || port == 0
            || (transport == Transport::Udp && !cfg!(feature = "udp-quic-datagram"))
            || self.selected_channel()? != CarrierChannel::MasqueQuic
        {
            return Err(refused());
        }
        if transport == Transport::Udp && self.carrier().relay().authenticated_shaping.is_some() {
            return Err(udp_unavailable(io::Error::new(
                io::ErrorKind::Unsupported,
                "udp_quic_datagram_privacy_schedule_requires_h2",
            )));
        }
        let held = tokio::time::timeout_at(
            deadline,
            self.quic_carrier_with_datagrams(
                interface,
                pins,
                generation,
                gate,
                deadline.saturating_duration_since(tokio::time::Instant::now()),
            ),
        )
        .await
        .map_err(|_| refused())??;
        let (held, binding) = held;
        let unreliable = transport == Transport::Udp;
        if unreliable && binding.is_none() {
            return Err(udp_unavailable(io::Error::new(
                io::ErrorKind::Unsupported,
                "udp_quic_datagram_not_negotiated",
            )));
        }
        let (stream, mut terminal) = held.into_parts();
        let admission = self
            .liu_before_identity(
                ChannelPurpose::Traffic {
                    host: &host,
                    port,
                    transport,
                },
                deadline,
            )
            .await?;
        let inner = tokio::select! {
            connected = self.inner.connect(stream) => connected.map_err(|error| handshake_refusal(&error))?,
            () = &mut terminal => return Err(refused()),
            () = tokio::time::sleep_until(deadline) => return Err(refused()),
        };
        let keys = if unreliable {
            let mut material = zeroize::Zeroizing::new([0; 64]);
            inner
                .get_ref()
                .1
                .export_keying_material(
                    &mut *material,
                    secure_channel::quic_datagram::EXPORTER,
                    None,
                )
                .map_err(io::Error::other)?;
            Some(secure_channel::quic_datagram::Keys::new(material, true))
        } else {
            None
        };
        let mut inner = tokio::select! {
            shaped = self.wrap_authenticated(inner, deadline, admission) => shaped?,
            () = &mut terminal => return Err(refused()),
            () = tokio::time::sleep_until(deadline) => return Err(refused()),
        };
        let request = OpenRequest {
            transport,
            version: if unreliable { 2 } else { 1 },
            host,
            port,
        };
        tokio::select! {
            written = secure_channel::write_open(&mut inner, &request) => written.map_err(|_| refused())?,
            () = &mut terminal => return Err(refused()),
            () = tokio::time::sleep_until(deadline) => return Err(refused()),
        }
        permit.request_written();
        let status = tokio::select! {
            status = inner.read_u8() => status.map_err(|_| refused())?,
            () = &mut terminal => return Err(refused()),
            () = tokio::time::sleep_until(deadline) => return Err(refused()),
        };
        if status != 0 {
            return Err(refused());
        }
        if let Some(keys) = keys {
            let (data, pump) =
                secure_channel::quic_datagram::channel(binding.unwrap(), keys, inner);
            let driver = Box::pin(async move {
                tokio::select! { _ = &mut terminal => {}, _ = pump => {} }
                Ok(())
            });
            return Ok(WebFlow {
                inner: crate::authorized_stream::AuthorizedRecordStream::datagrams(Box::new(data)),
                terminal: crate::quic_carrier::own_driver(driver, gate)?,
            });
        }
        Ok(WebFlow { inner, terminal })
    }
}

#[cfg(all(test, feature = "udp-quic-datagram"))]
mod tests {
    use super::*;
    #[test]
    fn udp_fallback_uses_its_own_typed_error() {
        let outage = udp_unavailable(io::Error::new(io::ErrorKind::TimedOut, "owned dial"));
        assert!(PreparedCryptoInputs::udp_retryable_error(&outage));
        for kind in [
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::Unsupported,
            io::ErrorKind::InvalidData,
            io::ErrorKind::TimedOut,
        ] {
            assert!(!PreparedCryptoInputs::udp_retryable_error(&io::Error::new(
                kind,
                "terminal refusal"
            )));
        }
    }
}
