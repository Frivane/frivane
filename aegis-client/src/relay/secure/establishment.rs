//! Establishment of one authenticated relay session.

use super::*;

pub(super) async fn open_with_endpoint(
    settings: &RelaySettings,
    target_host: String,
    target_port: u16,
    transport: secure_channel::Transport,
    endpoint: Option<&super::super::endpoint_bandit::Attempt>,
    channel: Option<CarrierChannel>,
) -> anyhow::Result<(aegis_core::carrier_runtime::OwnedCarrier, CarrierDriver)> {
    open_session(
        settings,
        target_host,
        target_port,
        transport,
        endpoint,
        channel,
        None,
    )
    .await
}

pub(super) async fn open_session(
    settings: &RelaySettings,
    target_host: String,
    target_port: u16,
    transport: secure_channel::Transport,
    endpoint: Option<&super::super::endpoint_bandit::Attempt>,
    channel: Option<CarrierChannel>,
    prefix: Option<optimistic::Prefix<'_>>,
) -> anyhow::Result<(aegis_core::carrier_runtime::OwnedCarrier, CarrierDriver)> {
    // Queue here, before any clock of this attempt starts. Given back by an
    // estimate of when the relay is done with the handshake, or with the
    // attempt.
    let slot = super::handshake_slot::HandshakeSlot::take(&settings.server).await?;
    let operation = open_with_endpoint_observed(
        settings,
        &slot,
        target_host,
        target_port,
        transport,
        endpoint,
        channel,
        prefix,
    );
    let pooled = transport == secure_channel::Transport::Tcp
        && channel == Some(CarrierChannel::MasqueQuic)
        && settings.authenticated_shaping.is_none()
        && settings.https_bridge.is_none()
        && settings.masque_server.is_none()
        && settings.masque_server_name.is_none()
        && settings.ech_config_list.is_none()
        && settings.ech_config_list_base64.is_none()
        && outer_reuse_enabled();
    let operation = quic_pool::TCP.scope(pooled, Box::pin(operation));
    pool_partition::for_transport(transport, async {
        match endpoint {
            Some(endpoint) => endpoint.observe_io(operation).await,
            None => operation.await,
        }
    })
    .await
}

#[allow(clippy::too_many_arguments)]
async fn open_with_endpoint_observed(
    settings: &RelaySettings,
    slot: &super::handshake_slot::HandshakeSlot,
    target_host: String,
    target_port: u16,
    transport: secure_channel::Transport,
    endpoint: Option<&super::super::endpoint_bandit::Attempt>,
    channel: Option<CarrierChannel>,
    prefix: Option<optimistic::Prefix<'_>>,
) -> anyhow::Result<(aegis_core::carrier_runtime::OwnedCarrier, CarrierDriver)> {
    let liu_origin = settings
        .authenticated_shaping
        .as_ref()
        .and_then(|s| s.liu_channel.as_ref())
        .map(|_| match endpoint {
            Some(e) => e
                .deadline()
                .checked_sub(std::time::Duration::from_millis(
                    settings.connect_timeout_ms,
                ))
                .context("Liu endpoint original clock unavailable"),
            None => Ok(tokio::time::Instant::now()),
        })
        .transpose()?;
    if let Some(endpoint) = endpoint {
        anyhow::ensure!(
            tokio::time::Instant::now() < endpoint.deadline(),
            "endpoint establishment deadline exhausted before identity access"
        );
    }
    settings
        .validate_inner_tls_transport()
        .map_err(anyhow::Error::msg)?;
    let liu_clock = liu_origin
        .map(|origin| -> anyhow::Result<_> {
            Ok((
                origin,
                if let Some(e) = endpoint {
                    e.deadline()
                } else {
                    origin
                        .checked_add(std::time::Duration::from_millis(
                            settings.connect_timeout_ms,
                        ))
                        .context("Liu establishment clock overflow")?
                },
            ))
        })
        .transpose()?;
    let liu_admission = if let Some((origin, deadline)) = liu_clock {
        #[cfg(test)]
        liu_cold_preparation_delay().await;
        let profile = settings
            .authenticated_shaping
            .as_ref()
            .context("Liu profile missing")?;
        let context = profile
            .liu_channel
            .as_ref()
            .context("Liu settings missing")?
            .traffic_context(&target_host, target_port, transport)?;
        Some(
            secure_channel::relay_shaping::prepare_liu_admission(
                profile, context, origin, deadline,
            )
            .await?,
        )
    } else {
        None
    };
    let identity = aegis_client::device_key_ops::load_client(
        settings
            .inner_tls
            .as_ref()
            .context("inner TLS identity missing")?,
    )?;
    let connector = explicit_outer_tls(settings)?;
    let tcp_established = AtomicBool::new(false);
    let inner_started = AtomicBool::new(false);
    let duration = std::time::Duration::from_millis(settings.connect_timeout_ms);
    // Default mode retains timeout's checked-add/far-future behavior. Only
    // explicit shaping needs an absolute agreement deadline; admission caps
    // that establishment interval before any network access.
    let now = tokio::time::Instant::now();
    let deadline = if let Some((_, deadline)) = liu_clock {
        deadline
    } else if let Some(endpoint) = endpoint {
        endpoint.deadline()
    } else if settings.authenticated_shaping.is_some() {
        now.checked_add(duration)
            .context("authenticated relay shaping establishment timeout exceeds clock range")?
    } else {
        now // Ignored by the disabled agreement path, which performs no I/O.
    };
    let duration = if endpoint.is_some() || liu_clock.is_some() {
        deadline
            .checked_duration_since(tokio::time::Instant::now())
            .context("endpoint establishment deadline exhausted before network")?
    } else {
        duration
    };
    #[cfg(test)]
    phase_marks::begin();
    // An endpoint or Liu ticket is one absolute deadline. The plain
    // connect_timeout path starts at that timeout and extends it only while
    // the relay sends bytes or ACKs a flight in progress. Chrome's ceilings
    // stay 10s for the enrolled dial and 30s for the inner TLS handshake.
    let caller_deadline = endpoint.is_some() || liu_clock.is_some();
    let handshake_ceiling = duration.max(INNER_HANDSHAKE_BUDGET);
    // Taken only after the inner handshake is up, so a pre-response redial
    // does not consume it.
    let liu_slot = std::sync::Mutex::new(liu_admission);
    // A reused POST that dies before response headers is one fresh connection
    // on this same carrier. The second failure keeps today's classification.
    let pre_response_refusal = AtomicBool::new(false);
    let mut same_carrier_retry = true;
    // The relay refused the inner handshake for its budget. Nothing of the
    // flow has been sent yet: Open goes only after the handshake. One retry.
    let budget_refusal = AtomicBool::new(false);
    let mut budget_retry = true;
    let opened = loop {
        tcp_established.store(false, Ordering::Relaxed);
        inner_started.store(false, Ordering::Relaxed);
        pre_response_refusal.store(false, Ordering::Relaxed);
        budget_refusal.store(false, Ordering::Relaxed);
        let operation = async {
            let (carrier, mut driver) = if caller_deadline {
                outer_traffic(settings, connector.clone(), &tcp_established, channel).await?
            } else if channel == Some(CarrierChannel::MasqueQuic) {
                outer_enrolled_quic(
                    settings,
                    &tcp_established,
                    Some((duration, QUIC_CRYPTO_BUDGET)),
                )
                .await?
            } else {
                match tokio::time::timeout(
                    duration,
                    outer_traffic(settings, connector.clone(), &tcp_established, channel),
                )
                .await
                {
                    Ok(result) => result?,
                    Err(_) if !tcp_established.load(Ordering::Relaxed) => {
                        return Err(dial_timed_out(channel).into());
                    }
                    Err(error) => {
                        return Err(CarrierUnavailable::new(anyhow::Error::new(error)).into());
                    }
                }
            };
            if cfg!(feature = "udp-quic-datagram")
                && transport == secure_channel::Transport::Udp
                && channel == Some(CarrierChannel::MasqueQuic)
                && (driver.datagrams.is_none() || settings.authenticated_shaping.is_some())
            {
                return Err(CarrierUnavailable::new(anyhow::anyhow!(
                    "udp_quic_datagram_not_negotiated"
                ))
                .into());
            }
            #[cfg(test)]
            phase_marks::stamp("outer_ready");
            inner_started.store(true, Ordering::Relaxed);
            let agreement_deadline = if caller_deadline {
                deadline
            } else {
                tokio::time::Instant::now()
                    .checked_add(handshake_ceiling)
                    .unwrap_or(deadline)
            };
            let mut pending = super::pool_establishment::Pending::new(&driver);
            let quic = driver.quic.clone();
            let stream_rx = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
            let carrier = if !caller_deadline && quic.is_none() {
                Box::new(StreamProgress {
                    inner: carrier,
                    rx: std::sync::Arc::clone(&stream_rx),
                }) as TrafficCarrier
            } else {
                carrier
            };
            let answered = std::sync::Arc::new(AtomicBool::new(false));
            let carrier = Box::new(super::handshake_slot::Answered {
                inner: carrier,
                answered: answered.clone(),
            }) as TrafficCarrier;
            let finish_inner = async {
                let handshake_started = tokio::time::Instant::now();
                let handshake = identity.connect(carrier);
                let result = if let Some(reply) = driver.quic_reply.take() {
                    // Only the inner ClientHello can leave before the H3 200.
                    // The pump gates all reads. Preserve typed device refusals.
                    let answer = async {
                        let response = reply.await.context("QUIC response task stopped");
                        #[cfg(test)]
                        phase_marks::stamp("connect_reply");
                        response.and_then(|result| result)
                    };
                    let (response, handshake) = tokio::join!(answer, handshake);
                    if let Err(error) = response {
                        if driver.reused_refused_before_headers() {
                            pre_response_refusal.store(true, Ordering::Release);
                        }
                        return Err(error);
                    }
                    handshake
                } else {
                    handshake.await
                };
                let inner = match result {
                    Ok(inner) => inner,
                    Err(error) => {
                        if driver.reused_refused_before_headers() {
                            driver.fail_pooled();
                            pre_response_refusal.store(true, Ordering::Release);
                        } else if super::handshake_slot::refused_for_budget(
                            &error,
                            answered.load(Ordering::Acquire),
                        ) {
                            slot.refused();
                            budget_refusal.store(true, Ordering::Release);
                        }
                        let converted = carried_outer_response_error(error);
                        return Err(
                            if converted
                                .chain()
                                .any(|item| item.is::<CarrierUnavailable>())
                            {
                                converted
                            } else {
                                converted.context("inner TLS authentication")
                            },
                        );
                    }
                };
                let handshake_finished = tokio::time::Instant::now();
                super::super::fleet::authenticated(settings).await?;
                let unreliable = transport == secure_channel::Transport::Udp
                    && cfg!(feature = "udp-quic-datagram")
                    && channel == Some(CarrierChannel::MasqueQuic);
                let datagram_keys = if unreliable {
                    anyhow::ensure!(
                        driver.datagrams.is_some(),
                        "udp_quic_datagram_not_negotiated"
                    );
                    let mut material = zeroize::Zeroizing::new([0; 64]);
                    inner.get_ref().1.export_keying_material(
                        &mut *material,
                        secure_channel::quic_datagram::EXPORTER,
                        None,
                    )?;
                    Some(secure_channel::quic_datagram::Keys::new(material, true))
                } else {
                    None
                };
                #[cfg(test)]
                phase_marks::stamp("inner_tls");
                if let Some(endpoint) = endpoint {
                    endpoint.establishment_boundary(
                        aegis_core::routing_export::EstablishmentBoundary::InnerAuthenticated,
                    )?;
                }
                // Web-response and enrolled QUIC attach the opaque shaper with no
                // hello. The server does the same. A typed agreement on those
                // carriers is parsed as a shaped frame and the connection resets.
                let mut inner = if matches!(
                    channel,
                    Some(CarrierChannel::WebResponse | CarrierChannel::MasqueQuic)
                ) {
                    aegis_core::carrier_runtime::shape_authenticated(
                        inner,
                        settings.authenticated_shaping.as_ref(),
                    )?
                } else {
                    let admitted = liu_slot
                        .lock()
                        .unwrap_or_else(|error| error.into_inner())
                        .take();
                    secure_channel::relay_shaping::client_admitted(
                        inner,
                        settings.authenticated_shaping.as_ref(),
                        agreement_deadline,
                        admitted,
                    )
                    .await?
                };
                secure_channel::write_open(
                    &mut inner,
                    &OpenRequest {
                        transport,
                        version: if unreliable { 2 } else { 1 },
                        host: target_host.clone(),
                        port: target_port,
                    },
                )
                .await?;
                #[cfg(test)]
                phase_marks::stamp("open_sent");
                if let Some(prefix) = &prefix {
                    if let Some(endpoint) = endpoint {
                        endpoint.validate_after_open()?;
                    }
                    prefix.forward(&mut inner, endpoint).await?;
                }
                let status = slot
                    .open_status(
                        &mut inner,
                        handshake_finished,
                        handshake_finished - handshake_started,
                    )
                    .await?;
                super::super::target_refusal::admit_open("secure", status)?;
                if let Some(endpoint) = endpoint {
                    endpoint.establishment_boundary(
                        aegis_core::routing_export::EstablishmentBoundary::OpenAccepted,
                    )?;
                }
                #[cfg(test)]
                phase_marks::stamp("open_ack");
                let inner = if let Some(keys) = datagram_keys {
                    let (data, pump) = secure_channel::quic_datagram::channel(
                        driver.datagrams.take().unwrap(),
                        keys,
                        inner,
                    );
                    let outer = driver.task.take();
                    driver.task = Some(Driver(super::super::association_workers::spawn_in_scope(
                        async move {
                            let _outer = outer;
                            let _ = pump.await;
                        },
                    )));
                    Box::new(data) as aegis_core::carrier_runtime::OwnedCarrier
                } else {
                    inner
                };
                anyhow::Ok((inner, driver))
            };
            tokio::pin!(finish_inner);
            let result = if caller_deadline {
                finish_inner.await
            } else if let Some(conn) = quic {
                wait_for_relay_progress(
                    finish_inner,
                    move || sample_connection(&conn),
                    duration,
                    INNER_HANDSHAKE_BUDGET,
                    inner_handshake_timeout,
                )
                .await
            } else {
                wait_for_relay_progress(
                    finish_inner,
                    move || sample_stream(stream_rx.load(std::sync::atomic::Ordering::Relaxed)),
                    duration,
                    INNER_HANDSHAKE_BUDGET,
                    inner_handshake_timeout,
                )
                .await
            };
            pending.finished(&result);
            result
        };
        let operation = aegis_core::shaping_lifecycle::observe_attempt(operation);
        let opened = if caller_deadline {
            tokio::time::timeout_at(deadline, operation).await
        } else {
            Ok(operation.await)
        };
        if pre_response_refusal.load(Ordering::Acquire) && same_carrier_retry {
            same_carrier_retry = false;
            continue;
        }
        if budget_refusal.load(Ordering::Acquire) && budget_retry {
            budget_retry = false;
            tokio::time::sleep(super::handshake_slot::RETRY_PAUSE).await;
            continue;
        }
        break opened;
    };
    let opened = match opened {
        Ok(result) => result?,
        Err(_) if !tcp_established.load(Ordering::Relaxed) => {
            return Err(dial_timed_out(channel).into());
        }
        Err(error) if !inner_started.load(Ordering::Relaxed) => {
            return Err(CarrierUnavailable::new(anyhow::Error::new(error)).into());
        }
        Err(error) => {
            return Err(anyhow::Error::new(error).context("secure relay establishment timed out"))
        }
    };
    if liu_clock.is_some() {
        anyhow::ensure!(
            tokio::time::Instant::now() < deadline,
            "Liu establishment completed after original deadline"
        );
    }
    if let Some(endpoint) = endpoint {
        endpoint.validate_after_open()?;
    }
    Ok(opened)
}

/// The dial of `channel` did not complete before its deadline.
fn dial_timed_out(channel: Option<CarrierChannel>) -> DialFailure {
    if channel == Some(CarrierChannel::MasqueQuic) {
        return DialFailure::quic(quinn::ConnectionError::TimedOut);
    }
    DialFailure::new(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        "secure relay TCP dial timed out",
    ))
}
