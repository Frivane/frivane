//! Authenticated targetless policy control.
use super::*;

/// Confirm a live, currently authorized device certificate without opening a
/// traffic target. This is distinct from an authority issuance receipt.
pub(crate) async fn policy_ack(
    settings: &RelaySettings,
    expected: &aegis_client::online_expectation::OnlineExpectation,
) -> anyhow::Result<tokio::time::Instant> {
    // The per-attempt copy intentionally drops the route program. Admit the
    // complete signed pool before selecting any endpoint or bridge key.
    settings
        .validate_inner_tls_transport()
        .map_err(anyhow::Error::msg)?;
    let mut last = None;
    let pool = super::super::effective_relay_tcp_endpoints(settings);
    // Подтверждения сохраняют стартовый выбор для первого плана трафика.
    // Заблокированные носители остаются в хвосте, отказы учитываются.
    let carriers = super::super::carrier_failover::Session::prepare_confirmation(settings, &pool)?;
    let order: Vec<usize> = match &carriers {
        Some(session) => session.order().to_vec(),
        None => (0..pool.len()).collect(),
    };
    for index in order {
        let ticket = carriers.as_ref().map(|session| session.ticket(index));
        let selected = super::super::relay_settings_for_endpoint(settings, &pool[index]);
        match policy_ack_endpoint(&selected, expected, pool[index].channel).await {
            Ok(deadline) => {
                if let Some(ticket) = &ticket {
                    ticket.opened();
                }
                return Ok(deadline);
            }
            Err(error) if retryable_pre_auth_failure(&error) => {
                if let Some(ticket) = &ticket {
                    ticket.failed_before_open(&error);
                }
                last = Some(error)
            }
            Err(error) => return Err(error),
        }
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!("device policy relay pool is empty")))
}

enum ControlReply {
    Ack(tokio::time::Instant),
    Fleet(Vec<u8>),
}

async fn policy_ack_endpoint(
    settings: &RelaySettings,
    expected: &aegis_client::online_expectation::OnlineExpectation,
    channel: Option<CarrierChannel>,
) -> anyhow::Result<tokio::time::Instant> {
    // Fleet retries nest this owner on the process main stack. Construct the
    // complete all-feature transport future in the short allocation frame.
    match crate::boxed_startup(|| control_endpoint(settings, Some(expected), channel, false))
        .await?
    {
        ControlReply::Ack(deadline) => Ok(deadline),
        ControlReply::Fleet(_) => anyhow::bail!("policy control reply mismatch"),
    }
}

pub(crate) async fn fetch_fleet(settings: &RelaySettings) -> anyhow::Result<Vec<u8>> {
    fetch_document(settings, false).await
}

pub(crate) async fn fetch_floor(settings: &RelaySettings) -> anyhow::Result<Vec<u8>> {
    fetch_document(settings, true).await
}

async fn fetch_document(settings: &RelaySettings, floor: bool) -> anyhow::Result<Vec<u8>> {
    settings
        .validate_inner_tls_transport()
        .map_err(anyhow::Error::msg)?;
    let pool = super::super::effective_relay_tcp_endpoints(settings);
    let carriers = super::super::carrier_failover::Session::prepare_confirmation(settings, &pool)?;
    let order: Vec<usize> = match &carriers {
        Some(session) => session.order().to_vec(),
        None => (0..pool.len()).collect(),
    };
    let mut last = None;
    for index in order {
        let ticket = carriers.as_ref().map(|session| session.ticket(index));
        let selected = super::super::relay_settings_for_endpoint(settings, &pool[index]);
        match crate::boxed_startup(|| control_endpoint(&selected, None, pool[index].channel, floor))
            .await
        {
            Ok(ControlReply::Fleet(bytes)) => {
                if let Some(ticket) = &ticket {
                    ticket.opened();
                }
                return Ok(bytes);
            }
            Ok(ControlReply::Ack(_)) => anyhow::bail!("fleet control reply mismatch"),
            Err(error) if retryable_pre_auth_failure(&error) => {
                if let Some(ticket) = &ticket {
                    ticket.failed_before_open(&error);
                }
                last = Some(error);
            }
            Err(error) => return Err(error),
        }
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!("fleet carrier pool exhausted")))
}

async fn control_endpoint(
    settings: &RelaySettings,
    expected: Option<&aegis_client::online_expectation::OnlineExpectation>,
    channel: Option<CarrierChannel>,
    floor: bool,
) -> anyhow::Result<ControlReply> {
    let liu_origin = settings
        .authenticated_shaping
        .as_ref()
        .and_then(|s| s.liu_channel.as_ref())
        .map(|_| tokio::time::Instant::now());
    settings
        .validate_inner_tls_transport()
        .map_err(anyhow::Error::msg)?;
    let liu_deadline = liu_origin.map(|o| o + std::time::Duration::from_secs(5));
    let liu_admission = if let Some(origin) = liu_origin {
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
            .policy_context()?;
        Some(
            secure_channel::relay_shaping::prepare_liu_admission(
                profile,
                context,
                origin,
                liu_deadline.context("Liu clock missing")?,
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
            .context("device inner TLS required")?,
    )?;
    let connector = explicit_outer_tls(settings)?;
    let inner_started = AtomicBool::new(false);
    let deadline = liu_deadline
        .unwrap_or_else(|| tokio::time::Instant::now() + std::time::Duration::from_secs(5));
    let result = tokio::time::timeout_at(deadline, async {
        let mut same_carrier_retry = true;
        let (inner, _driver) = loop {
            let tcp_established = AtomicBool::new(false);
            let (carrier, driver) =
                outer_traffic(settings, connector.clone(), &tcp_established, channel).await?;
            inner_started.store(true, Ordering::Relaxed);
            match identity.connect(carrier).await {
                Ok(inner) => {
                    super::super::fleet::authenticated(settings).await?;
                    break (inner, driver);
                }
                Err(error) => {
                    let retry = same_carrier_retry && driver.reused_refused_before_headers();
                    if driver.reused_refused_before_headers() {
                        driver.fail_pooled();
                    }
                    drop(driver);
                    if retry {
                        same_carrier_retry = false;
                        inner_started.store(false, Ordering::Relaxed);
                        continue;
                    }
                    return Err(carried_outer_response_error(error));
                }
            }
        };
        let mut inner = if matches!(
            channel,
            Some(CarrierChannel::WebResponse | CarrierChannel::MasqueQuic)
        ) {
            aegis_core::carrier_runtime::shape_authenticated(
                inner,
                settings.authenticated_shaping.as_ref(),
            )?
        } else {
            secure_channel::relay_shaping::client_admitted(
                inner,
                settings.authenticated_shaping.as_ref(),
                deadline,
                liu_admission,
            )
            .await?
        };
        if let Some(expected) = expected {
            let deadline = aegis_client::policy_ack_exchange::exchange_on_authenticated_stream(
                &mut inner,
                expected.binding(),
                liu_origin.is_some(),
            )
            .await?;
            Ok(ControlReply::Ack(deadline))
        } else {
            let request = if floor {
                secure_channel::policy_ack::PolicyAckRequest::floor()
            } else {
                secure_channel::policy_ack::PolicyAckRequest::fleet()
            };
            secure_channel::policy_ack::write_request(&mut inner, &request).await?;
            if liu_origin.is_some() {
                inner.shutdown().await?;
            }
            let bytes = if floor {
                let delivery =
                    secure_channel::kx_floor_delivery::read_response(&mut inner, &request.nonce)
                        .await?;
                serde_json::to_vec(&delivery)?
            } else {
                aegis_core::own_fleet::wire::read(&mut inner).await?
            };
            Ok(ControlReply::Fleet(bytes))
        }
    })
    .await;
    match result {
        Ok(_) if liu_origin.is_some() && tokio::time::Instant::now() >= deadline => Err(
            anyhow::anyhow!("Liu PolicyAck completed after original deadline"),
        ),
        Ok(result) => result,
        Err(error) if !inner_started.load(Ordering::Relaxed) => {
            Err(CarrierUnavailable::new(anyhow::Error::new(error)).into())
        }
        Err(error) => Err(error.into()),
    }
}

#[cfg(any(target_os = "linux", all(test, unix)))]
/// A gateway's single long-lived authenticated PolicyAck stream: one outer
/// connection and one inner device TLS session for every refresh. Dropping
/// it closes both; nothing reconnects behind the caller's back.
pub(crate) struct PolicyRefreshSession {
    stream:
        aegis_client::policy_ack_exchange::RefreshStream<aegis_core::carrier_runtime::OwnedCarrier>,
    _driver: CarrierDriver,
}

#[cfg(any(target_os = "linux", all(test, unix)))]
impl PolicyRefreshSession {
    /// One fresh-nonce ACK on the same stream; the caller bounds the wait.
    pub(crate) async fn refresh(
        &mut self,
        expected: &aegis_client::online_expectation::OnlineExpectation,
    ) -> anyhow::Result<tokio::time::Instant> {
        self.stream.refresh(expected.binding()).await
    }
}

#[cfg(any(target_os = "linux", all(test, unix)))]
/// Open the gateway's refresh stream and return its first ACK. Shaped
/// sessions (and the Liu half-close channel) end after one request, so they
/// are refused here rather than degraded to per-connection ACKs.
pub(crate) async fn open_policy_refresh(
    settings: &RelaySettings,
    expected: &aegis_client::online_expectation::OnlineExpectation,
) -> anyhow::Result<(PolicyRefreshSession, tokio::time::Instant)> {
    settings
        .validate_inner_tls_transport()
        .map_err(anyhow::Error::msg)?;
    anyhow::ensure!(
        settings.authenticated_shaping.is_none(),
        "PolicyAck refresh stream requires an unshaped authenticated session"
    );
    let mut last = None;
    let pool = super::super::effective_relay_tcp_endpoints(settings);
    let carriers = super::super::carrier_failover::Session::prepare_confirmation(settings, &pool)?;
    let order: Vec<usize> = match &carriers {
        Some(session) => session.order().to_vec(),
        None => (0..pool.len()).collect(),
    };
    for index in order {
        let ticket = carriers.as_ref().map(|session| session.ticket(index));
        let selected = super::super::relay_settings_for_endpoint(settings, &pool[index]);
        match policy_refresh_endpoint(&selected, expected, pool[index].channel).await {
            Ok(opened) => {
                if let Some(ticket) = &ticket {
                    ticket.opened();
                }
                return Ok(opened);
            }
            Err(error) if retryable_pre_auth_failure(&error) => {
                if let Some(ticket) = &ticket {
                    ticket.failed_before_open(&error);
                }
                last = Some(error)
            }
            Err(error) => return Err(error),
        }
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!("device policy relay pool is empty")))
}

#[cfg(any(target_os = "linux", all(test, unix)))]
async fn policy_refresh_endpoint(
    settings: &RelaySettings,
    expected: &aegis_client::online_expectation::OnlineExpectation,
    channel: Option<CarrierChannel>,
) -> anyhow::Result<(PolicyRefreshSession, tokio::time::Instant)> {
    let identity = aegis_client::device_key_ops::load_client(
        settings
            .inner_tls
            .as_ref()
            .context("device inner TLS required")?,
    )?;
    let connector = explicit_outer_tls(settings)?;
    let inner_started = AtomicBool::new(false);
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    let result = tokio::time::timeout_at(deadline, async {
        // Same pooled-outer handling as the one-shot ACK: a reused outer H2
        // connection refused before headers is failed out of the pool and
        // the open is retried once on a fresh carrier.
        let mut same_carrier_retry = true;
        let (inner, driver) = loop {
            let tcp_established = AtomicBool::new(false);
            let (carrier, driver) =
                outer_traffic(settings, connector.clone(), &tcp_established, channel).await?;
            inner_started.store(true, Ordering::Relaxed);
            match identity.connect(carrier).await {
                Ok(inner) => {
                    super::super::fleet::authenticated(settings).await?;
                    break (inner, driver);
                }
                Err(error) => {
                    let retry = same_carrier_retry && driver.reused_refused_before_headers();
                    if driver.reused_refused_before_headers() {
                        driver.fail_pooled();
                    }
                    drop(driver);
                    if retry {
                        same_carrier_retry = false;
                        inner_started.store(false, Ordering::Relaxed);
                        continue;
                    }
                    return Err(carried_outer_response_error(error));
                }
            }
        };
        let inner =
            secure_channel::relay_shaping::client_admitted(inner, None, deadline, None).await?;
        let (stream, first) =
            aegis_client::policy_ack_exchange::RefreshStream::open(inner, expected.binding())
                .await?;
        anyhow::Ok((
            PolicyRefreshSession {
                stream,
                _driver: driver,
            },
            first,
        ))
    })
    .await;
    match result {
        Ok(result) => result,
        Err(error) if !inner_started.load(Ordering::Relaxed) => {
            Err(CarrierUnavailable::new(anyhow::Error::new(error)).into())
        }
        Err(error) => Err(error.into()),
    }
}
