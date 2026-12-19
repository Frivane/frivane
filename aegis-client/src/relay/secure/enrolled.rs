use super::*;

/// Direct H3 CONNECT carries opaque enrolled TLS bytes. No legacy MASQUE
/// credential or target address is sent in the outer request.
///
/// `budget` is `(connect_timeout, Chrome crypto ceiling)`. `None` leaves the
/// caller's absolute deadline in charge (an endpoint or Liu ticket).
pub(super) async fn outer_enrolled_quic(
    settings: &RelaySettings,
    established: &AtomicBool,
    budget: Option<(std::time::Duration, std::time::Duration)>,
) -> anyhow::Result<(TrafficCarrier, CarrierDriver)> {
    let watch = std::sync::Arc::new(QuicWatch {
        udp_rx: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
        conn: std::sync::Mutex::new(None),
    });
    let mut opening = Box::pin(dial_enrolled_quic(
        settings,
        established,
        std::sync::Arc::clone(&watch),
    ));
    if let Some((silence, cap)) = budget {
        wait_for_relay_progress(
            opening.as_mut(),
            || watch.sample(),
            silence,
            cap,
            |elapsed| {
                if established.load(Ordering::Relaxed) {
                    CarrierUnavailable::new(anyhow::Error::new(elapsed)).into()
                } else {
                    let _ = elapsed;
                    DialFailure::quic(quinn::ConnectionError::TimedOut).into()
                }
            },
        )
        .await
    } else {
        opening.await
    }
}

pub(super) async fn dial_enrolled_quic(
    settings: &RelaySettings,
    established: &AtomicBool,
    watch: std::sync::Arc<QuicWatch>,
) -> anyhow::Result<(TrafficCarrier, CarrierDriver)> {
    super::super::check_browser_profile_attempt(
        settings,
        aegis_core::TunnelTransportFamily::MasqueDerived,
    )?;
    let pooled = quic_pool::TCP.try_with(|tcp| *tcp).unwrap_or(false);
    let lease = if pooled {
        Some(quic_pool::acquire(settings, established, watch.clone()).await?)
    } else {
        None
    };
    let shared = match &lease {
        Some(lease) => lease.shared.clone(),
        None => std::sync::Arc::new(connect(settings, established, watch.clone(), None).await?),
    };
    let mut stream = match request(&shared).await {
        Ok(stream) => stream,
        Err(_) if lease.as_ref().is_some_and(|l| l.reused) => {
            shared.retired.store(true, Ordering::Release);
            drop(lease);
            drop(shared);
            established.store(false, Ordering::Relaxed);
            let fresh = quic_pool::acquire(settings, established, watch).await?;
            let stream = request(&fresh.shared).await?;
            return pump(fresh.shared.clone(), Some(fresh), stream);
        }
        Err(error) => return Err(error),
    };
    if pooled {
        return pump(shared, lease, stream);
    }
    let conn = shared.conn.clone();
    let peer_datagrams = shared.datagrams;
    let response = stream
        .recv_response()
        .await
        .map_err(|error| enrolled_quic_unavailable(&conn, error.into()))?;
    #[cfg(test)]
    phase_marks::stamp("connect_reply");
    validate(&response)?;
    let datagrams = aegis_client::enrolled_udp_datagram::response(
        response.headers(),
        conn.clone(),
        stream.id().into_inner(),
        peer_datagrams,
    )?;
    let (app, mut owner) = pump(shared, None, stream)?;
    owner.datagrams = datagrams;
    Ok((app, owner))
}

pub(super) async fn connect(
    settings: &RelaySettings,
    established: &AtomicBool,
    watch: std::sync::Arc<QuicWatch>,
    tokens: Option<std::sync::Arc<quinn::TokenMemoryCache>>,
) -> anyhow::Result<quic_pool::Carrier> {
    let authority =
        super::super::transport_authority_for_host(&settings.server_name, "server_name")?;
    let mut config = super::super::masque_crypto::enrolled_h3_client_config(settings, &authority)?;
    config.transport_config(super::super::masque::masque_transport_config(
        settings, None,
    )?);
    if let Some(store) = tokens.as_ref() {
        config.token_store(store.clone());
    }
    let peer: std::net::SocketAddr = settings.server.parse().context("signed QUIC socket")?;
    #[cfg(feature = "chrome-like-quic")]
    let runtime: std::sync::Arc<dyn quinn::Runtime> = {
        let keystore = settings.inner_tls.as_ref().is_some_and(|tls| {
            tls.cert
                .parent()
                .is_some_and(aegis_client::device_key_ops::marker_in)
        });
        if keystore {
            std::sync::Arc::new(aegis_client::quic_driver::EnrolledRuntime::start()?)
        } else {
            std::sync::Arc::new(quinn::TokioRuntime)
        }
    };
    #[cfg(not(feature = "chrome-like-quic"))]
    let runtime: std::sync::Arc<dyn quinn::Runtime> = std::sync::Arc::new(quinn::TokioRuntime);
    let udp = runtime.wrap_udp_socket(super::super::quic_socket::enrolled_client_socket(peer)?)?;
    // The signed catalog selects the endpoint recipe (composite); the fresh
    // socket still holds segmentation back for its handshake (F20 stage 4).
    let mut endpoint_config =
        aegis_client::prepared_enrolled_quic::enrolled_quic_endpoint_config_for_selection(
            settings.browser_profile_id.as_deref(),
        )?;
    quic_v2::configure(&mut config, &mut endpoint_config);
    let mut endpoint = enrolled_quic_endpoint_over(
        endpoint_config,
        udp,
        runtime,
        std::sync::Arc::clone(&watch.udp_rx),
    )?;
    let endpoint_guard = super::super::masque::CloseEndpointOnDrop(endpoint.clone());
    endpoint.set_default_client_config(config);
    let chrome = settings.tls_backend == aegis_core::RelayTlsBackend::ChromeLikeExperimental
        && cfg!(feature = "chrome-like-quic");
    let conn = endpoint
        .connect(peer, &authority.authority_host)?
        .await
        .map_err(|error| enrolled_quic_connect_failure(error, chrome))?;
    #[cfg(test)]
    phase_marks::stamp("quic_tls");
    *watch
        .conn
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(conn.clone());
    established.store(true, Ordering::Relaxed);
    let quic = h3_quinn::Connection::new(conn.clone());
    let mut builder = h3::client::builder();
    builder
        .enable_extended_connect(true)
        .enable_datagram(cfg!(feature = "udp-quic-datagram"));
    let (h3_owner, requests) = builder
        .build::<_, _, Bytes>(quic)
        .await
        .map_err(|error| enrolled_quic_unavailable(&conn, error.into()))?;
    #[cfg(feature = "udp-quic-datagram")]
    let (h3_owner, peer_datagrams) = if tokens.is_none() {
        let mut owner = h3_owner;
        let enabled = aegis_client::enrolled_udp_datagram::peer_enabled(&mut owner)
            .await
            .map_err(|error| enrolled_quic_unavailable(&conn, error))?;
        (owner, enabled)
    } else {
        (h3_owner, false)
    };
    #[cfg(not(feature = "udp-quic-datagram"))]
    let peer_datagrams = false;
    let mut owner = h3_owner;
    let control = Driver(super::super::association_workers::spawn_in_scope(
        async move {
            let _ = std::future::poll_fn(|cx| owner.poll_close(cx)).await;
        },
    ));
    #[cfg(test)]
    phase_marks::stamp("h3_ready");
    Ok(quic_pool::Carrier {
        conn,
        requests,
        endpoint: endpoint_guard,
        control,
        datagrams: peer_datagrams,
        activity: tokio::sync::watch::channel(0).0,
        retired: AtomicBool::new(false),
    })
}

type Stream = h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

async fn request(shared: &quic_pool::Carrier) -> anyhow::Result<Stream> {
    let conn = &shared.conn;
    let peer_datagrams = shared.datagrams;
    let mut requests = shared.requests.clone();
    let request = aegis_client::enrolled_udp_datagram::request(
        http::Request::builder()
            .method(http::Method::CONNECT)
            .uri(format!(
                "https://{}",
                aegis_core::carrier_program::SECURE_QUIC_AUTHORITY
            )),
        peer_datagrams,
    )
    .body(())?;
    let stream = requests
        .send_request(request)
        .await
        .map_err(|error| enrolled_quic_unavailable(conn, error.into()))?;
    #[cfg(test)]
    phase_marks::stamp("connect_sent");
    Ok(stream)
}

fn validate(response: &http::Response<()>) -> anyhow::Result<()> {
    if let Some(refusal) = aegis_client::device_certificate_status::enrolled_quic_refusal(
        response.status(),
        response.headers(),
    ) {
        return Err(anyhow::Error::new(refusal)
            .context("the verified relay does not list this device (enrolled QUIC)"));
    }
    if response.status() != http::StatusCode::OK {
        // Unlike a fronted carrier's HTTP error, this response is from the
        // authenticated enrolled server after outer device mTLS, so no other
        // carrier is tried. It is the page every prober gets and names no
        // reason: a relay without this route or with a stale device list
        // sends it as well, so it is not recorded against the device.
        anyhow::bail!(
            "the relay answered enrolled QUIC with HTTP {}",
            response.status()
        );
    }
    Ok(())
}

fn pump(
    shared: std::sync::Arc<quic_pool::Carrier>,
    lease: Option<quic_pool::Lease>,
    stream: Stream,
) -> anyhow::Result<(TrafficCarrier, CarrierDriver)> {
    let conn = shared.conn.clone();
    let (app, wire) = tokio::io::duplex(64 * 1024);
    let state = std::sync::Arc::new(std::sync::atomic::AtomicU8::new(CONNECTION_RUNNING));
    let observed = state.clone();
    let progress = conn.clone();
    let custody = lease.is_none().then(|| shared.endpoint.0.clone());
    let (tx, rx) = tokio::sync::oneshot::channel();
    let admission = lease.as_ref().map(|l| {
        std::sync::Arc::new(StreamAdmission {
            reused: l.reused,
            headers_seen: Default::default(),
        })
    });
    let pending = admission.clone();
    let driver = Driver(super::super::association_workers::spawn_in_scope(
        async move {
            let mut lease = lease;
            let connection = conn;
            let (mut send, mut recv) = stream.split();
            let (mut local_read, mut local_write) = tokio::io::split(wire);
            let uplink = async {
                let mut bytes = [0u8; 16 * 1024];
                loop {
                    let n = local_read.read(&mut bytes).await?;
                    if n == 0 {
                        send.finish().await?;
                        break;
                    }
                    send.send_data(Bytes::copy_from_slice(&bytes[..n])).await?;
                }
                anyhow::Ok(())
            };
            let downlink = async {
                if let Some(pending) = pending {
                    let result = match recv.recv_response().await {
                        Ok(response) => {
                            pending.headers_seen.store(true, Ordering::Release);
                            validate(&response)
                        }
                        Err(error) => {
                            shared.retired.store(true, Ordering::Release);
                            Err(enrolled_quic_unavailable(&connection, error.into()))
                        }
                    };
                    let accepted = result.is_ok();
                    if let Some(lease) = lease.as_mut() {
                        lease.accepted = accepted;
                    }
                    let _ = tx.send(result);
                    anyhow::ensure!(accepted, "CONNECT not accepted");
                }
                while let Some(mut frame) = recv.recv_data().await? {
                    let body = frame.copy_to_bytes(frame.remaining());
                    local_write.write_all(&body).await?;
                }
                local_write.shutdown().await?;
                anyhow::Ok(())
            };
            // Only the QUIC connection itself failing is a carrier failure, as
            // for the H2 connection driver. A local half that went away (the
            // session already ended) or a reset of this one stream leaves the
            // connection open and is not remembered against the carrier.
            let _keep = &shared;
            if tokio::try_join!(uplink, downlink).is_err() && connection.close_reason().is_some() {
                observed.store(CONNECTION_FAILED, Ordering::Release);
            }
        },
    ));
    let mut owner = CarrierDriver::with_connection_state(driver, state).with_quic(progress);
    if let Some(endpoint) = custody {
        owner = owner.with_quic_endpoint(endpoint);
    } else {
        owner.quic_reply = Some(rx);
        owner.admission = admission;
    }
    Ok((Box::new(app), owner))
}
