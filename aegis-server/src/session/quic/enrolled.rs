use super::*;

/// Dedicated enrolled H3 carrier. The outer request contains no token or target; the common secure handler authenticates the device before
/// granting a session or interpreting the inner target request.
pub(super) async fn handle_enrolled_quic_request(
    req: http::Request<()>,
    mut stream: h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    context: H3RequestContext<'_>,
    outer_leaf: Option<CertificateDer<'static>>,
    connection: quinn::Connection,
    peer_datagrams: bool,
) -> anyhow::Result<()> {
    let H3RequestContext {
        cfg,
        auth_keyring,
        rate_limiter,
        peer,
        admission,
        decoy_seed,
    } = context;
    if req.uri().query().is_some() || req.headers().contains_key(http::header::AUTHORIZATION) {
        rate_limiter.record_failure(peer.ip()).await;
        send_h3_decoy(stream, decoy_seed).await;
        anyhow::bail!("enrolled QUIC request carried forbidden outer fields");
    }
    let server = auth_keyring
        .inner_tls
        .clone()
        .context("enrolled QUIC identity absent")?;
    let checked = outer_leaf
        .as_ref()
        .map(|leaf| server.check_current_device_certificate(leaf.as_ref()));
    if !matches!(checked, Some(Ok(()))) {
        // The handshake proved a certificate from our CA and its key. That is
        // a device we issued, revoked or unknown now, or a device list we
        // cannot read: nobody is guessing credentials. It keeps asking, so a
        // ban would lock out the good devices behind the same address.
        if outer_leaf.is_none() {
            rate_limiter.record_failure(peer.ip()).await;
        }
        // Not on the current list: tell the device, as inner TLS does with
        // its alert over H2 and WebSocket. Anything else gets the prober page.
        let refused = matches!(
            checked.as_ref().and_then(|result| result.as_ref().err()),
            Some(error) if matches!(
                aegis_core::secure_channel::AuthenticationFailure::from_io(error),
                Some(aegis_core::secure_channel::AuthenticationFailure::DeviceNotAllowed)
            )
        );
        if refused {
            let response = http::Response::builder()
                .status(http::StatusCode::FORBIDDEN)
                .header(
                    aegis_core::carrier_program::DEVICE_REFUSAL_HEADER,
                    "rejected",
                )
                .body(())?;
            if stream.send_response(response).await.is_ok() {
                let _ = stream.finish().await;
            }
            return Err(EnrolledDeviceRefused.into());
        }
        send_h3_decoy(stream, decoy_seed).await;
        anyhow::bail!("enrolled QUIC outer device authorization refused");
    }
    use aegis_core::secure_channel::quic_datagram::{Binding, HEADER, VERSION};
    let datagrams = if peer_datagrams
        && cfg.transport.authenticated_shaping.is_none()
        && req
            .headers()
            .get(HEADER)
            .is_some_and(|value| value == VERSION)
    {
        Binding::new(connection, stream.id().into_inner()).ok()
    } else {
        None
    };
    let mut response = http::Response::builder().status(200);
    if datagrams.is_some() {
        response = response.header(HEADER, VERSION);
    }
    let response = response.body(())?;
    // A test can pause before the 200, while the client is still inside the
    // outer dial. Production never arms this hold.
    if let Some(leaf) = outer_leaf.as_ref() {
        let hold_ms = ENROLLED_RESPONSE_HOLDS.take(leaf.as_ref());
        if hold_ms > 0 {
            tokio::time::sleep(Duration::from_millis(hold_ms)).await;
        }
    }
    stream.send_response(response).await?;
    // The H3 200 is already queued, so the client can leave the outer dial and
    // start inner TLS. A test hold pauses only that next phase. The Quinn
    // driver is a separate task and flushes the 200 while this task waits.
    if let Some(leaf) = outer_leaf.as_ref() {
        let hold_ms = ENROLLED_INNER_HOLDS.take(leaf.as_ref());
        if hold_ms > 0 {
            tokio::task::yield_now().await;
            tokio::time::sleep(Duration::from_millis(hold_ms)).await;
        }
    }
    let (app, wire) = tokio::io::duplex(64 * 1024);
    let (mut send, mut recv) = stream.split();
    let (mut local_read, mut local_write) = tokio::io::split(wire);
    let (delivery, pump) = super::super::target_refusal::channel();
    let (uplink_stopped, delivered) = (pump.uplink_stopped, pump.delivered);
    let uplink = async {
        let uplink = async {
            while let Some(mut frame) = recv.recv_data().await? {
                let body = frame.copy_to_bytes(frame.remaining());
                local_write.write_all(&body).await?;
            }
            local_write.shutdown().await?;
            anyhow::Ok(())
        };
        tokio::select! {
            biased;
            Ok(()) = uplink_stopped => Ok(()),
            result = uplink => result,
        }
    };
    let downlink = async {
        let mut bytes = [0u8; 16 * 1024];
        loop {
            let n = local_read.read(&mut bytes).await?;
            if n == 0 {
                send.finish().await?;
                let _ = delivered.send(());
                break;
            }
            send.send_data(Bytes::copy_from_slice(&bytes[..n])).await?;
        }
        anyhow::Ok(())
    };
    let pump = async { tokio::try_join!(uplink, downlink).map(|_| ()) };
    let serve = super::super::secure::serve_carrier_with_mode(
        app,
        server,
        &cfg.target_policy,
        rate_limiter,
        Some(peer.ip()),
        None,
        || {
            admission
                .promote()
                .map_err(|_| std::io::Error::other("enrolled QUIC admission refused"))
        },
        super::super::secure::PrivacyMode::Quic(
            cfg.transport.authenticated_shaping.as_ref(),
            datagrams,
        ),
        None,
        cfg.logging.policy(),
        None,
    );
    let write_timeout = Duration::from_millis(cfg.limits.write_timeout_ms);
    tokio::try_join!(pump, delivery.serve(write_timeout, serve))?;
    Ok(())
}

/// The device was told it is not on the current list; the caller lets that
/// answer leave before the connection closes.
#[derive(Debug, thiserror::Error)]
#[error("enrolled QUIC device is not on the current device list")]
pub(super) struct EnrolledDeviceRefused;

impl EnrolledDeviceRefused {
    pub(super) fn told(error: &anyhow::Error) -> bool {
        error.is::<Self>()
    }
}
