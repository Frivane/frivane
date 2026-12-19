use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use aegis_core::auto_capture_probe;
use aegis_core::h2_stream::H2Stream;
use aegis_core::secure_channel::{self, grpc_io::GrpcIo};
use anyhow::Context;
use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

enum Remote {
    Tcp(tokio::net::TcpStream),
    Udp(tokio::net::UdpSocket),
}

/// What an authenticated stream became after establishment.
enum Established<I> {
    Forward(I, Remote, bool),
    /// A version-2 PolicyAck: the same authenticated stream answers further
    /// fresh-nonce requests, each checked against the live registry lease.
    PolicyRefresh(I),
    /// The target was refused and the refusal byte was written and closed.
    Refused(std::io::Error),
}

/// Answer refresh requests on one authenticated stream until the client ends
/// it. Every reply is a new live-registry decision (revoked, expired or stale
/// policy refuses). Each read-decide-write cycle, and the final close, must
/// finish within `REFRESH_REQUEST_TIMEOUT`: a client that stops asking (or
/// stops reading) holds no ACK that is still valid by then. Requests closer
/// together than `REFRESH_MIN_INTERVAL` are refused.
async fn serve_policy_refresh<I>(
    inner: &mut I,
    authorization: &secure_channel::registry::AuthorizationLease,
) -> std::io::Result<()>
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use secure_channel::policy_ack::{REFRESH_MIN_INTERVAL, REFRESH_REQUEST_TIMEOUT};
    let idle = || {
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "policy refresh stream idle past the ACK cap",
        )
    };
    // The first refresh follows an ACK the client may hold briefly; pace
    // only from the first in-stream request on.
    let mut previous = tokio::time::Instant::now()
        .checked_sub(REFRESH_MIN_INTERVAL)
        .unwrap_or_else(tokio::time::Instant::now);
    loop {
        let finished = tokio::time::timeout(REFRESH_REQUEST_TIMEOUT, async {
            let Some(request) = secure_channel::policy_ack::read_refresh_request(inner).await?
            else {
                inner.shutdown().await?;
                return Ok(true);
            };
            if previous.elapsed() < REFRESH_MIN_INTERVAL {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "policy refresh requests arrive faster than the relay paces",
                ));
            }
            previous = tokio::time::Instant::now();
            authorization.catch_up_watcher().await;
            let ack = authorization.policy_ack(&request.nonce)?;
            secure_channel::policy_ack::write_ack(inner, &ack).await?;
            std::io::Result::Ok(false)
        })
        .await
        .map_err(|_| idle())??;
        if finished {
            return Ok(());
        }
    }
}

fn tls_device_fingerprint<S>(stream: &tokio_rustls::server::TlsStream<S>) -> Option<[u8; 32]> {
    use sha2::{Digest, Sha256};
    let leaf = stream.get_ref().1.peer_certificates()?.first()?;
    Some(Sha256::digest(leaf.as_ref()).into())
}

fn establishment_deadline(deadline: tokio::time::Instant) -> std::io::Result<()> {
    if tokio::time::Instant::now() >= deadline {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "original secure channel establishment deadline elapsed",
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_with_admission(
    request: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    server: secure_channel::Server,
    policy: &crate::config::TargetPolicyConfig,
    rate_limiter: &crate::rate_limit::RateLimiter,
    rate_limit_identity: Option<std::net::IpAddr>,
    activity: Option<super::https_bridge::Activity>,
    privacy: Option<&aegis_core::carrier_runtime::PrivacySettings>,
    training: Option<&secure_channel::relay_shaping::ServerTraining>,
    admission: Option<super::AdmissionBudget>,
    operational_log: crate::operational_log::OperationalLogPolicy,
    grpc_trailers: bool,
    send_permit: Option<std::sync::Arc<dyn aegis_core::h2_stream::SendPermit>>,
    research_export: Option<&aegis_core::traffic_privacy::research_export::Exporter>,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        request.method() == http::Method::POST
            && request
                .headers()
                .get("content-type")
                .is_some_and(|h| h == "application/grpc"),
        "invalid secure carrier request"
    );
    let response = http::Response::builder()
        .status(200)
        .header("content-type", "application/grpc")
        .body(())?;
    let send = respond.send_response(response, false)?;
    let _admission_hold = activity
        .as_ref()
        .map(super::https_bridge::Activity::begin_admission);
    // SETTINGS stay at 128 KiB. The recv half is wrapped before the device
    // handshake, and the plain tunnel's grant never runs on this path. The
    // extra credit stays armed on the wrapped stream and is sent only after
    // authentication and admission succeed.
    let stream = H2Stream::new(send, request.into_body());
    let stream = if let Some(permit) = send_permit {
        stream.with_send_permit(permit)
    } else {
        stream
    };
    // CDN gRPC proxies expect a gRPC trailer block at the end of a response.
    let stream = if grpc_trailers {
        stream.with_grpc_ok_trailers()
    } else {
        stream
    };
    let admitted = Arc::new(AtomicBool::new(false));
    let stream = super::grpc::defer_tunnel_recv_window(stream, admitted.clone());
    let carrier = GrpcIo::new(stream);
    serve_carrier_with_mode(
        carrier,
        server,
        policy,
        rate_limiter,
        rate_limit_identity,
        activity,
        move || {
            admitted.store(true, Ordering::Release);
            Ok(())
        },
        PrivacyMode::Relay(privacy, training),
        admission,
        operational_log,
        research_export,
    )
    .await
}

pub(super) enum PrivacyMode<'a> {
    Quic(
        Option<&'a aegis_core::carrier_runtime::PrivacySettings>,
        Option<secure_channel::quic_datagram::Binding>,
    ),
    Opaque(Option<&'a aegis_core::carrier_runtime::PrivacySettings>),
    Relay(
        Option<&'a aegis_core::carrier_runtime::PrivacySettings>,
        Option<&'a secure_channel::relay_shaping::ServerTraining>,
    ),
}

/// Every opaque carrier uses the same device authorization, target policy,
/// revocation watcher and timeout enforcement as the original H2 transport.
#[allow(clippy::too_many_arguments)]
pub(super) async fn serve_carrier<S>(
    carrier: S,
    server: secure_channel::Server,
    policy: &crate::config::TargetPolicyConfig,
    rate_limiter: &crate::rate_limit::RateLimiter,
    rate_limit_identity: Option<std::net::IpAddr>,
    activity: Option<super::https_bridge::Activity>,
    authenticated: impl FnOnce() -> std::io::Result<()>,
    privacy: Option<&aegis_core::carrier_runtime::PrivacySettings>,
    operational_log: crate::operational_log::OperationalLogPolicy,
) -> anyhow::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    serve_carrier_with_mode(
        carrier,
        server,
        policy,
        rate_limiter,
        rate_limit_identity,
        activity,
        authenticated,
        PrivacyMode::Opaque(privacy),
        None,
        operational_log,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn serve_carrier_with_mode<S>(
    carrier: S,
    server: secure_channel::Server,
    policy: &crate::config::TargetPolicyConfig,
    rate_limiter: &crate::rate_limit::RateLimiter,
    rate_limit_identity: Option<std::net::IpAddr>,
    activity: Option<super::https_bridge::Activity>,
    authenticated: impl FnOnce() -> std::io::Result<()>,
    privacy: PrivacyMode<'_>,
    admission: Option<super::AdmissionBudget>,
    operational_log: crate::operational_log::OperationalLogPolicy,
    research_export: Option<&aegis_core::traffic_privacy::research_export::Exporter>,
) -> anyhow::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    if let PrivacyMode::Opaque(Some(settings)) | PrivacyMode::Quic(Some(settings), _) = &privacy {
        settings.validate_opaque()?;
    }
    // A capacity rejection is not an authentication failure. Check a known ban
    // first so a banned peer cannot consume either admission pool.
    if let Some(identity) = rate_limit_identity {
        if rate_limiter.is_banned(identity).await {
            return Ok(());
        }
    }
    let first_hop = rate_limit_identity.filter(|ip| rate_limiter.first_hops().contains(*ip));
    let handshake_permit = match first_hop {
        Some(group) => server.try_acquire_group_handshake(group)?,
        None => server.try_acquire_handshake(rate_limit_identity)?,
    };
    let route_lease = admission
        .as_ref()
        .and_then(|budget| budget.route_lease.clone());
    let origin = tokio::time::Instant::now();
    let deadline = admission
        .as_ref()
        .map_or(origin + server.handshake_timeout(), |budget| {
            budget.deadline.min(origin + server.handshake_timeout())
        });
    let authentication_deadline = || {
        if tokio::time::Instant::now() >= deadline {
            Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                secure_channel::AuthenticationFailure::Timeout,
            ))
        } else {
            Ok(())
        }
    };
    authentication_deadline()?;
    let accepted = tokio::select! {
        biased;
        error = crate::own_server_routes::expired(route_lease.as_ref()) => Err(error),
        accepted = tokio::time::timeout_at(deadline, server.accept_with_lease(carrier)) => accepted
        .unwrap_or_else(|_| {
            Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                secure_channel::AuthenticationFailure::Timeout,
            ))
        })
        .and_then(|accepted| {
            authentication_deadline()?;
            Ok(accepted)
        }),
    };
    let (inner, authorization) = match accepted {
        Ok(inner) => {
            // Diagnostic timing of establishment phases, debug level only.
            tracing::debug!(
                event_code = "secure_stream_authenticated",
                ms = origin.elapsed().as_millis() as u64,
                "secure stream authenticated"
            );
            inner
        }
        Err(error) => {
            // A stalled or interrupted transport is not evidence of bad credentials.
            // In group mode the concealed close is the failure: a stranger key,
            // no certificate and a wrong slot code are counted alike.
            if matches!(
                secure_channel::AuthenticationFailure::from_io(&error),
                Some(
                    secure_channel::AuthenticationFailure::MissingCertificate
                        | secure_channel::AuthenticationFailure::CertificateRejected(_)
                        | secure_channel::AuthenticationFailure::DeviceNotAllowed
                )
            ) || group_concealed(&error)
            {
                if let Some(identity) = rate_limit_identity {
                    rate_limiter.record_failure(identity).await;
                }
            }
            return Err(error.into());
        }
    };
    // Charged to the authenticated device as well as the peer identity. A
    // refusal releases the handshake permit on return and is not an
    // authentication failure.
    let session_permit = match first_hop {
        Some(group) => server.try_acquire_group_session(group, &authorization)?,
        None => server.try_acquire_session(rate_limit_identity, &authorization)?,
    };
    authentication_deadline()?;
    if let Some(admission) = &admission {
        admission.authenticated()?;
    }
    drop(handshake_permit);
    authenticated()?;
    authentication_deadline()?;
    let fingerprint = tls_device_fingerprint(&inner);
    let _activity = activity
        .as_ref()
        .map(super::https_bridge::Activity::authenticated);
    if let (Some(activity), Some(fingerprint)) = (activity.as_ref(), fingerprint) {
        activity.bind_device(fingerprint);
    }
    // The remaining establishment work retains the original total deadline,
    // but an authenticated client's target/open/ACK failure is not an auth
    // failure. Keeping this outside the accept timer also avoids two competing
    // timers hiding the typed authentication-timeout outcome.
    let datagram_binding = match &privacy {
        PrivacyMode::Quic(_, binding) => binding.clone(),
        _ => None,
    };
    let mut datagram_keys = if datagram_binding.is_some() {
        let mut material = zeroize::Zeroizing::new([0; 64]);
        inner.get_ref().1.export_keying_material(
            &mut *material,
            secure_channel::quic_datagram::EXPORTER,
            None,
        )?;
        Some(secure_channel::quic_datagram::Keys::new(material, false))
    } else {
        None
    };
    let shaping_owner = if let Some(exporter) = research_export {
        use aegis_core::traffic_privacy::research_export::ExportWork;
        let work = match privacy {
            PrivacyMode::Relay(Some(s), _) if s.adaptive_channel.is_some() => {
                ExportWork::PrivacyAgainstStatisticalInference
            }
            PrivacyMode::Relay(Some(s), _) if s.liu_channel.is_some() => {
                ExportWork::RateDistortionForEncryptedTraffic
            }
            PrivacyMode::Relay(Some(s), _) if s.cover_stream.is_some() => {
                ExportWork::MinimumEntropyCoupling
            }
            _ => {
                return Err(
                    aegis_core::traffic_privacy::research_export::ExportError::Config.into(),
                )
            }
        };
        aegis_core::carrier_runtime::ShapingCleanupOwner::with_privacy_export(
            exporter.session(work)?,
        )
    } else {
        aegis_core::carrier_runtime::ShapingCleanupOwner::new()
    };
    let forwarding = async {
        let established = tokio::time::timeout_at(deadline, async {
            establishment_deadline(deadline)?;
            // Negotiation belongs inside the same establishment deadline and
            // live revocation select as Open/ACK. Opaque native carriers retain
            // their existing explicitly configured framing without a hello.
            let (mut inner, liu_context) = match privacy {
                PrivacyMode::Opaque(settings) | PrivacyMode::Quic(settings, _) => (
                    aegis_core::carrier_runtime::shape_authenticated_owned(
                        inner,
                        settings,
                        Some(&shaping_owner),
                    )?,
                    None,
                ),
                PrivacyMode::Relay(settings, training) => {
                    secure_channel::relay_shaping::server_bound_with_training_owned(
                        inner,
                        settings,
                        origin,
                        deadline,
                        training,
                        Some(&shaping_owner),
                    )
                    .await?
                }
            };
            establishment_deadline(deadline)?;
            let open = match secure_channel::policy_ack::read_request(&mut inner).await? {
                secure_channel::policy_ack::ChannelRequest::Open(open) => open,
                secure_channel::policy_ack::ChannelRequest::PolicyAck(request) => {
                    establishment_deadline(deadline)?;
                    if request.refreshes() && liu_context.is_some() {
                        // The Liu channel half-closes after one request.
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "Liu channel cannot keep a PolicyAck refresh stream",
                        ));
                    }
                    if let Some(context) = &liu_context {
                        context.check_policy_ack()?;
                        if inner.read(&mut [0; 1]).await? != 0 {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "Liu PolicyAck has trailing request data",
                            ));
                        }
                    }
                    establishment_deadline(deadline)?;
                    authorization.catch_up_watcher().await;
                    let ack = authorization.policy_ack(&request.nonce)?;
                    establishment_deadline(deadline)?;
                    if request.requests_floor() {
                        crate::kx_floor::respond(&mut inner, &server, &request.nonce).await?;
                        establishment_deadline(deadline)?;
                        return Ok(None);
                    }
                    if request.requests_fleet() {
                        let bytes = crate::own_fleet::document(server.fleet_document())?;
                        aegis_core::own_fleet::wire::write(&mut inner, &bytes).await?;
                        inner.shutdown().await?;
                        establishment_deadline(deadline)?;
                        return Ok(None);
                    }
                    secure_channel::policy_ack::write_ack(&mut inner, &ack).await?;
                    if request.refreshes() {
                        return Ok(Some(Established::PolicyRefresh(inner)));
                    }
                    inner.shutdown().await?;
                    establishment_deadline(deadline)?;
                    return Ok(None);
                }
            };
            if open.version == 2 && datagram_binding.is_none() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "udp_quic_datagram_not_negotiated",
                ));
            }
            if let Some(context) = &liu_context {
                context.check_open(&open)?;
            }
            establishment_deadline(deadline)?;
            let capture_probe = match open.transport {
                secure_channel::Transport::Tcp => {
                    auto_capture_probe::tcp_target(&open.host, open.port)
                }
                secure_channel::Transport::Udp => {
                    auto_capture_probe::udp_target(&open.host, open.port)
                }
            };
            if capture_probe && open.version == 2 {
                return super::secure_quic_udp::capture(
                    inner,
                    datagram_binding.clone().unwrap(),
                    datagram_keys.take().unwrap(),
                    deadline,
                )
                .await
                .map(|_| None);
            }
            if capture_probe {
                // This exact numeric tuple is reserved for the installed
                // client's native capture witness. It is admitted only after
                // inner TLS device authorization, never sent to DNS or a
                // target socket, and uses the ordinary Open ACK and carrier.
                let proof_deadline = deadline
                    .min(origin + std::time::Duration::from_secs(auto_capture_probe::MAX_SECONDS));
                tokio::time::timeout_at(proof_deadline, async {
                    inner.write_u8(0).await?;
                    inner.flush().await?;
                    match open.transport {
                        secure_channel::Transport::Tcp => {
                            let mut challenge = [0u8; auto_capture_probe::CHALLENGE_BYTES];
                            inner.read_exact(&mut challenge).await?;
                            inner.write_all(&challenge).await?;
                            inner.flush().await?;
                        }
                        secure_channel::Transport::Udp => {
                            // The ordinary datagram carrier uses a u16 length
                            // prefix. Validate it before allocating or reading
                            // any attacker-sized payload for this fixed proof.
                            let length = inner.read_u16().await? as usize;
                            if length != auto_capture_probe::CHALLENGE_BYTES {
                                return Err(std::io::Error::from(std::io::ErrorKind::InvalidData));
                            }
                            let mut challenge = [0u8; auto_capture_probe::CHALLENGE_BYTES];
                            inner.read_exact(&mut challenge).await?;
                            secure_channel::datagram::write(&mut inner, &challenge).await?;
                        }
                    }
                    inner.shutdown().await
                })
                .await??;
                return Ok(None);
            }
            let connected = match open.transport {
                secure_channel::Transport::Tcp => {
                    crate::target_policy::connect_tcp_target_with_logging(
                        &open.host,
                        open.port,
                        policy,
                        operational_log,
                    )
                    .await
                    .map(Remote::Tcp)
                }
                secure_channel::Transport::Udp => {
                    super::secure_udp::connect(&open.host, open.port, policy, operational_log)
                        .await
                        .map(Remote::Udp)
                }
            };
            establishment_deadline(deadline)?;
            let remote = match connected {
                Ok(remote) => remote,
                Err(error) => {
                    inner.write_u8(1).await?;
                    inner.flush().await?;
                    // Preserve the failure ACK when this request finishes:
                    // dropping an open H2 send stream resets queued bytes.
                    inner.shutdown().await?;
                    return Ok(Some(Established::Refused(error)));
                }
            };
            tracing::debug!(
                event_code = "secure_target_connected",
                ms = origin.elapsed().as_millis() as u64,
                "secure target connected"
            );
            establishment_deadline(deadline)?;
            inner.write_u8(0).await?;
            inner.flush().await?;
            establishment_deadline(deadline)?;
            std::io::Result::Ok(Some(Established::Forward(inner, remote, open.version == 2)))
        })
        .await
        .context("authenticated secure channel establishment timed out")??;
        let (mut inner, mut remote, unreliable) = match established {
            None => return Ok(()),
            Some(Established::PolicyRefresh(mut inner)) => {
                // A live refresh stream carries a request at least every
                // REFRESH_REQUEST_TIMEOUT (shorter than QUIET) or ends.
                serve_policy_refresh(&mut session_permit.touching(&mut inner), &authorization)
                    .await?;
                return Ok(());
            }
            Some(Established::Refused(error)) => {
                return Err(anyhow::Error::from(error).context(super::target_refusal::TargetRefused))
            }
            Some(Established::Forward(inner, remote, unreliable)) => (inner, remote, unreliable),
        };
        match &mut remote {
            Remote::Tcp(remote) => {
                // Its traffic keeps this session from being displaced.
                let mut inner = session_permit.touching(&mut inner);
                secure_channel::copy_with_idle_timeout(&mut inner, remote, server.idle_timeout())
                    .await?;
            }
            Remote::Udp(remote) => {
                if unreliable {
                    return super::secure_quic_udp::forward(
                        inner,
                        datagram_binding.unwrap(),
                        datagram_keys.take().unwrap(),
                        remote,
                        server.udp_idle_timeout(),
                        &session_permit,
                    )
                    .await
                    .map_err(Into::into);
                }
                super::secure_udp::copy(
                    &mut session_permit.touching(&mut inner),
                    remote,
                    server.udp_idle_timeout(),
                )
                .await?;
                // A clean datagram input EOF still requires the authenticated
                // output terminator and TLS close_notify before dropping it.
                inner.shutdown().await?;
            }
        }
        anyhow::Ok(())
    };
    // select owns and drops the losing forwarding future before cleanup. The
    // existing permit remains live while the same shaping JoinHandle is joined.
    let result = tokio::select! {
        biased;
        error = crate::own_server_routes::expired(route_lease.as_ref()) => Err(error.into()),
        error = authorization.revoked() => Err(error.into()),
        // Its device, at its quota, took this slot: the session had carried
        // no traffic for longest. It ends with the idle timeout's error, as
        // an idle session does.
        error = session_permit.displaced() => {
            tracing::debug!(event_code = "secure_session_displaced", "secure session displaced by its device");
            Err(error.into())
        }
        result = forwarding => result,
    };
    let cleanup = shaping_owner
        .cancel_and_join_until(tokio::time::Instant::now() + std::time::Duration::from_millis(500))
        .await;
    match cleanup {
        Ok(observed) => {
            if result.is_ok() {
                if let Some(kind) = observed.worker_error {
                    return Err(
                        std::io::Error::new(kind, "shaping worker ended with a failure").into(),
                    );
                }
            }
            result
        }
        Err(_) => {
            let observed = shaping_owner.observation();
            tracing::warn!(
                registered = observed.registered,
                joined = observed.joined,
                panicked = observed.panicked,
                "shaping cleanup terminal unconfirmed"
            );
            match result {
                Err(error) => Err(error.context("shaping cleanup terminal unconfirmed")),
                Ok(()) => Err(anyhow::anyhow!("shaping cleanup terminal unconfirmed")),
            }
        }
    }
}

/// The group's concealed path ended this connection (not a claim or a
/// neighbor exchange).
fn group_concealed(error: &std::io::Error) -> bool {
    matches!(
        error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<secure_channel::GroupConnection>()),
        Some(secure_channel::GroupConnection::Concealed)
    )
}
