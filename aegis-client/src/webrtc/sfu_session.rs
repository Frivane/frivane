//! Сессия SFU с брокерной и внутренней аутентификацией устройства.
#[cfg(feature = "chrome-like-tls")]
use super::prepare_sfu_chrome_connector;
use super::{report_sfu_refusal, require_signed_sfu_outer_backend, Config};
use aegis_core::{carrier_runtime::shape_authenticated, secure_channel};
use aegis_webrtc::{
    sfu_livekit::SfuLiveKitClient, sfu_peer::SfuPath, AdmissionKey, Operation, Role, Signaling,
    SignalingReply, SignalingRequest, TlsSignalingClient,
};
use std::{sync::Arc, time::Duration};
use tokio::{io::AsyncReadExt, net::TcpStream};

pub(super) async fn session_sfu(
    mut local: TcpStream,
    cfg: Arc<Config>,
    key: AdmissionKey,
    identity: secure_channel::Client,
    connector: tokio_rustls::TlsConnector,
) -> anyhow::Result<()> {
    let mut locally_authenticated = false;
    // Fixed stage tokens only. User target, peer, credential, broker reply,
    // SDP and bearer content must never enter a negative-run receipt.
    let mut phase = "socks_auth";
    let established = tokio::time::timeout(
        Duration::from_millis(cfg.runtime.connect_timeout_ms),
        async {
            let auth = cfg
                .local_auth
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("local SOCKS credential required"))?;
            crate::socks5::handshake(&mut local, Some(auth)).await?;
            locally_authenticated = true;
            phase = "socks_target";
            let target = match crate::socks5::read_client_request(&mut local).await? {
                crate::socks5::ClientRequest::Connect(target) => target,
                crate::socks5::ClientRequest::UdpAssociate(_) => {
                    crate::socks5::send_command_not_supported(&mut local).await?;
                    return anyhow::Ok(None);
                }
            };
            let sfu = cfg
                .sfu
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("SFU unavailable"))?;
            // Recheck the selected capture before constructing or polling
            // the broker TCP dial, including the installed signed owner.
            let tcp =
                aegis_webrtc::with_admitted_d6_profile(cfg.browser_profile_id.as_deref(), || {
                    crate::relay::connect_carrier_tcp(cfg.signaling_addr)
                })?
                .await?;
            let name = rustls::pki_types::ServerName::try_from(cfg.signaling_name.clone())?;
            let mut tls = connector
                .connect(name, tcp)
                .await
                .map_err(aegis_core::unproven_alert::handshake_failed)?;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            phase = "broker_device_auth_v2";
            aegis_webrtc::begin_media_device_v2(&mut tls, key.clone(), deadline).await?;
            let tls = tokio::time::timeout_at(deadline, identity.connect(tls))
                .await
                .map_err(|_| anyhow::anyhow!("SFU broker device authentication deadline"))??;
            let signaling = TlsSignalingClient::new(tls);
            phase = "broker_begin";
            let SignalingReply::MediaSubmitted(session) = signaling
                .exchange(
                    SignalingRequest::new(Role::Client, key.clone(), Operation::MediaBegin),
                    deadline,
                )
                .await?
            else {
                anyhow::bail!("SFU broker media begin rejected");
            };
            phase = "broker_take";
            let grant = loop {
                if tokio::time::Instant::now() >= deadline {
                    anyhow::bail!("SFU broker media claim expired");
                }
                match signaling
                    .exchange(
                        SignalingRequest::new(
                            Role::Client,
                            key.clone(),
                            Operation::MediaTake {
                                session,
                                claim: None,
                            },
                        ),
                        deadline,
                    )
                    .await
                {
                    Ok(SignalingReply::MediaGrant(grant)) => break grant,
                    Err(aegis_webrtc::Error::Session) => {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    _ => anyhow::bail!("SFU broker media grant rejected"),
                }
            };
            let (descriptor, token) = grant.into_client()?;
            phase = "sfu_signal";
            // Resolve the signed media identity and held trust snapshot before
            // constructing or polling the SFU TCP dial. A future selected ID
            // must never inherit catalog slot zero's ClientHello.
            require_signed_sfu_outer_backend(cfg.browser_profile_id.as_deref())?;
            let media_roots = if let Some(bytes) = cfg.signed_sfu_ca_pem.as_deref() {
                secure_channel::trust_roots_from_pem(bytes)?
            } else {
                secure_channel::load_trust_roots(&sfu.ca)?
            };
            #[cfg(feature = "chrome-like-tls")]
            let media_connector =
                prepare_sfu_chrome_connector(media_roots, cfg.browser_profile_id.as_deref())?;
            #[cfg(not(feature = "chrome-like-tls"))]
            let media_connector = {
                let mut tls_config = rustls::ClientConfig::builder_with_provider(Arc::new(
                    rustls::crypto::ring::default_provider(),
                ))
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_root_certificates(media_roots)
                .with_no_client_auth();
                tls_config.resumption = rustls::client::Resumption::disabled();
                tls_config.enable_early_data = false;
                tls_config.key_log = Arc::new(rustls::NoKeyLog);
                tokio_rustls::TlsConnector::from(Arc::new(tls_config))
            };
            let name = rustls::pki_types::ServerName::try_from(sfu.tls_name.clone())?;
            let tcp =
                aegis_webrtc::with_admitted_d6_profile(cfg.browser_profile_id.as_deref(), || {
                    crate::relay::connect_carrier_tcp(sfu.addr)
                })?
                .await?;
            let verified = media_connector
                .connect(name, tcp)
                .await
                .map_err(aegis_core::unproven_alert::handshake_failed)?;
            let host = if sfu.addr.port() == 443 {
                sfu.tls_name.clone()
            } else {
                format!("{}:{}", sfu.tls_name, sfu.addr.port())
            };
            let media = SfuLiveKitClient::connect_verified_with_profile(
                verified,
                &host,
                token,
                descriptor,
                SfuPath {
                    bind: cfg.runtime.bind,
                    allowed_sfu_ips: sfu.allowed_sfu_ips.clone(),
                },
                cfg.browser_profile_id.as_deref(),
            )
            .await?;
            phase = "media_negotiation";
            let (carrier, worker) = media.into_inner_tls_carrier().await?;
            Ok(Some((target, carrier, worker)))
        },
    )
    .await
    .unwrap_or_else(|_| Err(anyhow::anyhow!("SFU establishment deadline exceeded")));
    let (target, carrier, mut worker) = match established {
        Ok(Some(ready)) => ready,
        Ok(None) => return Ok(()),
        Err(error) => {
            report_sfu_refusal(phase);
            if locally_authenticated {
                let _ = tokio::time::timeout(
                    Duration::from_secs(1),
                    crate::socks5::send_general_failure(&mut local),
                )
                .await;
            }
            return Err(error);
        }
    };
    let _worker_owner = super::task_owner::AbortOnDrop::new(&worker);
    let result = async {
        // LiveKit room/track and media key are not target authorization.
        phase = "device_tls";
        let inner = identity.connect(carrier).await?;
        let mut inner = shape_authenticated(inner, cfg.privacy.as_ref())?;
        phase = "target_open";
        secure_channel::write_open(
            &mut inner,
            &secure_channel::OpenRequest {
                version: 1,
                host: target.host,
                port: target.port,
                transport: secure_channel::Transport::Tcp,
            },
        )
        .await?;
        crate::relay::target_refusal::admit_open("device", inner.read_u8().await?)?;
        crate::socks5::send_success(&mut local, "0.0.0.0:0".parse()?).await?;
        phase = "active_data";
        secure_channel::copy_with_idle_timeout(
            &mut local,
            &mut inner,
            Duration::from_millis(cfg.idle_timeout_ms),
        )
        .await?;
        anyhow::Ok(())
    }
    .await;
    if result.is_err() {
        report_sfu_refusal(phase);
        worker.abort();
        let _ = tokio::time::timeout(Duration::from_secs(2), &mut worker).await;
        return result;
    }
    match tokio::time::timeout(Duration::from_secs(2), &mut worker).await {
        Ok(Ok(Ok(()))) => result,
        _ => {
            report_sfu_refusal("media_close");
            worker.abort();
            Err(anyhow::anyhow!("SFU media close unconfirmed"))
        }
    }
}
