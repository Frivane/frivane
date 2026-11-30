//! Explicit owned WebRTC ingress; signaling is verified TLS RPC, not HTTPS.
use aegis_core::{
    carrier_runtime::{shape_authenticated, PrivacySettings},
    secure_channel,
};
#[cfg(feature = "sfu-media-vp8")]
use aegis_webrtc::{
    runtime_settings::PolicySettings, sfu_livekit::SfuLiveKitClient, sfu_peer::SfuPath, Operation,
    Role, Signaling, SignalingReply, SignalingRequest,
};
use aegis_webrtc::{
    runtime_settings::RuntimeSettings, AdmissionKey, Cancellation, TlsSignalingClient,
};
use serde::Deserialize;
#[cfg(feature = "sfu-media-vp8")]
use sha2::{Digest, Sha256};
#[cfg(feature = "sfu-media-vp8")]
use std::net::IpAddr;
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::AsyncReadExt,
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    task::JoinSet,
};

#[derive(Clone, Debug, clap::Args)]
pub struct Args {
    #[arg(long)]
    pub config: PathBuf,
    /// The explicit installed media owner; both paths are required together.
    #[cfg(feature = "sfu-media-vp8")]
    #[arg(long, requires = "managed_config")]
    pub device_online_bundle: Option<PathBuf>,
    #[cfg(feature = "sfu-media-vp8")]
    #[arg(long, requires = "device_online_bundle")]
    pub managed_config: Option<PathBuf>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    listen: SocketAddr,
    // Required existing install-local credentials; never an enrollment key.
    local_socks_auth_file: Option<PathBuf>,
    #[serde(skip)]
    local_auth: Option<crate::socks5::SocksAuthCfg>,
    signaling_addr: SocketAddr,
    signaling_name: String,
    signaling_ca: PathBuf,
    signaling_key_file: PathBuf,
    inner_tls: secure_channel::ClientSettings,
    runtime: RuntimeSettings,
    privacy: Option<PrivacySettings>,
    idle_timeout_ms: u64,
    max_sessions: usize,
    #[cfg(feature = "sfu-media-vp8")]
    sfu: Option<SfuClientSettings>,
    /// Never parsed from the operator TOML; only the authenticated public
    /// bundle may populate the selected identity before any media dial.
    #[cfg(feature = "sfu-media-vp8")]
    #[serde(skip)]
    browser_profile_id: Option<String>,
    /// Immutable CA snapshot authenticated against the installed declaration.
    #[cfg(feature = "sfu-media-vp8")]
    #[serde(skip)]
    signed_sfu_ca_pem: Option<Vec<u8>>,
}

#[cfg(feature = "sfu-media-vp8")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SfuClientSettings {
    addr: SocketAddr,
    tls_name: String,
    ca: PathBuf,
    allowed_sfu_ips: Vec<IpAddr>,
}

#[cfg(feature = "sfu-media-vp8")]
struct InstalledSfuOwner {
    browser_profile_id: String,
    media: aegis_core::carrier_program::SfuDeclaration,
    identity: PathBuf,
    inner_tls: secure_channel::ClientSettings,
}

#[cfg(feature = "sfu-media-vp8")]
struct InstalledSfuTrust {
    broker_ca_pem: Vec<u8>,
    media_ca_pem: Vec<u8>,
}

#[cfg(feature = "sfu-media-vp8")]
fn admit_installed_sfu_owner(
    bundle: &Path,
    managed_config: &Path,
) -> anyhow::Result<InstalledSfuOwner> {
    anyhow::ensure!(
        cfg!(target_os = "linux") && bundle.is_absolute() && managed_config.is_absolute(),
        "installed signed SFU owner requires absolute Linux paths"
    );
    // Parse and verify the public media declaration before the only parser
    // that may defer the ordinary route check. No listener or network exists.
    let (_public, initial_digest, _) =
        aegis_client::device_bundle_profile::load_snapshot_sfu_capability(bundle)?;
    let settings = crate::config::load_config_sfu_capability(managed_config)?;
    let (online, identity) =
        aegis_client::device_bundle_profile::online::OnlineProfile::for_runtime_sfu_capability(
            bundle, &settings,
        )?;
    let (public, digest, _) =
        aegis_client::device_bundle_profile::load_snapshot_sfu_capability(bundle)?;
    anyhow::ensure!(
        initial_digest == digest && online.digest() == digest,
        "installed SFU public bundle changed"
    );
    let browser_profile_id = public
        .browser_profile_id
        .ok_or_else(|| anyhow::anyhow!("installed SFU requires signed browser identity"))?;
    let media = public
        .sfu_media
        .ok_or_else(|| anyhow::anyhow!("installed SFU declaration missing"))?;
    let inner_tls = settings
        .relay
        .inner_tls
        .ok_or_else(|| anyhow::anyhow!("installed SFU device identity missing"))?;
    Ok(InstalledSfuOwner {
        browser_profile_id,
        media,
        identity,
        inner_tls,
    })
}

#[cfg(feature = "sfu-media-vp8")]
fn bind_installed_sfu_config(
    cfg: &Config,
    owner: &InstalledSfuOwner,
) -> anyhow::Result<InstalledSfuTrust> {
    let sfu = cfg
        .sfu
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("installed SFU configuration missing media"))?;
    anyhow::ensure!(
        cfg.browser_profile_id.as_deref() == Some(owner.browser_profile_id.as_str())
            && cfg.signaling_addr == owner.media.broker
            && cfg.signaling_name == owner.media.broker_tls_name
            && sfu.addr == owner.media.media
            && sfu.tls_name == owner.media.media_tls_name
            && sfu.allowed_sfu_ips == owner.media.allowed_media_ips
            && cfg.inner_tls.cert == owner.inner_tls.cert
            && cfg.inner_tls.key == owner.inner_tls.key
            && cfg.inner_tls.server_ca == owner.inner_tls.server_ca
            && cfg.inner_tls.server_name == owner.inner_tls.server_name,
        "installed SFU configuration differs from signed profile"
    );
    anyhow::ensure!(
        cfg.signaling_key_file == owner.identity.join("sfu-broker.key")
            && cfg.signaling_ca == owner.identity.join("sfu-broker-ca.pem")
            && sfu.ca == owner.identity.join("sfu-media-ca.pem"),
        "installed SFU private sidecars differ from protected identity"
    );
    let broker_ca_pem = private_read(&cfg.signaling_ca, 256 * 1024)?.to_vec();
    let media_ca_pem = private_read(&sfu.ca, 256 * 1024)?.to_vec();
    anyhow::ensure!(
        hex::encode(Sha256::digest(&broker_ca_pem)) == owner.media.broker_ca_sha256
            && hex::encode(Sha256::digest(&media_ca_pem)) == owner.media.media_ca_sha256,
        "installed SFU trust anchor differs from signed digest"
    );
    // Parse both exact signed snapshots now; sessions never reopen either
    // pathname after the signed media owner has been admitted.
    secure_channel::trust_roots_from_pem(&broker_ca_pem)?;
    secure_channel::trust_roots_from_pem(&media_ca_pem)?;
    Ok(InstalledSfuTrust {
        broker_ca_pem,
        media_ca_pem,
    })
}

#[cfg(feature = "sfu-media-vp8")]
fn valid_sfu_wss_endpoint(sfu: &SfuClientSettings) -> bool {
    // The TLS signaling endpoint and nominated ICE peer have separate trust
    // gates. A signed media grant is still required before either is used.
    sfu.addr.port() != 0 && !sfu.addr.ip().is_unspecified() && !sfu.addr.ip().is_multicast()
}

#[cfg(feature = "sfu-media-vp8")]
fn fixed_sfu_refusal_phase(phase: &str) -> &'static str {
    match phase {
        "socks_auth" => "socks_auth",
        "socks_target" => "socks_target",
        "broker_begin" => "broker_begin",
        "broker_take" => "broker_take",
        "sfu_signal" => "sfu_signal",
        "media_negotiation" => "media_negotiation",
        "device_tls" => "device_tls",
        "target_open" => "target_open",
        "active_data" => "active_data",
        "media_close" => "media_close",
        _ => "unknown",
    }
}

#[cfg(feature = "sfu-media-vp8")]
fn report_sfu_refusal(phase: &str) {
    // The CLI dispatches WebRTC before its ordinary tracing subscriber is
    // installed. Print only a fixed stage token, never an error, path, peer,
    // certificate, broker reply, media frame, or bearer value.
    let stage = fixed_sfu_refusal_phase(phase);
    eprintln!("sfu_attempt_refused phase={stage}");
    tracing::warn!(phase = stage, "sfu_attempt_refused");
}

#[cfg(test)]
#[path = "webrtc_local_auth_tests.rs"]
mod local_auth_tests;
fn private_read(path: &Path, max: usize) -> std::io::Result<zeroize::Zeroizing<Vec<u8>>> {
    aegis_core::secret_file::trusted_read_parent(path)?;
    aegis_core::secret_file::read(path, max as u64)
}
fn load(path: &Path) -> anyhow::Result<(Config, AdmissionKey, tokio_rustls::TlsConnector)> {
    load_with_profile(path, None)
}

fn load_with_profile(
    path: &Path,
    selected_id: Option<&str>,
) -> anyhow::Result<(Config, AdmissionKey, tokio_rustls::TlsConnector)> {
    anyhow::ensure!(
        cfg!(any(unix, windows)),
        "WebRTC private custody is unsupported on this platform"
    );
    anyhow::ensure!(path.is_absolute(), "WebRTC config must be absolute");
    #[cfg(feature = "sfu-media-vp8")]
    require_signed_sfu_outer_backend(selected_id)?;
    aegis_core::secret_file::trusted_read_parent(path)?;
    let raw = aegis_core::secret_file::read_config(path, 16384)?;
    let mut cfg: Config = toml::from_str(std::str::from_utf8(&raw)?)
        .map_err(|_| anyhow::anyhow!("WebRTC config rejected"))?;
    cfg.runtime.reject_unqualified_simulcast()?;
    #[cfg(feature = "sfu-media-vp8")]
    {
        cfg.browser_profile_id = selected_id.map(str::to_owned);
        cfg.signed_sfu_ca_pem = None;
    }
    #[cfg(not(feature = "sfu-media-vp8"))]
    let _ = selected_id;
    anyhow::ensure!(
        cfg.listen.ip().is_loopback()
            && cfg.signaling_addr.port() != 0
            && !cfg.signaling_addr.ip().is_unspecified()
            && !cfg.signaling_addr.ip().is_multicast()
            && cfg.signaling_ca.is_absolute()
            && cfg.signaling_key_file.is_absolute()
            && cfg.inner_tls.cert.is_absolute()
            && cfg.inner_tls.key.is_absolute()
            && cfg.inner_tls.server_ca.is_absolute()
            && cfg.signaling_key_file != cfg.inner_tls.key
            && cfg.runtime.bind.port() == 0
            && (1..=64).contains(&cfg.max_sessions)
            && (1..=300_000).contains(&cfg.idle_timeout_ms),
        "WebRTC native admission limits rejected"
    );
    if let Some(privacy) = &cfg.privacy {
        privacy.validate_opaque()?;
    }
    let auth_path = cfg
        .local_socks_auth_file
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("local SOCKS credential required"))?;
    anyhow::ensure!(
        auth_path != cfg.inner_tls.key.as_path() && auth_path != cfg.signaling_key_file.as_path(),
        "local SOCKS credential must be separate"
    );
    let auth = aegis_core::local_socks_auth::LocalSocksAuth::load(auth_path)?;
    cfg.local_auth = Some(crate::socks5::SocksAuthCfg::from_local(&auth));
    #[cfg(feature = "sfu-media-vp8")]
    if let Some(sfu) = cfg.sfu.as_ref() {
        // Standalone configs use catalog zero. An installed owner supplies
        // its signed selection only after public/pin admission; both paths
        // refuse an unqualified capture before broker or SFU TLS connections.
        aegis_webrtc::admit_d6_profile_selection(cfg.browser_profile_id.as_deref())?;
        anyhow::ensure!(
            matches!(&cfg.runtime.ice, PolicySettings::SfuMedia)
                && (1..=30_000).contains(&cfg.runtime.connect_timeout_ms)
                && (1..=30_000).contains(&cfg.runtime.stall_timeout_ms)
                && cfg.runtime.max_lifetime_ms == 300_000
                && valid_sfu_wss_endpoint(sfu)
                && sfu.ca.is_absolute()
                && sfu.ca != cfg.inner_tls.key
                && sfu.ca != cfg.signaling_key_file
                && sfu.tls_name.len() <= 253,
            "SFU media settings rejected"
        );
        SfuPath {
            bind: cfg.runtime.bind,
            allowed_sfu_ips: sfu.allowed_sfu_ips.clone(),
        }
        .validate()?;
        let _ = rustls::pki_types::ServerName::try_from(sfu.tls_name.clone())
            .map_err(|_| anyhow::anyhow!("SFU TLS name rejected"))?;
        if selected_id.is_none() {
            let _ = secure_channel::load_trust_roots(&sfu.ca)?;
        }
    } else {
        let _ = cfg.runtime.load_with(private_read)?;
    }
    #[cfg(not(feature = "sfu-media-vp8"))]
    let _ = cfg.runtime.load_with(private_read)?;
    let raw = private_read(&cfg.signaling_key_file, 65)?;
    let text =
        std::str::from_utf8(&raw).map_err(|_| anyhow::anyhow!("signaling credential rejected"))?;
    let key = AdmissionKey::from_hex(text.strip_suffix('\n').unwrap_or(text))?;
    let name = rustls::pki_types::ServerName::try_from(cfg.signaling_name.clone())
        .map_err(|_| anyhow::anyhow!("signaling authority rejected"))?;
    let _ = name;
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_root_certificates(if selected_id.is_some() {
        // The explicit installed owner replaces this inert connector with
        // the signed held snapshot before any local listener or network dial.
        rustls::RootCertStore::empty()
    } else {
        secure_channel::load_trust_roots(&cfg.signaling_ca)?
    })
    .with_no_client_auth();
    tls.resumption = rustls::client::Resumption::disabled();
    tls.enable_early_data = false;
    tls.key_log = Arc::new(rustls::NoKeyLog);
    Ok((cfg, key, tokio_rustls::TlsConnector::from(Arc::new(tls))))
}

#[cfg(feature = "sfu-media-vp8")]
fn require_signed_sfu_outer_backend(selected_id: Option<&str>) -> anyhow::Result<()> {
    if selected_id.is_some() {
        anyhow::ensure!(
            cfg!(feature = "chrome-like-tls"),
            "installed signed SFU requires Chrome outer TLS"
        );
        aegis_webrtc::admit_d6_profile_selection(selected_id)?;
    }
    Ok(())
}

#[cfg(all(feature = "sfu-media-vp8", feature = "chrome-like-tls"))]
fn prepare_sfu_chrome_connector(
    roots: rustls::RootCertStore,
    selected_id: Option<&str>,
) -> anyhow::Result<aegis_client::chrome_outer_tls::ChromeOuterConnector> {
    aegis_webrtc::admit_d6_profile_selection(selected_id)?;
    aegis_client::chrome_outer_tls::ChromeOuterConnector::new_for_profile_selection(
        roots,
        &[b"http/1.1".to_vec()],
        None,
        selected_id,
    )
}

async fn session(
    mut local: TcpStream,
    cfg: Arc<Config>,
    key: AdmissionKey,
    identity: secure_channel::Client,
    connector: tokio_rustls::TlsConnector,
    cancel: Cancellation,
) -> anyhow::Result<()> {
    #[cfg(feature = "sfu-media-vp8")]
    if cfg.sfu.is_some() {
        return session_sfu(local, cfg, key, identity, connector).await;
    }
    let mut locally_authenticated = false;
    let established = tokio::time::timeout(
        Duration::from_millis(cfg.runtime.connect_timeout_ms),
        async {
            let auth = cfg
                .local_auth
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("local SOCKS credential required"))?;
            crate::socks5::handshake(&mut local, Some(auth)).await?;
            locally_authenticated = true;
            let target = match crate::socks5::read_client_request(&mut local).await? {
                crate::socks5::ClientRequest::Connect(target) => target,
                crate::socks5::ClientRequest::UdpAssociate(_) => {
                    crate::socks5::send_command_not_supported(&mut local).await?;
                    return anyhow::Ok(None);
                }
            };
            // Trust verification completes before transmitting broker admission.
            let tcp = crate::relay::connect_carrier_tcp(cfg.signaling_addr).await?;
            let name = rustls::pki_types::ServerName::try_from(cfg.signaling_name.clone())?;
            let tls = connector.connect(name, tcp).await?;
            let signaling = Arc::new(TlsSignalingClient::new(tls));
            let stream =
                aegis_webrtc::connect(cfg.runtime.load_with(private_read)?, signaling, key, cancel)
                    .await?;
            // A DTLS/DataChannel connection is not device authorization.
            let inner = identity.connect(stream).await?;
            let mut inner = shape_authenticated(inner, cfg.privacy.as_ref())?;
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
            Ok(Some(inner))
        },
    )
    .await
    .unwrap_or_else(|_| Err(anyhow::anyhow!("WebRTC establishment deadline exceeded")));
    let mut inner = match established {
        Ok(Some(inner)) => inner,
        Ok(None) => return Ok(()),
        Err(error) => {
            // RFC1929/method failures close directly, before target work.
            if !locally_authenticated {
                return Err(error);
            }
            let _ = tokio::time::timeout(
                Duration::from_secs(1),
                crate::socks5::send_general_failure(&mut local),
            )
            .await;
            return Err(error);
        }
    };
    secure_channel::copy_with_idle_timeout(
        &mut local,
        &mut inner,
        Duration::from_millis(cfg.idle_timeout_ms),
    )
    .await?;
    Ok(())
}

#[cfg(feature = "sfu-media-vp8")]
async fn session_sfu(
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
            let mut tls = connector.connect(name, tcp).await?;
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
            let verified = media_connector.connect(name, tcp).await?;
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
pub async fn run(args: &Args) -> anyhow::Result<()> {
    let interrupt = aegis_core::carrier_runtime::shutdown_signal()?;
    #[cfg(feature = "sfu-media-vp8")]
    let owner = match (
        args.device_online_bundle.as_deref(),
        args.managed_config.as_deref(),
    ) {
        (Some(bundle), Some(managed)) => Some(admit_installed_sfu_owner(bundle, managed)?),
        (None, None) => None,
        _ => anyhow::bail!("installed SFU owner requires both signed bundle and managed config"),
    };
    #[cfg(feature = "sfu-media-vp8")]
    let (cfg, key, connector) = if let Some(owner) = owner.as_ref() {
        let (mut cfg, key, _) = load_with_profile(&args.config, Some(&owner.browser_profile_id))?;
        let trust = bind_installed_sfu_config(&cfg, owner)?;
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(secure_channel::trust_roots_from_pem(&trust.broker_ca_pem)?)
        .with_no_client_auth();
        tls.resumption = rustls::client::Resumption::disabled();
        tls.enable_early_data = false;
        tls.key_log = Arc::new(rustls::NoKeyLog);
        cfg.signed_sfu_ca_pem = Some(trust.media_ca_pem);
        (cfg, key, tokio_rustls::TlsConnector::from(Arc::new(tls)))
    } else {
        load(&args.config)?
    };
    #[cfg(not(feature = "sfu-media-vp8"))]
    let (cfg, key, connector) = load(&args.config)?;
    let identity = secure_channel::Client::load(&cfg.inner_tls)?;
    let listener = TcpListener::bind(cfg.listen).await?;
    let slots = Arc::new(Semaphore::new(cfg.max_sessions));
    let cfg = Arc::new(cfg);
    let cancel = Cancellation::default();
    let mut tasks = JoinSet::new();
    tokio::pin!(interrupt);
    loop {
        tokio::select! {
            result=&mut interrupt=>{result?;break;},
            result=tasks.join_next(),if !tasks.is_empty()=>{
                if let Some(Err(error))=result {if error.is_panic(){return Err(anyhow::anyhow!("WebRTC worker panicked"));}}
            },
            result=listener.accept()=>{
                let (stream,_)=result?;
                let Ok(permit)=slots.clone().try_acquire_owned() else {drop(stream);continue;};
                let cfg=cfg.clone();let key=key.clone();let identity=identity.clone();
                let connector=connector.clone();let stop=cancel.clone();
                tasks.spawn(async move {let _permit=permit;session(stream,cfg,key,identity,connector,stop).await});
            }
        }
    }
    cancel.cancel();
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}
