//! Shared outer TLS configuration for the binary relay and a future provider.
//! Preparing a connector is neither a network dial nor authenticated PolicyAck.
use aegis_core::{
    h2_stream::H2Stream,
    https_bridge::{Credential, Purpose, KEY_HEADER},
    secure_channel::{self, grpc_io::GrpcIo},
    RelaySettings, RelayTlsBackend,
};
use anyhow::{ensure, Context};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

#[cfg(test)]
#[path = "enrollment_carrier_route_tests.rs"]
mod enrollment_carrier_route_tests;

/// Whether this build carries the Chrome-class enrolled outer TLS stack.
pub const fn chrome_outer_tls_compiled_in() -> bool {
    cfg!(all(feature = "chrome-like-tls", any(unix, windows)))
}

/// The outer TLS stack of one enrolled carrier dial. `Rustls` is the explicit
/// `tls_backend = "rustls"` choice and the build without `chrome-like-tls`;
/// `Chrome` is the AWS-LC Chrome-class ClientHello. Both are built from the
/// same explicit roots, ECH list and server-name policy, and both leave ALPN
/// and ECH acceptance to the same caller checks.
#[derive(Clone)]
pub enum OuterConnector {
    Rustls(TlsConnector),
    #[cfg(all(feature = "chrome-like-tls", any(unix, windows)))]
    Chrome(crate::chrome_outer_tls::ChromeOuterConnector),
}

impl From<TlsConnector> for OuterConnector {
    fn from(connector: TlsConnector) -> Self {
        Self::Rustls(connector)
    }
}

impl OuterConnector {
    /// Immutable catalog entry carried by the prepared outer connector.
    pub fn browser_profile(&self) -> &'static aegis_chrome_profile::ChromeProfile {
        match self {
            Self::Rustls(_) => aegis_chrome_profile::chrome_stable(),
            #[cfg(all(feature = "chrome-like-tls", any(unix, windows)))]
            Self::Chrome(connector) => connector.profile(),
        }
    }

    /// The stack that actually writes the ClientHello.
    pub fn backend(&self) -> RelayTlsBackend {
        match self {
            Self::Rustls(_) => RelayTlsBackend::Rustls,
            #[cfg(all(feature = "chrome-like-tls", any(unix, windows)))]
            Self::Chrome(_) => RelayTlsBackend::ChromeLikeExperimental,
        }
    }

    /// Identity of the prepared configuration this connector shares with its
    /// clones, for owners that must publish exactly one generation.
    pub fn config_id(&self) -> *const () {
        match self {
            Self::Rustls(connector) => Arc::as_ptr(connector.config()).cast(),
            #[cfg(all(feature = "chrome-like-tls", any(unix, windows)))]
            Self::Chrome(connector) => connector.config_id(),
        }
    }

    /// The outer handshake. Transport errors keep their `io::ErrorKind`; a
    /// TLS refusal is `InvalidData` on both stacks.
    pub async fn connect<IO>(
        &self,
        name: ServerName<'static>,
        io: IO,
    ) -> io::Result<OuterTlsStream<IO>>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        match self {
            Self::Rustls(connector) => connector
                .connect(name, io)
                .await
                .map(|tls| OuterTlsStream::Rustls(Box::new(tls))),
            #[cfg(all(feature = "chrome-like-tls", any(unix, windows)))]
            Self::Chrome(connector) => connector
                .connect(name, io)
                .await
                .map(|tls| OuterTlsStream::Chrome(Box::new(tls))),
        }
    }
}

/// An authenticated outer TLS stream from [`OuterConnector`].
pub enum OuterTlsStream<IO> {
    Rustls(Box<tokio_rustls::client::TlsStream<IO>>),
    #[cfg(all(feature = "chrome-like-tls", any(unix, windows)))]
    Chrome(Box<crate::chrome_outer_tls::ChromeTlsStream<IO>>),
}

impl<IO> OuterTlsStream<IO> {
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        match self {
            Self::Rustls(tls) => tls.get_ref().1.alpn_protocol(),
            #[cfg(all(feature = "chrome-like-tls", any(unix, windows)))]
            Self::Chrome(tls) => tls.alpn_protocol(),
        }
    }

    pub fn ech_status(&self) -> rustls::client::EchStatus {
        match self {
            Self::Rustls(tls) => tls.get_ref().1.ech_status(),
            #[cfg(all(feature = "chrome-like-tls", any(unix, windows)))]
            Self::Chrome(tls) => tls.ech_status(),
        }
    }

    pub fn get_io(&self) -> &IO {
        match self {
            Self::Rustls(tls) => tls.get_ref().0,
            #[cfg(all(feature = "chrome-like-tls", any(unix, windows)))]
            Self::Chrome(tls) => tls.get_ref(),
        }
    }

    pub fn backend(&self) -> RelayTlsBackend {
        match self {
            Self::Rustls(_) => RelayTlsBackend::Rustls,
            #[cfg(all(feature = "chrome-like-tls", any(unix, windows)))]
            Self::Chrome(_) => RelayTlsBackend::ChromeLikeExperimental,
        }
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncRead for OuterTlsStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Rustls(tls) => Pin::new(tls.as_mut()).poll_read(cx, buf),
            #[cfg(all(feature = "chrome-like-tls", any(unix, windows)))]
            Self::Chrome(tls) => Pin::new(tls.as_mut()).poll_read(cx, buf),
        }
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncWrite for OuterTlsStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Rustls(tls) => Pin::new(tls.as_mut()).poll_write(cx, buf),
            #[cfg(all(feature = "chrome-like-tls", any(unix, windows)))]
            Self::Chrome(tls) => Pin::new(tls.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Rustls(tls) => Pin::new(tls.as_mut()).poll_write_vectored(cx, bufs),
            #[cfg(all(feature = "chrome-like-tls", any(unix, windows)))]
            Self::Chrome(tls) => Pin::new(tls.as_mut()).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Rustls(tls) => tls.is_write_vectored(),
            #[cfg(all(feature = "chrome-like-tls", any(unix, windows)))]
            Self::Chrome(tls) => tls.is_write_vectored(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Rustls(tls) => Pin::new(tls.as_mut()).poll_flush(cx),
            #[cfg(all(feature = "chrome-like-tls", any(unix, windows)))]
            Self::Chrome(tls) => Pin::new(tls.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Rustls(tls) => Pin::new(tls.as_mut()).poll_shutdown(cx),
            #[cfg(all(feature = "chrome-like-tls", any(unix, windows)))]
            Self::Chrome(tls) => Pin::new(tls.as_mut()).poll_shutdown(cx),
        }
    }
}

/// The web-response client dials bootstrap and ingress through this same
/// selection, so both of its handshakes carry the enrolled ClientHello.
impl aegis_web_carrier::OuterTls for OuterConnector {
    fn connect(
        &self,
        name: ServerName<'static>,
        tcp: TcpStream,
    ) -> aegis_web_carrier::OuterConnect<'_> {
        Box::pin(async move {
            let tls = OuterConnector::connect(self, name, tcp).await?;
            let alpn = tls.alpn_protocol().map(<[u8]>::to_vec);
            Ok((Box::new(tls) as aegis_web_carrier::OuterStream, alpn))
        })
    }
}

impl From<OuterConnector> for aegis_web_carrier::Connector {
    fn from(connector: OuterConnector) -> Self {
        let profile = connector.browser_profile();
        Self::new_with_profile(connector, profile)
    }
}

/// Chrome's TCP ALPN offer. Every enrolled carrier still requires the relay
/// to select h2 and refuses http/1.1 after the handshake.
pub fn chrome_enrolled_alpn() -> Vec<Vec<u8>> {
    chrome_enrolled_alpn_for(aegis_chrome_profile::chrome_stable())
}

pub fn chrome_enrolled_alpn_for(profile: &aegis_chrome_profile::ChromeProfile) -> Vec<Vec<u8>> {
    let tls = &profile.tls;
    tls.wire(&tls.alpn_h2_http11)
}

/// The single selection seam for every enrolled TCP outer TLS dial: the
/// binary relay (`explicit_outer_tls`), the held provider connectors and
/// web-response. `roots` must already be the explicit outer roots.
///
/// - `tls_backend = rustls`: the TLS 1.3-only, no-resumption rustls config
///   with ALPN `h2`, unchanged.
/// - `chrome_like_experimental` with `chrome-like-tls`: the Chrome-class
///   AWS-LC stack with the same roots, ECH list and SNI policy. A property it
///   cannot keep (an ECH list AWS-LC cannot offer, a refused setting) is an
///   error. There is no fallback to rustls in this build.
/// - `chrome_like_experimental` without `chrome-like-tls`: rustls, as this
///   build always did. `effective_tls_backend` reports the downgrade.
pub fn enrolled_outer_connector(
    settings: &RelaySettings,
    roots: RootCertStore,
    pinned_only: bool,
) -> anyhow::Result<(OuterConnector, Option<crate::ech_policy::RotationToken>)> {
    let profile =
        aegis_chrome_profile::profile_for_selection(settings.browser_profile_id.as_deref())
            .map_err(anyhow::Error::msg)?;
    // The identity check above still runs in feature-off builds, which have
    // no Chrome connector to consume the resolved profile.
    #[cfg(not(all(feature = "chrome-like-tls", any(unix, windows))))]
    let _ = profile;
    ensure!(
        settings.browser_profile_id.is_none()
            || (settings.tls_backend == RelayTlsBackend::ChromeLikeExperimental
                && chrome_outer_tls_compiled_in()),
        "explicit browser profile requires the Chrome TLS backend"
    );
    match settings.tls_backend {
        RelayTlsBackend::Rustls => rustls_enrolled_connector(settings, roots, pinned_only),
        RelayTlsBackend::ChromeLikeExperimental => {
            #[cfg(all(feature = "chrome-like-tls", any(unix, windows)))]
            {
                let (ech, rotation) =
                    crate::ech_policy::effective_ech_config_list_with_token(settings, pinned_only)?;
                let connector =
                    crate::chrome_outer_tls::ChromeOuterConnector::new_for_profile_selection(
                        roots,
                        &chrome_enrolled_alpn_for(profile),
                        ech,
                        settings.browser_profile_id.as_deref(),
                    )?;
                Ok((OuterConnector::Chrome(connector), rotation))
            }
            #[cfg(not(all(feature = "chrome-like-tls", any(unix, windows))))]
            {
                warn_enrolled_chrome_not_compiled_in();
                rustls_enrolled_connector(settings, roots, pinned_only)
            }
        }
    }
}

fn rustls_enrolled_connector(
    settings: &RelaySettings,
    roots: RootCertStore,
    pinned_only: bool,
) -> anyhow::Result<(OuterConnector, Option<crate::ech_policy::RotationToken>)> {
    let (config, rotation) =
        client_config_with_roots_impl(settings, &[b"h2".to_vec()], true, true, roots, pinned_only)?;
    Ok((
        OuterConnector::Rustls(TlsConnector::from(Arc::new(config))),
        rotation,
    ))
}

#[cfg(not(all(feature = "chrome-like-tls", any(unix, windows))))]
fn warn_enrolled_chrome_not_compiled_in() {
    static WARNED: std::sync::Once = std::sync::Once::new();
    WARNED.call_once(|| {
        tracing::error!(
            "enrolled carriers request the Chrome-class outer ClientHello, but this \
             binary lacks the chrome-like-tls feature; they use the rustls \
             ClientHello, which is distinguishable from a browser"
        );
    });
}

/// The exact product TLS/ECH builder. Callers supply separately admitted roots.
/// Legacy binary callers may still use file-backed ECH through pinned_ech_mode;
/// the provider entry point below rejects that case before calling this.
pub fn client_config_with_roots(
    settings: &RelaySettings,
    alpn_protocols: &[Vec<u8>],
    enable_sni: bool,
    tls13_only_no_resumption: bool,
    roots: RootCertStore,
) -> anyhow::Result<ClientConfig> {
    Ok(client_config_with_roots_impl(
        settings,
        alpn_protocols,
        enable_sni,
        tls13_only_no_resumption,
        roots,
        false,
    )?
    .0)
}

fn client_config_with_roots_impl(
    settings: &RelaySettings,
    alpn_protocols: &[Vec<u8>],
    enable_sni: bool,
    tls13_only_no_resumption: bool,
    roots: RootCertStore,
    pinned_only: bool,
) -> anyhow::Result<(ClientConfig, Option<crate::ech_policy::RotationToken>)> {
    ensure!(
        settings.browser_profile_id.is_none(),
        "signed browser profile cannot use a rustls TLS config"
    );
    let builder =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()));
    let (ech, rotation) = if pinned_only {
        (crate::ech_policy::original_pinned_ech_mode(settings)?, None)
    } else {
        crate::ech_policy::pinned_ech_mode_with_token(settings)?
    };
    let builder = if let Some(ech) = ech {
        ensure!(enable_sni, "required ECH cannot run with SNI disabled");
        builder.with_ech(ech).context("enable RFC 9849 ECH")?
    } else if tls13_only_no_resumption {
        builder
            .with_protocol_versions(&[&rustls::version::TLS13])
            .context("select TLS 1.3")?
    } else {
        builder
            .with_safe_default_protocol_versions()
            .context("select TLS protocol versions")?
    };
    let mut cfg = builder.with_root_certificates(roots).with_no_client_auth();
    cfg.enable_sni = enable_sni;
    cfg.key_log = Arc::new(rustls::NoKeyLog);
    if !alpn_protocols.is_empty() {
        cfg.alpn_protocols = alpn_protocols.to_vec();
    }
    if tls13_only_no_resumption {
        cfg.resumption = rustls::client::Resumption::disabled();
    }
    Ok((cfg, rotation))
}

/// Prepare the H2 outer connector from one held public CA snapshot. This
/// provider prerequisite refuses file-backed ECH rather than reopening it.
/// The caller still must verify ECH acceptance after a later handshake.
pub fn explicit_h2_connector_from_pem(
    settings: &RelaySettings,
    outer_ca_pem: &[u8],
) -> anyhow::Result<OuterConnector> {
    Ok(explicit_h2_connector_from_pem_impl(settings, outer_ca_pem, false)?.0)
}

/// Return the learned ECH generation captured by this exact connector. The
/// held pool refuses mixed generations before publishing a multi-pin pool.
pub fn explicit_h2_connector_from_pem_with_rotation(
    settings: &RelaySettings,
    outer_ca_pem: &[u8],
) -> anyhow::Result<(OuterConnector, Option<crate::ech_policy::RotationToken>)> {
    explicit_h2_connector_from_pem_impl(settings, outer_ca_pem, false)
}

/// The same held-CA and ECH-required connector, built from the signed ECH
/// list rather than a learned rotation. Only the provider's local rollback
/// generation uses this; the ordinary dial still uses cached rotations.
pub fn explicit_h2_connector_from_pem_pinned(
    settings: &RelaySettings,
    outer_ca_pem: &[u8],
) -> anyhow::Result<OuterConnector> {
    Ok(explicit_h2_connector_from_pem_impl(settings, outer_ca_pem, true)?.0)
}

fn explicit_h2_connector_from_pem_impl(
    settings: &RelaySettings,
    outer_ca_pem: &[u8],
    pinned_only: bool,
) -> anyhow::Result<(OuterConnector, Option<crate::ech_policy::RotationToken>)> {
    ensure!(settings.inner_tls.is_some(), "inner TLS identity required");
    ensure!(settings.ca_cert.is_some(), "explicit outer CA required");
    ensure!(
        settings.ech_config_list.is_none(),
        "file-backed ECH requires held-descriptor capture"
    );
    settings
        .validate_inner_tls_transport()
        .map_err(anyhow::Error::msg)?;
    let roots = secure_channel::trust_roots_from_pem(outer_ca_pem)?;
    ensure!(!roots.is_empty(), "explicit outer CA required");
    enrolled_outer_connector(settings, roots, pinned_only)
}

/// Build the exact H2 carrier request from an already held bridge credential.
/// The caller must have captured and revalidated its source; this function
/// never reads `credential_file`. No socket or device identity is created.
pub fn h2_carrier_request_from_held(
    settings: &RelaySettings,
    credential: Option<&Credential>,
    purpose: Purpose,
) -> anyhow::Result<http::Request<()>> {
    ensure!(
        purpose != Purpose::Enrollment
            || settings.secure_grpc_path.is_none()
            || settings.https_bridge.is_none(),
        "ambiguous enrollment mount and bridge"
    );
    ensure!(
        crate::browser_profile_admission::fetch_post_for_attempt(settings)
            .map_err(anyhow::Error::msg)?
            .is_none(),
        "finite fetch route cannot use legacy streaming H2"
    );
    let authority = crate::relay_endpoint_policy::relay_transport_authority(settings)?;
    let (request_authority, path) = if let Some(bridge) = &settings.https_bridge {
        bridge.validate_authority(&settings.server_name)?;
        ensure!(
            credential.is_some(),
            "held HTTPS bridge credential required"
        );
        (bridge.authority.as_str(), bridge.path(purpose))
    } else {
        ensure!(credential.is_none(), "unexpected HTTPS bridge credential");
        (
            authority.authority_host.as_str(),
            match purpose {
                Purpose::Traffic => settings
                    .secure_grpc_path
                    .as_deref()
                    .unwrap_or(secure_channel::GRPC_PATH),
                Purpose::Enrollment => aegis_core::enrollment_route::carrier_path(
                    settings.secure_grpc_path.as_deref(),
                )?,
            },
        )
    };
    let uri = format!(
        "https://{}{}",
        crate::relay_endpoint_policy::format_authority_host(request_authority),
        path
    );
    let mut request = http::Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/grpc")
        .header("te", "trailers");
    if let Some(credential) = credential {
        request = request.header(KEY_HEADER, credential.header_value());
    }
    Ok(request.body(())?)
}

/// HTTP/2 client with the Chrome profile's SETTINGS and connection window.
/// `fetch_post_priority` adds the measured fetch POST HEADERS priority. RFC
/// 8441 extended CONNECT has no measured Chrome weight and passes `false`,
/// which writes no PRIORITY flag.
pub fn chrome_like_h2_builder(fetch_post_priority: bool) -> h2::client::Builder {
    chrome_like_h2_builder_for(aegis_chrome_profile::chrome_stable(), fetch_post_priority)
}

pub fn chrome_like_h2_builder_for(
    profile: &aegis_chrome_profile::ChromeProfile,
    fetch_post_priority: bool,
) -> h2::client::Builder {
    aegis_web_carrier::chrome_profile_h2_builder_for(profile, fetch_post_priority)
}

/// How far `capacity()` may sit ahead of bytes already written to the socket.
/// h2's default is 400 KiB, below the server's 1 MiB stream grant, so the rest
/// of that grant never became send capacity on a lossy path. This stays equal
/// to the grant: a stalled peer cannot queue more than that on this stream.
/// It is a local queue bound; SETTINGS and WINDOW_UPDATE on the wire are
/// unchanged.
pub const SECURE_CARRIER_SEND_BUFFER: usize = 1024 * 1024;

/// The gRPC-shaped secure carrier is a POST like the plain gRPC carrier, so
/// both send the same SETTINGS, WINDOW_UPDATE and HEADERS priority. The CLI
/// relay and the NetworkExtension's held carrier both use this builder, and
/// both queue up to [`SECURE_CARRIER_SEND_BUFFER`].
pub fn secure_carrier_h2_builder() -> h2::client::Builder {
    secure_carrier_h2_builder_for(aegis_chrome_profile::chrome_stable())
}

pub fn secure_carrier_h2_builder_for(
    profile: &aegis_chrome_profile::ChromeProfile,
) -> h2::client::Builder {
    let mut builder = chrome_like_h2_builder_for(profile, true);
    builder.max_send_buffer_size(SECURE_CARRIER_SEND_BUFFER);
    builder
}

/// The real H2 connection future, retained as a value rather than spawned.
/// A future composite must poll it while carrying the stream and may release
/// its Store only after the stream and this future are terminal or dropped.
pub type HeldH2Driver = Pin<Box<dyn Future<Output = Result<(), h2::Error>> + Send>>;

/// Authenticated outer H2 carrier plus its unspawned connection driver.
/// This is not device authentication or a packet permit.
#[must_use = "the H2 driver must be polled and terminally owned with the carrier"]
pub struct HeldH2Connection {
    stream: GrpcIo<H2Stream>,
    driver: HeldH2Driver,
}

impl HeldH2Connection {
    /// Transfer both values into the same future terminal session owner.
    pub fn into_parts(self) -> (GrpcIo<H2Stream>, HeldH2Driver) {
        (self.stream, self.driver)
    }
}

/// Connect one already established TCP socket through held CA bytes, verified
/// TLS/ECH and negotiated h2, then require a successful gRPC carrier response.
/// The caller owns the product TCP/Geneva dial and must have revalidated its
/// captured inputs before opening that socket. No path or secret file is read.
pub async fn connect_h2_from_held(
    settings: &RelaySettings,
    outer_ca_pem: &[u8],
    credential: Option<&Credential>,
    purpose: Purpose,
    tcp: TcpStream,
) -> anyhow::Result<HeldH2Connection> {
    ensure!(
        (1..=60_000).contains(&settings.connect_timeout_ms),
        "invalid held carrier connect timeout"
    );
    // One original budget covers TLS, H2 handshake and carrier response. The
    // H2 driver is unspawned, so timeout drops it without leaving a child.
    let deadline = tokio::time::Instant::now() + Duration::from_millis(settings.connect_timeout_ms);
    let request = h2_carrier_request_from_held(settings, credential, purpose)?;
    let connector = explicit_h2_connector_from_pem(settings, outer_ca_pem)?;
    let authority = crate::relay_endpoint_policy::relay_transport_authority(settings)?;
    tokio::time::timeout_at(deadline, async move {
        let tls = match connector.connect(authority.tls_server_name, tcp).await {
            Ok(tls) => tls,
            Err(error) => {
                // The caller owns the dial, so an authenticated ECH rotation is
                // only learned here; its next held connect uses the new config.
                let _ = crate::ech_policy::record_rejection(settings, &error);
                return Err(error.into());
            }
        };
        crate::ech_policy::require_accepted_ech(settings, tls.ech_status())?;
        ensure!(
            tls.alpn_protocol() == Some(b"h2"),
            "secure carrier requires HTTP/2"
        );
        let (mut client, connection) = secure_carrier_h2_builder_for(connector.browser_profile())
            .handshake(tls)
            .await?;
        let mut driver: HeldH2Driver = Box::pin(connection);
        let (response, send) = client.send_request(request, false)?;
        let response = tokio::select! {
            response = response => response?,
            terminal = &mut driver => anyhow::bail!("H2 driver ended before carrier response: {terminal:?}"),
        };
        ensure!(
            response.status() == http::StatusCode::OK,
            "secure carrier rejected with HTTP {}",
            response.status()
        );
        ensure!(
            response
                .headers()
                .get("content-type")
                .is_some_and(|h| h == "application/grpc"),
            "invalid secure carrier content type"
        );
        Ok(HeldH2Connection {
            stream: GrpcIo::new(H2Stream::new(send, response.into_body())),
            driver,
        })
    })
    .await
    .context("held carrier connect deadline exhausted")?
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use aegis_core::https_bridge::{ClientSettings as BridgeSettings, Gate, ServerSettings};
    use aegis_core::{secure_channel::ClientSettings, TunnelTransportFamily};
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn settings() -> RelaySettings {
        RelaySettings {
            server_name: "localhost".into(),
            ca_cert: Some("/nonexistent/outer-ca.pem".into()),
            inner_tls: Some(ClientSettings {
                server_name: "origin.test".into(),
                server_ca: "/nonexistent/inner-ca.pem".into(),
                cert: "/nonexistent/device.pem".into(),
                key: "/nonexistent/device.key".into(),
            }),
            transport_priority: vec![TunnelTransportFamily::GrpcStream],
            udp_transport_priority: Some(vec![TunnelTransportFamily::GrpcDatagram]),
            tls_backend: RelayTlsBackend::Rustls,
            ..Default::default()
        }
    }

    #[test]
    fn public_rustls_builder_refuses_a_signed_browser_identity() {
        let mut relay = settings();
        relay.browser_profile_id = Some(aegis_chrome_profile::active_browser_profile_id().into());
        let Err(error) = client_config_with_roots(
            &relay,
            &[b"h2".to_vec()],
            true,
            true,
            RootCertStore::empty(),
        ) else {
            panic!("signed identity cannot construct rustls ClientHello");
        };
        assert!(error.to_string().contains("signed browser profile"));
    }

    #[cfg(feature = "chrome-like-tls")]
    #[test]
    fn explicit_unqualified_profile_refuses_before_tls_setup() {
        let mut relay = settings();
        relay.tls_backend = RelayTlsBackend::ChromeLikeExperimental;
        relay.browser_profile_id = Some("chrome-158.0.8127.18-unqualified".into());
        let Err(error) = enrolled_outer_connector(&relay, RootCertStore::empty(), false) else {
            panic!("unknown profile must refuse before connector creation");
        };
        assert!(
            error
                .to_string()
                .contains("unsupported browser profile identity"),
            "unexpected refusal stage: {error}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn held_bridge_request_survives_file_removal_and_matches_live_gate() {
        use std::{io::Write, os::unix::fs::PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bridge.key");
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&path)
            .unwrap();
        file.write_all(&[b'a'; 64]).unwrap();
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .unwrap();
        let bridge = BridgeSettings {
            authority: "bridge.test".into(),
            path: "/private/stream".into(),
            enrollment_path: "/private/enroll".into(),
            credential_file: path.clone(),
        };
        let gate = Gate::load(&ServerSettings {
            carrier: bridge.clone(),
            site_html: "<title>Fixture</title>".into(),
        })
        .unwrap();
        let held = Credential::from_captured_bytes(&[b'a'; 64]).unwrap();
        std::fs::remove_file(&path).unwrap();
        let mut relay = settings();
        relay.server_name = "bridge.test".into();
        relay.https_bridge = Some(bridge);
        assert!(relay
            .https_bridge
            .as_ref()
            .unwrap()
            .load_credential()
            .is_err());
        let traffic = h2_carrier_request_from_held(&relay, Some(&held), Purpose::Traffic).unwrap();
        assert!(gate.admits(&traffic, Purpose::Traffic));
        assert!(!gate.admits(&traffic, Purpose::Enrollment));
        assert!(traffic.headers().get(KEY_HEADER).unwrap().is_sensitive());
        let enrollment =
            h2_carrier_request_from_held(&relay, Some(&held), Purpose::Enrollment).unwrap();
        assert!(gate.admits(&enrollment, Purpose::Enrollment));
        assert!(h2_carrier_request_from_held(&relay, None, Purpose::Traffic).is_err());
        let wrong = Credential::from_captured_bytes(&[b'b'; 64]).unwrap();
        let wrong = h2_carrier_request_from_held(&relay, Some(&wrong), Purpose::Traffic).unwrap();
        assert!(!gate.admits(&wrong, Purpose::Traffic));
    }

    #[tokio::test]
    async fn prepared_connector_dials_with_held_ca_after_source_mutation() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let mut ca = cert.cert.pem().into_bytes();
        let connector = explicit_h2_connector_from_pem(&settings(), &ca).unwrap();
        ca.fill(0);

        let mut server_cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der())),
            )
            .unwrap();
        server_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
            let mut bytes = [0; 4];
            tls.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"ping");
            tls.write_all(b"pong").await.unwrap();
        });
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        assert_eq!(tls.alpn_protocol(), Some(b"h2".as_slice()));
        assert_eq!(tls.backend(), RelayTlsBackend::Rustls);
        tls.write_all(b"ping").await.unwrap();
        let mut bytes = [0; 4];
        tls.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"pong");
        server.await.unwrap();
    }

    /// The shipped rustls outer client (ring, no ML-KEM) reaches the relay's
    /// own outer TLS, as the relay loads it, on X25519 in one round trip. The
    /// relay's hybrid preference leaves this ClientHello as it was.
    #[cfg(unix)]
    #[tokio::test]
    async fn rustls_outer_client_still_gets_x25519_from_the_relay() {
        use std::os::unix::fs::PermissionsExt;
        let _ = rustls::crypto::ring::default_provider().install_default();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let (cert_path, key_path) = (dir.path().join("relay.pem"), dir.path().join("relay.key"));
        std::fs::write(&cert_path, cert.cert.pem()).unwrap();
        std::fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(
            aegis_server::tls::load_server_config(&cert_path, &key_path).unwrap(),
        );
        let connector =
            explicit_h2_connector_from_pem(&settings(), cert.cert.pem().as_bytes()).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let state = tls.get_ref().1;
            let observed = (
                state.negotiated_key_exchange_group().map(|g| g.name()),
                state.handshake_kind(),
            );
            let mut bytes = [0; 4];
            tls.read_exact(&mut bytes).await.unwrap();
            tls.write_all(b"pong").await.unwrap();
            observed
        });
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        assert_eq!(tls.backend(), RelayTlsBackend::Rustls);
        tls.write_all(b"ping").await.unwrap();
        let mut bytes = [0; 4];
        tls.read_exact(&mut bytes).await.unwrap();
        assert_eq!(
            server.await.unwrap(),
            (
                Some(rustls::NamedGroup::X25519),
                Some(rustls::HandshakeKind::Full)
            )
        );
    }

    #[test]
    fn prepared_connector_refuses_file_ech_and_bad_held_ca() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let mut with_file_ech = settings();
        with_file_ech.ech_config_list = Some("/nonexistent/ech.bin".into());
        assert!(
            explicit_h2_connector_from_pem(&with_file_ech, cert.cert.pem().as_bytes()).is_err()
        );
        assert!(explicit_h2_connector_from_pem(&settings(), b"invalid certificate").is_err());
        assert!(explicit_h2_connector_from_pem(&settings(), &vec![b'X'; 1_048_577]).is_err());
    }
}
