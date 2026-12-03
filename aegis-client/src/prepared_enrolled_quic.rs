//! Held enrolled H3 carrier for a caller-owned, physically bound UDP socket.
//! This is outer transport only: the caller still owns inner device TLS,
//! PolicyAck, target authorization, packet leases and route selection.
use aegis_core::{carrier_program::SECURE_QUIC_AUTHORITY, secure_channel};
use anyhow::{ensure, Context};
use bytes::{Buf, Bytes};
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use std::{
    fmt,
    future::Future,
    io,
    net::{SocketAddr, UdpSocket},
    pin::Pin,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::watch;

const MAX_HELD_PEM: usize = 1 << 20;

/// Only the Quinn handshake below may construct this marker. A timeout of the
/// enclosing H3 CONNECT/response budget is deliberately not this error.
#[derive(Debug, thiserror::Error)]
enum OuterHandshakeFailure {
    #[error("outer QUIC handshake deadline exhausted")]
    Deadline,
    #[error("outer QUIC handshake failed: {0}")]
    Connection(#[source] quinn::ConnectionError),
}

struct ScopeInner {
    _anchor: Arc<dyn Send + Sync>,
    closing: watch::Sender<bool>,
}

/// Exercise the scoped reactor cancellation primitive independently. The
/// enrolled endpoint uses EndpointShutdown so CLOSE can leave the socket
/// before this signal cancels the reactors.
#[cfg(test)]
struct ReactorOwner(Arc<ScopeInner>);
#[cfg(test)]
impl Drop for ReactorOwner {
    fn drop(&mut self) {
        self.0.closing.send_replace(true);
    }
}

/// A driver can be dropped before its first poll. Its already-running,
/// bounded supervisor owns the endpoint and the WorkGate/UDP anchor until
/// Quinn has had a chance to send CONNECTION_CLOSE, then cancels any
/// remaining scoped reactor. No caller task needs to poll to start cleanup.
struct EndpointShutdown {
    endpoint: quinn::Endpoint,
    signal: Option<tokio::sync::oneshot::Sender<()>>,
    _supervisor: tokio::task::JoinHandle<()>,
}
impl Drop for EndpointShutdown {
    fn drop(&mut self) {
        // Revoke the connection synchronously before any later task wakeup.
        // The supervisor owns its separate endpoint and scope clones until
        // bounded idle drain, so the WorkGate/UDP anchor cannot leave early.
        self.endpoint
            .close(quinn::VarInt::from_u32(0), b"held carrier closed");
        if let Some(sender) = self.signal.take() {
            let _ = sender.send(());
        }
    }
}

struct ScopedFuture {
    future: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
    scope: Option<Arc<ScopeInner>>,
}
impl Drop for ScopedFuture {
    fn drop(&mut self) {
        drop(self.future.take());
        drop(self.scope.take());
    }
}

#[derive(Clone)]
struct ScopedRuntime(Arc<ScopeInner>);
impl fmt::Debug for ScopedRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ScopedEnrolledQuicRuntime")
    }
}
impl ScopedRuntime {
    fn wrap(
        &self,
        future: Pin<Box<dyn Future<Output = ()> + Send>>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        let mut task = ScopedFuture {
            future: Some(future),
            scope: Some(self.0.clone()),
        };
        Box::pin(async move {
            let mut closing = task.scope.as_ref().expect("scope held").closing.subscribe();
            if !*closing.borrow() {
                tokio::select! {
                    biased;
                    _ = closing.changed() => {},
                    () = task.future.as_mut().expect("future held").as_mut() => {},
                }
            }
            drop(closing);
            drop(task);
        })
    }
}
impl quinn::Runtime for ScopedRuntime {
    fn new_timer(&self, when: Instant) -> Pin<Box<dyn quinn::AsyncTimer>> {
        quinn::Runtime::new_timer(&quinn::TokioRuntime, when)
    }
    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        quinn::Runtime::spawn(&quinn::TokioRuntime, self.wrap(future));
    }
    fn wrap_udp_socket(&self, socket: UdpSocket) -> io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
        quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, socket)
    }
}

struct AbortH3(tokio::task::JoinHandle<()>);
impl Drop for AbortH3 {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The complete H3 request and Quinn endpoint lifetime. The caller must poll
/// this future alongside the inner TLS stream and drop it on revocation.
pub type HeldQuicDriver = Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send>>;

/// An authenticated outer H3 byte stream, not a device or packet grant.
#[must_use = "poll and retain the driver with the stream"]
pub struct HeldQuicConnection {
    stream: DuplexStream,
    driver: HeldQuicDriver,
}

impl HeldQuicConnection {
    pub fn into_parts(self) -> (DuplexStream, HeldQuicDriver) {
        (self.stream, self.driver)
    }
}

/// Parsed held identity and pinned outer trust. Raw PEM need not remain in
/// the provider after construction. This is neither a route nor an ACK grant.
pub struct PreparedQuicClient {
    crypto: rustls::ClientConfig,
    selected_id: Option<String>,
    /// The Chrome-class context from the same roots and identity, when the
    /// profile asks for it and this build carries `chrome-like-quic`.
    #[cfg(feature = "chrome-like-quic")]
    chrome: Option<crate::chrome_enrolled_quic::PreparedChromeQuic>,
}

#[cfg(all(test, feature = "chrome-like-quic"))]
#[path = "quic_first_flight_held_tests.rs"]
mod quic_first_flight_tests;

#[cfg(test)]
mod close_trust_tests;

impl PreparedQuicClient {
    /// Parse held bytes once, without opening any pathname or platform roots.
    /// The caller independently binds them to its signed profile and captured
    /// file generations before creating this value.
    pub fn from_held(
        outer_ca_pem: &[u8],
        device_cert_pem: &[u8],
        device_key_pem: &[u8],
    ) -> anyhow::Result<Self> {
        ensure!(
            !outer_ca_pem.is_empty()
                && outer_ca_pem.len() <= MAX_HELD_PEM
                && !device_cert_pem.is_empty()
                && device_cert_pem.len() <= MAX_HELD_PEM
                && !device_key_pem.is_empty()
                && device_key_pem.len() <= MAX_HELD_PEM,
            "held enrolled QUIC credential bounds"
        );
        let roots = secure_channel::trust_roots_from_pem(outer_ca_pem)?;
        let certs: Vec<_> =
            CertificateDer::pem_slice_iter(device_cert_pem).collect::<Result<_, _>>()?;
        ensure!(!certs.is_empty(), "held enrolled QUIC certificate absent");
        let key = PrivateKeyDer::from_pem_slice(device_key_pem)?;
        let mut crypto = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)?;
        crypto.alpn_protocols = vec![b"h3".to_vec()];
        crypto.resumption = rustls::client::Resumption::disabled();
        crypto.enable_early_data = false;
        crypto.key_log = Arc::new(rustls::NoKeyLog);
        Ok(Self {
            crypto,
            selected_id: None,
            #[cfg(feature = "chrome-like-quic")]
            chrome: None,
        })
    }

    /// [`Self::from_held`] for the profile's `tls_backend`. The Chrome-class
    /// context is built from the same held roots and identity; when it cannot
    /// be built this is an error, never the rustls context. Without
    /// `chrome-like-quic` the rustls context is used, as before.
    pub fn from_held_for_backend(
        outer_ca_pem: &[u8],
        device_cert_pem: &[u8],
        device_key_pem: &[u8],
        backend: aegis_core::RelayTlsBackend,
    ) -> anyhow::Result<Self> {
        Self::from_held_for_backend_selection(
            outer_ca_pem,
            device_cert_pem,
            device_key_pem,
            backend,
            None,
        )
    }

    /// A future signed selector must be retained with both the TLS context
    /// and the endpoint. Unsupported IDs refuse before parsing credentials or
    /// opening the caller's UDP socket; the legacy no-ID path stays pinned.
    pub fn from_held_for_backend_selection(
        outer_ca_pem: &[u8],
        device_cert_pem: &[u8],
        device_key_pem: &[u8],
        backend: aegis_core::RelayTlsBackend,
        selected_id: Option<&str>,
    ) -> anyhow::Result<Self> {
        if let Some(id) = selected_id {
            ensure!(
                backend == aegis_core::RelayTlsBackend::ChromeLikeExperimental,
                "signed browser identity requires Chrome QUIC backend"
            );
            #[cfg(not(feature = "chrome-like-quic"))]
            {
                let _ = id;
                anyhow::bail!("signed Chrome QUIC feature unavailable");
            }
            #[cfg(feature = "chrome-like-quic")]
            {
                let profile = aegis_chrome_profile::profile_for_selection(Some(id))
                    .map_err(anyhow::Error::msg)?;
                ensure!(
                    profile.quic.transport.has_complete_recipe(),
                    "unmeasured signed Chrome QUIC profile"
                );
            }
        }
        #[cfg_attr(not(feature = "chrome-like-quic"), allow(unused_mut))]
        let mut prepared = Self::from_held(outer_ca_pem, device_cert_pem, device_key_pem)?;
        prepared.selected_id = selected_id.map(str::to_owned);
        if backend == aegis_core::RelayTlsBackend::ChromeLikeExperimental {
            #[cfg(feature = "chrome-like-quic")]
            {
                let roots = secure_channel::trust_roots_from_pem(outer_ca_pem)?;
                let certs: Vec<_> =
                    CertificateDer::pem_slice_iter(device_cert_pem).collect::<Result<_, _>>()?;
                let key = PrivateKeyDer::from_pem_slice(device_key_pem)?;
                prepared.chrome = Some(
                    crate::chrome_enrolled_quic::PreparedChromeQuic::new_for_profile_selection(
                        roots,
                        &certs,
                        &key,
                        selected_id,
                    )?,
                );
            }
        }
        Ok(prepared)
    }

    fn fresh_tls_config(
        &self,
        authority: &crate::relay_endpoint_policy::RelayTransportAuthority,
    ) -> rustls::ClientConfig {
        let mut crypto = self.crypto.clone();
        // An IP SAN is a valid signed identity. Rustls must verify that IP
        // without sending an SNI extension; a DNS identity keeps SNI.
        crypto.enable_sni = authority.send_sni;
        crypto
    }

    /// A typed, terminal refusal when the Chrome-class context refused an
    /// authenticated Ed25519 leaf; otherwise the marked handshake failure the
    /// classifier reads.
    fn connection_failure(&self, error: quinn::ConnectionError) -> anyhow::Error {
        #[cfg(feature = "chrome-like-quic")]
        if self.chrome.is_some() {
            if let Some(refusal) = crate::chrome_enrolled_quic::refusal(&error) {
                return anyhow::Error::new(refusal)
                    .context(format!("held enrolled QUIC TLS refused: {error}"));
            }
        }
        OuterHandshakeFailure::Connection(error).into()
    }

    fn fresh_config(
        &self,
        authority: &crate::relay_endpoint_policy::RelayTransportAuthority,
    ) -> anyhow::Result<quinn::ClientConfig> {
        #[cfg(feature = "chrome-like-quic")]
        if let Some(chrome) = &self.chrome {
            return chrome.config(authority.send_sni);
        }
        // A new Quinn config has a fresh address-token store on each route
        // attempt. Rustls resumption and early data remain disabled above.
        let quic =
            quinn::crypto::rustls::QuicClientConfig::try_from(self.fresh_tls_config(authority))?;
        Ok(quinn::ClientConfig::new(Arc::new(quic)))
    }

    /// Open one exact enrolled H3 CONNECT on a caller-bound UDP socket. The
    /// caller must prove signed numeric peer/SNI, physical interface, exact
    /// UDP filter tuple, leak arm and held-source generation before entry.
    /// The lifetime anchor must own that UDP lease and an extra WorkGate permit.
    #[allow(clippy::too_many_arguments)]
    pub async fn connect(
        &self,
        peer: SocketAddr,
        tls_name: &str,
        socket: UdpSocket,
        timeout: Duration,
        lifetime_anchor: Arc<dyn Send + Sync>,
    ) -> anyhow::Result<HeldQuicConnection> {
        ensure!(
            peer.port() != 0
                && !peer.ip().is_unspecified()
                && !peer.ip().is_multicast()
                && !timeout.is_zero()
                && timeout <= Duration::from_secs(60),
            "held enrolled QUIC peer or deadline refused"
        );
        let authority =
            crate::relay_endpoint_policy::transport_authority_for_host(tls_name, "QUIC SNI")?;
        ensure!(
            authority.authority_host == tls_name,
            "held QUIC authority refused"
        );
        let local = socket.local_addr()?;
        ensure!(
            local.port() != 0
                && !local.ip().is_unspecified()
                && local.is_ipv4() == peer.is_ipv4()
                && socket
                    .peer_addr()
                    .is_err_and(|e| e.kind() == io::ErrorKind::NotConnected),
            "held QUIC socket is not physically bound"
        );
        socket.set_nonblocking(true)?;
        let config = self.fresh_config(&authority)?;
        let (closing, _) = watch::channel(false);
        let scope = ScopedRuntime(Arc::new(ScopeInner {
            _anchor: lifetime_anchor,
            closing,
        }));
        // A fresh caller-bound socket per connect, like each enrolled dial:
        // its handshake flights leave unsegmented (no segmentation at all on
        // Apple targets; see aegis_core::quic_segment_gate).
        let udp = quinn::Runtime::wrap_udp_socket(&scope, socket)?;
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            enrolled_quic_endpoint_config_for_selection(self.selected_id.as_deref())?,
            None,
            aegis_core::quic_segment_gate::HandshakeSegmentGate::wrap_session(udp),
            Arc::new(scope.clone()),
        )?;
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let shutdown_endpoint = endpoint.clone();
        let shutdown_scope = scope.clone();
        let supervisor = tokio::spawn(async move {
            let _ = shutdown_rx.await;
            // Quinn's close queues an event. Keep its reactor and the anchor
            // alive until the endpoint goes idle, with a finite fail-closed
            // bound if the peer or local socket stops responding.
            let _ =
                tokio::time::timeout(Duration::from_secs(1), shutdown_endpoint.wait_idle()).await;
            shutdown_scope.0.closing.send_replace(true);
        });
        // The handle is owned until EndpointShutdown::drop signals cleanup.
        // There is no Arc/handle cycle: the bounded task owns only endpoint
        // and scope clones, which preserve the extra WorkGate permit.
        let shutdown = EndpointShutdown {
            endpoint: endpoint.clone(),
            signal: Some(shutdown_tx),
            _supervisor: supervisor,
        };
        let deadline = tokio::time::Instant::now() + timeout;
        tokio::time::timeout_at(deadline, async move {
            let connecting = endpoint.connect_with(config, peer, tls_name)?;
            let handshake = tokio::time::timeout_at(deadline, connecting).await;
            crate::vm_runtime::connectivity::record_handshake(
                peer,
                match &handshake {
                    Ok(Ok(_)) => "authenticated_quic_handshake",
                    Err(_) => "handshake_timeout",
                    Ok(Err(_)) => "handshake_failed_udp_unknown",
                },
            );
            let conn = handshake
                .map_err(|_| OuterHandshakeFailure::Deadline)?
                .map_err(|error| self.connection_failure(error))?;
            let quic = h3_quinn::Connection::new(conn.clone());
            let mut builder = h3::client::builder();
            builder.enable_extended_connect(true);
            let (mut h3_owner, mut requests) = builder.build::<_, _, Bytes>(quic).await?;
            let h3_scope = scope.clone();
            let mut h3_driver = AbortH3(tokio::spawn(async move {
                h3_scope
                    .wrap(Box::pin(async move {
                        let _ = std::future::poll_fn(|cx| h3_owner.poll_close(cx)).await;
                    }))
                    .await;
            }));
            let request = http::Request::builder()
                .method(http::Method::CONNECT)
                .uri(format!("https://{SECURE_QUIC_AUTHORITY}"))
                .body(())?;
            let mut stream = tokio::select! {
                sent = requests.send_request(request) => sent?,
                _ = &mut h3_driver.0 => anyhow::bail!("held H3 driver closed before CONNECT"),
            };
            let response = tokio::select! {
                received = stream.recv_response() => received?,
                _ = &mut h3_driver.0 => anyhow::bail!("held H3 driver closed before response"),
            };
            ensure!(
                response.status() == http::StatusCode::OK,
                "held enrolled QUIC carrier refused"
            );
            let (app, wire) = tokio::io::duplex(64 * 1024);
            let driver: HeldQuicDriver = Box::pin(async move {
                let _shutdown = shutdown;
                let _endpoint = endpoint;
                let _connection = conn;
                // h3 closes the connection when its last SendRequest drops.
                // Keep that sender through the full response body, including
                // downlink after the caller half-closes its uplink.
                let request_owner = requests;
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
                    while let Some(mut frame) = recv.recv_data().await? {
                        local_write
                            .write_all(&frame.copy_to_bytes(frame.remaining()))
                            .await?;
                    }
                    local_write.shutdown().await?;
                    anyhow::Ok(())
                };
                tokio::select! {
                    joined = async { tokio::try_join!(uplink, downlink) } => { joined?; },
                    _ = &mut h3_driver.0 => anyhow::bail!("held H3 driver closed during carrier"),
                }
                drop(request_owner);
                Ok(())
            });
            Ok(HeldQuicConnection {
                stream: app,
                driver,
            })
        })
        .await
        .context("held enrolled QUIC connect deadline exhausted")?
    }
}

/// Classify only an explicitly marked Quinn handshake failure. `Some(true)`
/// is a handshake timeout; `Some(false)` is a reset, a version mismatch, a
/// close received before the peer was authenticated or an error over bytes it
/// had not proven. A refusal of the server certificate, unmarked I/O, the
/// enclosing H3 deadline, authentication, registry and inner TLS errors are
/// never eligible for this fallback.
pub fn pre_auth_transport_failure(error: &anyhow::Error) -> Option<bool> {
    let marker = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<OuterHandshakeFailure>())?;
    match marker {
        OuterHandshakeFailure::Deadline => Some(true),
        OuterHandshakeFailure::Connection(quinn::ConnectionError::TimedOut) => Some(true),
        OuterHandshakeFailure::Connection(
            quinn::ConnectionError::Reset | quinn::ConnectionError::VersionMismatch,
        ) => Some(false),
        OuterHandshakeFailure::Connection(error)
            if crate::enrolled_quic_failure::closed_before_authentication(error)
                || crate::enrolled_quic_failure::unproven_bytes_refused_here(error) =>
        {
            Some(false)
        }
        OuterHandshakeFailure::Connection(_) => None,
    }
}

/// Endpoint settings for every enrolled QUIC client, including the held path
/// the Network Extension uses. The extension does not build its own endpoint.
///
/// Chrome 157 does not send transport parameter `0x2ab2` (`grease_quic_bit`).
/// This tree has no raw QUIC Initial fixture. The checked measurement is
/// `chrome-stable.toml` `[quic.transport]`, which does not name that
/// parameter, and `live_chrome_initial_matches_the_enrolled_quic_flight`,
/// which requires its absence on the captured Initial. The TCP and DTLS
/// fixtures are different handshakes. Quinn's default endpoint would still
/// accept a packet whose fixed bit is clear. This config does not, so a
/// datagram after the ClientHello is held to the same rule as the hello.
///
/// Outgoing packets clear the fixed bit only when the peer sent `0x2ab2`.
/// That follows the peer, not this flag.
///
/// `max_datagram_frame_size` is 65536, Chrome's value. Vendored quinn-proto
/// encodes that when the receive buffer is at least 65536, and the default
/// buffer is. The ClientHello rewrite writes the same number. This function
/// does not change the buffer.
///
/// The completed Chrome H3 fetch used a zero-length client source connection
/// ID, so `initial_source_connection_id` was empty. Quinn writes that
/// parameter from the CID it puts in the Initial, and it accepts a
/// zero-length generator (its own `multiple_conns_with_zero_length_cids`
/// test). This endpoint does the same. The destination connection ID stays
/// the unpredictable identifier chosen for the server. Its fresh length is8
/// only when the actual crypto provider opts into Chrome first-flight framing;
/// ordinary rustls/default/server configuration is not changed by this endpoint.
///
/// One endpoint, one connection. The local CID is empty, so Quinn demuxes
/// by remote address and a second connection on this endpoint is
/// unsupported. Each caller builds a fresh endpoint for its connection.
pub fn enrolled_quic_endpoint_config() -> quinn::EndpointConfig {
    enrolled_quic_endpoint_config_for_profile(aegis_chrome_profile::chrome_stable())
        .expect("checked-in Chrome 157 endpoint recipe")
}

/// Resolve the signed catalog ID before selecting endpoint wire behavior.
/// Unknown or incomplete recipes never silently use the Chrome 157 endpoint.
pub fn enrolled_quic_endpoint_config_for_selection(
    selected_id: Option<&str>,
) -> anyhow::Result<quinn::EndpointConfig> {
    let profile = aegis_chrome_profile::profile_for_selection(selected_id)
        .map_err(|_| anyhow::anyhow!("unsupported browser profile identity"))?;
    enrolled_quic_endpoint_config_for_profile(profile)
}

fn enrolled_quic_endpoint_config_for_profile(
    profile: &aegis_chrome_profile::ChromeProfile,
) -> anyhow::Result<quinn::EndpointConfig> {
    let recipe = &profile.quic.transport;
    ensure!(
        recipe.has_complete_recipe(),
        "unmeasured QUIC endpoint recipe"
    );
    let cid_len = recipe.source_connection_id_length.expect("complete recipe");
    ensure!(
        cid_len == 0 || (8..=20).contains(&cid_len),
        "invalid QUIC CID recipe"
    );
    let mut config = quinn::EndpointConfig::default();
    config.grease_quic_bit(recipe.grease_quic_bit.expect("complete recipe"));
    config.cid_generator(move || Box::new(MeasuredConnectionIdGenerator { len: cid_len }));
    Ok(config)
}

/// The active profile requests zero; future measured profiles may request a
/// random CID length without inheriting the Chrome 157 zero-CID fingerprint.
#[derive(Debug, Clone, Copy)]
struct MeasuredConnectionIdGenerator {
    len: u8,
}

impl quinn::ConnectionIdGenerator for MeasuredConnectionIdGenerator {
    fn generate_cid(&mut self) -> quinn::ConnectionId {
        if self.len == 0 {
            return quinn::ConnectionId::new(&[]);
        }
        let bytes = rand::random::<[u8; 20]>();
        quinn::ConnectionId::new(&bytes[..usize::from(self.len)])
    }

    fn cid_len(&self) -> usize {
        usize::from(self.len)
    }

    fn cid_lifetime(&self) -> Option<Duration> {
        None
    }
}

/// Convenience for a caller that already retains exact held PEM bytes. A
/// provider should usually keep `PreparedQuicClient` instead of raw key PEM.
#[allow(clippy::too_many_arguments)]
pub async fn connect_from_held(
    peer: SocketAddr,
    tls_name: &str,
    outer_ca_pem: &[u8],
    device_cert_pem: &[u8],
    device_key_pem: &[u8],
    socket: UdpSocket,
    timeout: Duration,
    lifetime_anchor: Arc<dyn Send + Sync>,
) -> anyhow::Result<HeldQuicConnection> {
    PreparedQuicClient::from_held(outer_ca_pem, device_cert_pem, device_key_pem)?
        .connect(peer, tls_name, socket, timeout, lifetime_anchor)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct DropFlag(Arc<AtomicBool>);
    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[test]
    fn held_quic_crypto_refuses_missing_or_changed_credentials_before_io() {
        let cert = rcgen::generate_simple_self_signed(vec!["relay.test".into()]).unwrap();
        let ca = cert.cert.pem();
        let key = cert.key_pair.serialize_pem();
        assert!(
            PreparedQuicClient::from_held(ca.as_bytes(), ca.as_bytes(), key.as_bytes()).is_ok()
        );
        assert!(PreparedQuicClient::from_held(b"", ca.as_bytes(), key.as_bytes()).is_err());
        assert!(PreparedQuicClient::from_held(b"not a CA", ca.as_bytes(), key.as_bytes()).is_err());
        assert!(
            PreparedQuicClient::from_held(ca.as_bytes(), b"not a cert", key.as_bytes()).is_err()
        );
        assert!(PreparedQuicClient::from_held(ca.as_bytes(), ca.as_bytes(), b"not a key").is_err());
        assert!(PreparedQuicClient::from_held(
            &vec![b'X'; MAX_HELD_PEM + 1],
            ca.as_bytes(),
            key.as_bytes()
        )
        .is_err());
    }

    #[test]
    fn held_quic_keeps_signed_dns_and_ip_identities_distinct() {
        let cert =
            rcgen::generate_simple_self_signed(vec!["relay.test".into(), "192.0.2.11".into()])
                .unwrap();
        let ca = cert.cert.pem();
        let key = cert.key_pair.serialize_pem();
        let prepared =
            PreparedQuicClient::from_held(ca.as_bytes(), ca.as_bytes(), key.as_bytes()).unwrap();
        for (name, send_sni) in [("relay.test", true), ("192.0.2.11", false)] {
            let authority =
                crate::relay_endpoint_policy::transport_authority_for_host(name, "QUIC SNI")
                    .unwrap();
            assert_eq!(authority.send_sni, send_sni);
            assert_eq!(prepared.fresh_tls_config(&authority).enable_sni, send_sni);
            assert!(prepared.fresh_config(&authority).is_ok());
        }
        assert!(crate::relay_endpoint_policy::transport_authority_for_host(
            "invalid TLS name with space",
            "QUIC SNI"
        )
        .is_err());
    }

    #[tokio::test]
    async fn scoped_reactor_cancels_and_keeps_filter_anchor_until_actual_drop() {
        let anchor_dropped = Arc::new(AtomicBool::new(false));
        let task_dropped = Arc::new(AtomicBool::new(false));
        let anchor: Arc<dyn Send + Sync> = Arc::new(DropFlag(anchor_dropped.clone()));
        let (closing, _) = watch::channel(false);
        let scope = ScopedRuntime(Arc::new(ScopeInner {
            _anchor: anchor,
            closing,
        }));
        let owner = ReactorOwner(scope.0.clone());
        let marker = DropFlag(task_dropped.clone());
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        quinn::Runtime::spawn(
            &scope,
            Box::pin(async move {
                let _marker = marker;
                let _ = ready_tx.send(());
                std::future::pending::<()>().await;
            }),
        );
        ready_rx.await.unwrap();
        drop(owner);
        tokio::time::timeout(Duration::from_secs(1), async {
            while !task_dropped.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(!anchor_dropped.load(Ordering::SeqCst));
        drop(scope);
        assert!(anchor_dropped.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn held_quic_refuses_bad_peer_before_network_io() {
        let cert = rcgen::generate_simple_self_signed(vec!["relay.test".into()]).unwrap();
        let ca = cert.cert.pem();
        let key = cert.key_pair.serialize_pem();
        let prepared =
            PreparedQuicClient::from_held(ca.as_bytes(), ca.as_bytes(), key.as_bytes()).unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let anchor: Arc<dyn Send + Sync> = Arc::new(());
        let bad_peer = prepared
            .connect(
                "127.0.0.1:0".parse().unwrap(),
                "relay.test",
                socket,
                Duration::from_secs(1),
                anchor.clone(),
            )
            .await
            .err()
            .unwrap();
        assert!(bad_peer.to_string().contains("peer or deadline refused"));
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let bad_name = prepared
            .connect(
                "127.0.0.1:443".parse().unwrap(),
                "invalid TLS name with space",
                socket,
                Duration::from_secs(1),
                anchor,
            )
            .await
            .err()
            .unwrap();
        assert!(bad_name.to_string().contains("invalid QUIC SNI"));
    }

    #[tokio::test]
    async fn prefirst_poll_cancel_drops_reactor_without_running_it() {
        let anchor_dropped = Arc::new(AtomicBool::new(false));
        let task_dropped = Arc::new(AtomicBool::new(false));
        let polled = Arc::new(AtomicBool::new(false));
        let anchor: Arc<dyn Send + Sync> = Arc::new(DropFlag(anchor_dropped.clone()));
        let (closing, _) = watch::channel(false);
        let scope = ScopedRuntime(Arc::new(ScopeInner {
            _anchor: anchor,
            closing,
        }));
        let owner = ReactorOwner(scope.0.clone());
        drop(owner);
        let marker = DropFlag(task_dropped.clone());
        let seen = polled.clone();
        quinn::Runtime::spawn(
            &scope,
            Box::pin(async move {
                let _marker = marker;
                seen.store(true, Ordering::SeqCst);
            }),
        );
        drop(scope);
        tokio::time::timeout(Duration::from_secs(1), async {
            while !anchor_dropped.load(Ordering::SeqCst) || !task_dropped.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(!polled.load(Ordering::SeqCst));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn delayed_reactor_destructor_retains_filter_anchor() {
        struct SlowDrop {
            started: Arc<AtomicBool>,
            finished: Arc<AtomicBool>,
            anchor_dropped: Arc<AtomicBool>,
        }
        impl Drop for SlowDrop {
            fn drop(&mut self) {
                self.started.store(true, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(80));
                assert!(!self.anchor_dropped.load(Ordering::SeqCst));
                self.finished.store(true, Ordering::SeqCst);
            }
        }
        let anchor_dropped = Arc::new(AtomicBool::new(false));
        let started = Arc::new(AtomicBool::new(false));
        let finished = Arc::new(AtomicBool::new(false));
        let anchor: Arc<dyn Send + Sync> = Arc::new(DropFlag(anchor_dropped.clone()));
        let (closing, _) = watch::channel(false);
        let scope = ScopedRuntime(Arc::new(ScopeInner {
            _anchor: anchor,
            closing,
        }));
        let owner = ReactorOwner(scope.0.clone());
        let marker = SlowDrop {
            started: started.clone(),
            finished: finished.clone(),
            anchor_dropped: anchor_dropped.clone(),
        };
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        quinn::Runtime::spawn(
            &scope,
            Box::pin(async move {
                let _marker = marker;
                let _ = ready_tx.send(());
                std::future::pending::<()>().await;
            }),
        );
        ready_rx.await.unwrap();
        drop(owner);
        drop(scope);
        tokio::time::timeout(Duration::from_secs(1), async {
            while !started.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(!anchor_dropped.load(Ordering::SeqCst));
        tokio::time::timeout(Duration::from_secs(1), async {
            while !finished.load(Ordering::SeqCst) || !anchor_dropped.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[test]
    fn preauth_classifier_has_exact_transport_allowlist() {
        assert_eq!(
            pre_auth_transport_failure(&anyhow::Error::new(OuterHandshakeFailure::Deadline)),
            Some(true)
        );
        assert_eq!(
            pre_auth_transport_failure(&anyhow::Error::new(OuterHandshakeFailure::Connection(
                quinn::ConnectionError::TimedOut
            ))),
            Some(true),
        );
        for error in [
            quinn::ConnectionError::Reset,
            quinn::ConnectionError::VersionMismatch,
        ] {
            assert_eq!(
                pre_auth_transport_failure(&anyhow::Error::new(OuterHandshakeFailure::Connection(
                    error
                ))),
                Some(false)
            );
        }
        assert_eq!(
            pre_auth_transport_failure(&anyhow::Error::new(quinn::ConnectionError::TimedOut)),
            None
        );
        assert_eq!(
            pre_auth_transport_failure(&anyhow::Error::new(OuterHandshakeFailure::Connection(
                quinn::ConnectionError::LocallyClosed
            ))),
            None
        );
        assert_eq!(
            pre_auth_transport_failure(&anyhow::Error::new(rustls::Error::General(
                "auth refused".into()
            ))),
            None
        );
        assert_eq!(
            pre_auth_transport_failure(&anyhow::Error::new(io::Error::from(
                io::ErrorKind::ConnectionRefused
            ))),
            None
        );
        assert_eq!(
            pre_auth_transport_failure(&anyhow::Error::new(io::Error::from(
                io::ErrorKind::TimedOut
            ))),
            None
        );
        assert_eq!(
            pre_auth_transport_failure(&anyhow::anyhow!("H3 application refused")),
            None
        );
    }

    #[tokio::test]
    async fn preauth_classifier_rejects_unmarked_h3_response_deadline() {
        let elapsed = tokio::time::timeout(Duration::from_millis(1), std::future::pending::<()>())
            .await
            .err()
            .unwrap();
        assert_eq!(pre_auth_transport_failure(&elapsed.into()), None);
    }

    #[test]
    fn endpoint_recipe_selects_measured_flags_and_refuses_missing_identity() {
        let stable = enrolled_quic_endpoint_config_for_selection(Some(
            aegis_chrome_profile::active_browser_profile_id(),
        ))
        .expect("stable selected endpoint");
        assert!(format!("{stable:?}").contains("grease_quic_bit: false"));
        assert!(enrolled_quic_endpoint_config_for_selection(Some("chrome-999-unknown")).is_err());

        let mut synthetic = aegis_chrome_profile::chrome_stable().clone();
        synthetic.quic.transport.grease_quic_bit = Some(true);
        synthetic.quic.transport.source_connection_id_length = Some(8);
        let alternate = enrolled_quic_endpoint_config_for_profile(&synthetic)
            .expect("synthetic complete endpoint recipe");
        assert!(format!("{alternate:?}").contains("grease_quic_bit: true"));
        let mut cid = MeasuredConnectionIdGenerator { len: 8 };
        assert_eq!(
            quinn::ConnectionIdGenerator::generate_cid(&mut cid).len(),
            8
        );

        synthetic.quic.transport.version_information = None;
        assert!(enrolled_quic_endpoint_config_for_profile(&synthetic).is_err());
    }

    #[cfg(feature = "chrome-like-quic")]
    #[test]
    fn held_signed_chrome_id_refuses_before_credentials_or_socket() {
        let error = PreparedQuicClient::from_held_for_backend_selection(
            &[],
            &[],
            &[],
            aegis_core::RelayTlsBackend::ChromeLikeExperimental,
            Some("chrome-999-unknown"),
        )
        .err()
        .expect("unknown browser ID refusal");
        assert!(
            error
                .to_string()
                .contains("unsupported browser profile identity"),
            "{error}"
        );

        let cert = rcgen::generate_simple_self_signed(vec!["relay.test".into()]).unwrap();
        let ca = cert.cert.pem();
        let key = cert.key_pair.serialize_pem();
        let selected = aegis_chrome_profile::active_browser_profile_id();
        let prepared = PreparedQuicClient::from_held_for_backend_selection(
            ca.as_bytes(),
            ca.as_bytes(),
            key.as_bytes(),
            aegis_core::RelayTlsBackend::ChromeLikeExperimental,
            Some(selected),
        )
        .expect("one signed Chrome 157 identity for TLS and endpoint");
        assert_eq!(prepared.selected_id.as_deref(), Some(selected));
        assert!(prepared.chrome.as_ref().unwrap().config(true).is_ok());
        assert!(
            enrolled_quic_endpoint_config_for_selection(prepared.selected_id.as_deref()).is_ok()
        );
    }

    /// Packets after the ClientHello keep the fixed bit when the peer, like
    /// Chrome 157, did not send `0x2ab2`. A copy of a real peer datagram with
    /// that bit cleared never reaches the connection.
    #[tokio::test]
    async fn later_packets_keep_the_fixed_bit_and_a_cleared_bit_is_dropped() {
        use std::sync::atomic::AtomicU64;

        let _ = rustls::crypto::ring::default_provider().install_default();
        let rendered = format!("{:?}", enrolled_quic_endpoint_config());
        assert!(rendered.contains("grease_quic_bit: false"), "{rendered}");

        let rcgen::CertifiedKey { cert, key_pair } =
            rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let mut server_tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(key_pair.serialize_der()).into(),
            )
            .unwrap();
        server_tls.alpn_protocols = vec![b"bare".to_vec()];
        let server_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).unwrap();
        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(server_crypto));
        server_config.transport_config(Arc::new(quinn::TransportConfig::default()));
        let mut peer_config = quinn::EndpointConfig::default();
        peer_config.grease_quic_bit(false);
        let server_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let server_addr = server_socket.local_addr().unwrap();
        let server_endpoint = quinn::Endpoint::new(
            peer_config,
            Some(server_config),
            server_socket,
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap();
        let server = tokio::spawn(async move {
            let incoming = server_endpoint.accept().await.expect("server accept");
            let connection = incoming.await.expect("server handshake");
            let (mut send, mut recv) = connection.accept_bi().await.expect("server stream");
            let mut byte = [0u8; 1];
            recv.read_exact(&mut byte).await.expect("server read");
            send.write_all(&byte).await.expect("server write");
            send.finish().expect("server finish");
            let _ = send.stopped().await;
            tokio::time::sleep(Duration::from_secs(2)).await;
        });

        let proxy = Arc::new(
            tokio::net::UdpSocket::bind("127.0.0.1:0")
                .await
                .expect("proxy"),
        );
        let proxy_addr = proxy.local_addr().unwrap();
        let client_datagrams = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
        let last_from_peer = Arc::new(std::sync::Mutex::new(None::<Vec<u8>>));
        let client_addr = Arc::new(std::sync::Mutex::new(None::<std::net::SocketAddr>));
        let forward = Arc::new(AtomicBool::new(true));
        let forwarded_to_client = Arc::new(AtomicU64::new(0));
        let proxy_task = {
            let proxy = Arc::clone(&proxy);
            let client_datagrams = Arc::clone(&client_datagrams);
            let last_from_peer = Arc::clone(&last_from_peer);
            let client_addr = Arc::clone(&client_addr);
            let forward = Arc::clone(&forward);
            let forwarded_to_client = Arc::clone(&forwarded_to_client);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65_535];
                while forward.load(Ordering::Relaxed) {
                    let received =
                        tokio::time::timeout(Duration::from_millis(50), proxy.recv_from(&mut buf))
                            .await;
                    let Ok(Ok((len, from))) = received else {
                        continue;
                    };
                    let packet = buf[..len].to_vec();
                    if from == server_addr {
                        *last_from_peer.lock().expect("peer packet") = Some(packet.clone());
                        let dest = *client_addr.lock().expect("client addr");
                        if let Some(dest) = dest {
                            proxy
                                .send_to(&packet, dest)
                                .await
                                .expect("forward to client");
                            forwarded_to_client.fetch_add(1, Ordering::Relaxed);
                        }
                    } else {
                        *client_addr.lock().expect("client addr") = Some(from);
                        client_datagrams
                            .lock()
                            .expect("client datagrams")
                            .push(packet.clone());
                        proxy
                            .send_to(&packet, server_addr)
                            .await
                            .expect("forward to server");
                    }
                }
            })
        };

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let mut client_tls = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client_tls.alpn_protocols = vec![b"bare".to_vec()];
        let client_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap();
        let client_config = quinn::ClientConfig::new(Arc::new(client_crypto));
        let client_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut client_endpoint = quinn::Endpoint::new(
            enrolled_quic_endpoint_config(),
            None,
            client_socket,
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap();
        client_endpoint.set_default_client_config(client_config);
        let connection = tokio::time::timeout(
            Duration::from_secs(5),
            client_endpoint
                .connect(proxy_addr, "localhost")
                .expect("start connect"),
        )
        .await
        .expect("connect deadline")
        .expect("client handshake");
        let (mut send, mut recv) = connection.open_bi().await.expect("client stream");
        send.write_all(b"q").await.expect("client write");
        send.finish().expect("client finish");
        let mut echoed = [0u8; 1];
        tokio::time::timeout(Duration::from_secs(5), recv.read_exact(&mut echoed))
            .await
            .expect("echo deadline")
            .expect("echo");
        assert_eq!(echoed, *b"q");

        let recorded = client_datagrams.lock().expect("client datagrams").clone();
        let mut saw_initial = false;
        let mut saw_handshake = false;
        let mut saw_short = false;
        assert!(!recorded.is_empty(), "client sent no datagrams");
        for datagram in &recorded {
            for (kind, first) in quic_packet_headers(datagram) {
                assert_ne!(
                    first & 0x40,
                    0,
                    "fixed bit clear on a {kind} packet: {first:#04x}"
                );
                match kind {
                    "initial" => saw_initial = true,
                    "handshake" => saw_handshake = true,
                    "short" => saw_short = true,
                    _ => {}
                }
            }
        }
        assert!(
            saw_initial && saw_handshake && saw_short,
            "expected Initial, Handshake and a short header, got initial={saw_initial} handshake={saw_handshake} short={saw_short}"
        );
        let mut saw_initial_scid = false;
        for datagram in &recorded {
            if let Some(scid_len) = initial_scid_len(datagram) {
                saw_initial_scid = true;
                assert_eq!(
                    scid_len, 0,
                    "Chrome's completed H3 fetch uses a zero-length client source connection ID"
                );
            }
        }
        assert!(
            saw_initial_scid,
            "no Initial source connection ID was parsed"
        );

        forward.store(false, Ordering::Relaxed);
        tokio::time::timeout(Duration::from_secs(1), proxy_task)
            .await
            .expect("proxy stop deadline")
            .expect("proxy task");
        // Stopping the forwarder does not drain the client's UDP receive queue.
        // In particular, macOS may still have a forwarded PMTU probe pending.
        // Account for every forwarded datagram before attributing any change
        // in connection stats to our injection. No more forwarding can occur.
        let forwarded = forwarded_to_client.load(Ordering::Relaxed);
        tokio::time::timeout(Duration::from_secs(5), async {
            while connection.stats().udp_rx.datagrams < forwarded {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("drain forwarded peer datagrams");
        let before = connection.stats().udp_rx.datagrams;
        assert_eq!(before, forwarded, "account for every peer datagram");
        let original = last_from_peer
            .lock()
            .expect("peer packet")
            .clone()
            .expect("peer datagram");
        assert_eq!(
            quic_packet_headers(&original),
            vec![("short", original[0])],
            "inject one 1-RTT packet, not a coalesced handshake datagram"
        );
        assert_ne!(
            original[0] & 0x40,
            0,
            "peer datagram had no fixed bit to clear"
        );
        let mut cleared = original.clone();
        cleared[0] ^= 0x40;
        let dest = client_addr
            .lock()
            .expect("client addr")
            .expect("client address");
        proxy.send_to(&cleared, dest).await.expect("inject");
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            connection.stats().udp_rx.datagrams,
            before,
            "a datagram with the fixed bit clear reached the connection"
        );
        // A replay is sufficient: udp_rx counts datagrams delivered to the
        // connection before duplicate-packet rejection. This positive control
        // proves the same socket/address/CID still route to this connection;
        // the negative assertion must not pass merely because delivery broke.
        proxy
            .send_to(&original, dest)
            .await
            .expect("inject control");
        tokio::time::timeout(Duration::from_secs(5), async {
            while connection.stats().udp_rx.datagrams == before {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("unchanged datagram reaches the connection");
        assert_eq!(connection.stats().udp_rx.datagrams, before + 1);
        assert!(connection.close_reason().is_none());
        server.abort();
        client_endpoint.close(quinn::VarInt::from_u32(0), b"done");
    }
}

#[cfg(test)]
fn initial_scid_len(datagram: &[u8]) -> Option<usize> {
    let first = *datagram.first()?;
    if first & 0x80 == 0 || first & 0x30 != 0 {
        return None;
    }
    let mut pos = 5usize;
    let dcid_len = usize::from(*datagram.get(pos)?);
    pos = pos.checked_add(1 + dcid_len)?;
    let scid_len = usize::from(*datagram.get(pos)?);
    pos.checked_add(1 + scid_len)?;
    Some(scid_len)
}

/// Long-header packet boundaries from the cleartext length field, then one
/// short-header packet for whatever remains. Returns `(kind, first byte)`.
#[cfg(test)]
fn quic_packet_headers(datagram: &[u8]) -> Vec<(&'static str, u8)> {
    let mut headers = Vec::new();
    let mut offset = 0usize;
    while offset < datagram.len() {
        let first = datagram[offset];
        if first & 0x80 == 0 {
            headers.push(("short", first));
            break;
        }
        let kind = match first & 0x30 {
            0x00 => "initial",
            0x10 => "zero-rtt",
            0x20 => "handshake",
            _ => "retry",
        };
        headers.push((kind, first));
        let Some(next) = long_header_end(datagram, offset) else {
            break;
        };
        if next <= offset {
            break;
        }
        offset = next;
    }
    headers
}

#[cfg(test)]
fn long_header_end(datagram: &[u8], offset: usize) -> Option<usize> {
    let first = *datagram.get(offset)?;
    let mut pos = offset.checked_add(5)?;
    if pos > datagram.len() {
        return None;
    }
    let dcid_len = usize::from(*datagram.get(pos)?);
    pos = pos.checked_add(1 + dcid_len)?;
    let scid_len = usize::from(*datagram.get(pos)?);
    pos = pos.checked_add(1 + scid_len)?;
    if pos > datagram.len() {
        return None;
    }
    if first & 0x30 == 0x00 {
        let token_len = quic_varint(datagram, &mut pos)?;
        pos = pos.checked_add(usize::try_from(token_len).ok()?)?;
    } else if first & 0x30 == 0x30 {
        return None;
    }
    let payload_len = quic_varint(datagram, &mut pos)?;
    pos.checked_add(usize::try_from(payload_len).ok()?)
}

#[cfg(test)]
fn quic_varint(input: &[u8], pos: &mut usize) -> Option<u64> {
    let first = *input.get(*pos)?;
    let len = 1usize << (first >> 6);
    let bytes = input.get(*pos..pos.checked_add(len)?)?;
    let mut raw = 0u64;
    for byte in bytes {
        raw = (raw << 8) | u64::from(*byte);
    }
    *pos += len;
    Some(raw & ((1u64 << (8 * len - 2)) - 1))
}

#[cfg(test)]
#[path = "prepared_enrolled_quic_live_tests.rs"]
mod live_tests;
