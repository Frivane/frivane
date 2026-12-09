//! Explicit injection of an endpoint-owned native outer transport. No profile
//! or backend selection is changed; callers must opt in with apple-native.
use crate::prepared_outer_tls::{self, HeldH2Connection, HeldH2Driver};
use aegis_core::{
    h2_stream::H2Stream,
    https_bridge::{Credential, Purpose},
    secure_channel::grpc_io::GrpcIo,
    RelaySettings,
};
use aegis_web_carrier::OuterTls;
use anyhow::{ensure, Context};
use std::{net::SocketAddr, time::Duration};

/// The same held H2 carrier above a caller-injected native TLS transport. The
/// connector must already own the session's explicit roots and physical path
/// binding. Its returned stream is authenticated according to OuterTls.
/// Required ECH and qualified browser identities refuse before any dial.
/// This API uses the existing carrier H2 framing; it does not claim Safari H2.
pub async fn connect_h2_from_held(
    settings: &RelaySettings,
    credential: Option<&Credential>,
    purpose: Purpose,
    endpoint: SocketAddr,
    transport: &dyn OuterTls,
) -> anyhow::Result<HeldH2Connection> {
    ensure!(
        (1..=60_000).contains(&settings.connect_timeout_ms),
        "invalid native connect timeout"
    );
    ensure!(
        settings.inner_tls.is_some() && settings.ca_cert.is_some(),
        "explicit held identity required"
    );
    ensure!(
        settings.browser_profile_id.is_none(),
        "native transport is not a qualified browser profile"
    );
    ensure!(
        settings.ech_config_list.is_none() && settings.ech_config_list_base64.is_none(),
        "apple_native_ech_unavailable"
    );
    ensure!(
        settings.outer_geneva.is_none(),
        "native transport cannot apply outer Geneva"
    );
    ensure!(
        settings.server.parse::<SocketAddr>().ok() == Some(endpoint),
        "native endpoint differs from the held relay"
    );
    settings
        .validate_inner_tls_transport()
        .map_err(anyhow::Error::msg)?;
    let authority = crate::relay_endpoint_policy::relay_transport_authority(settings)?;
    let request = prepared_outer_tls::h2_carrier_request_from_held(settings, credential, purpose)?;
    tokio::time::timeout(Duration::from_millis(settings.connect_timeout_ms), async {
        let (tls, alpn) = transport.connect_endpoint(endpoint, authority.tls_server_name).await?;
        ensure!(alpn.as_deref() == Some(b"h2"), "secure carrier requires HTTP/2");
        let (mut client, connection) = prepared_outer_tls::secure_carrier_h2_builder()
            .handshake(tls).await?;
        let mut driver: HeldH2Driver = Box::pin(connection);
        let (response, send) = client.send_request(request, false)?;
        let response = tokio::select! {
            response = response => response?,
            terminal = &mut driver => anyhow::bail!("native H2 ended before response: {terminal:?}"),
        };
        ensure!(response.status() == http::StatusCode::OK, "native carrier response refused");
        ensure!(response.headers().get("content-type").is_some_and(|h| h == "application/grpc"),
            "native carrier content type refused");
        Ok(HeldH2Connection::from_native_parts(
            GrpcIo::new(H2Stream::new(send, response.into_body())), driver))
    }).await.context("native held carrier deadline exhausted")?
}
