//! Bind the shared checks to the production relay connectors.
use aegis_client::connection::{
    diagnostics::diagnose,
    wire::{Refusal, Report},
};
use aegis_core::{RelaySettings, TunnelTransportFamily as Family};

#[cfg(not(target_os = "android"))]
pub(crate) async fn cli(path: &std::path::Path) -> anyhow::Result<()> {
    let path = crate::config::expand_tilde(path);
    let installed = std::path::Path::new("/etc/aegis/client/aegis.toml");
    let path = if cfg!(target_os = "linux")
        && path == std::path::Path::new("aegis.toml")
        && !path.exists()
    {
        installed
    } else {
        &path
    };
    let config = crate::config::load_config(path);
    let mut report = run(config.as_ref().ok().map(|cfg| &cfg.relay)).await;
    report.server_ipv6 = crate::profile::relay_ipv6::server_ipv6();
    if let Err(error) = config {
        // Match only the loader's fixed stage. Never serialize its cause.
        let refusal = match error.to_string().as_str() {
            "config_file_access_rejected" => Refusal::ConfigAccess,
            "config_encoding_invalid" => Refusal::ConfigEncoding,
            "config_parse_invalid" => Refusal::ConfigParse,
            _ => Refusal::ConfigValidation,
        };
        for row in &mut report.diagnostics_v1 {
            if row.refusal_site == Some(Refusal::ConfigLoad) {
                row.refusal_site = Some(refusal);
            }
        }
    }
    println!("{}", serde_json::to_string(&report)?);
    Ok(())
}

pub(crate) async fn run(settings: Option<&RelaySettings>) -> Report {
    diagnose(settings, |family, selected| async move {
        let cfg = &selected;
        super::check_browser_profile_attempt(cfg, family).map_err(|_| Refusal::ProfileAdmission)?;
        if family == Family::MasqueDerived {
            let addr = cfg
                .masque_server
                .as_deref()
                .unwrap_or(&cfg.server)
                .parse()
                .map_err(|_| Refusal::EndpointParse)?;
            let authority = super::masque::masque_transport_authority(cfg)
                .map_err(|_| Refusal::QuicAuthority)?;
            let config = if cfg.inner_tls.is_some() {
                super::masque_crypto::enrolled_h3_client_config(cfg, &authority)
            } else {
                super::masque_crypto::masque_quic_client_config(cfg, &authority)
            }
            .map_err(|_| Refusal::QuicConfig)?;
            let mut endpoint =
                super::masque::masque_client_endpoint(addr, cfg).map_err(|_| Refusal::QuicBind)?;
            endpoint.set_default_client_config(config);
            let conn = endpoint
                .connect(addr, &authority.authority_host)
                .map_err(|_| Refusal::QuicConnect)?
                .await
                .map_err(|_| Refusal::QuicHandshake)?;
            conn.close(0u32.into(), b"");
            return Ok(());
        }
        let authority = super::relay_transport_authority(cfg).map_err(|_| Refusal::TlsAuthority)?;
        let tcp = super::geneva_outer::connect(cfg)
            .await
            .map_err(|_| Refusal::TcpConnect)?;
        if cfg.inner_tls.is_some() {
            let connector =
                super::secure::explicit_outer_tls(cfg).map_err(|_| Refusal::TlsConfig)?;
            let tls = connector
                .connect(authority.tls_server_name, tcp)
                .await
                .map_err(|_| Refusal::TlsHandshake)?;
            super::tls_backend::require_accepted_ech(cfg, tls.ech_status())
                .map_err(|_| Refusal::EchRejected)?;
            return (tls.alpn_protocol() == Some(b"h2"))
                .then_some(())
                .ok_or(Refusal::AlpnMismatch);
        }
        let alpn = match family {
            Family::GrpcStream | Family::GrpcDatagram => vec![b"h2".to_vec()],
            Family::HttpsWs => vec![b"http/1.1".to_vec()],
            _ => vec![],
        };
        let (_, negotiated) = super::tls_backend::connect_tls_with_negotiated_alpn(
            cfg,
            tcp,
            authority.tls_server_name,
            &authority.authority_host,
            &alpn,
            authority.send_sni,
        )
        .await
        .map_err(|_| Refusal::TlsHandshake)?;
        if matches!(family, Family::GrpcStream | Family::GrpcDatagram)
            && negotiated.as_deref() != Some(b"h2")
        {
            return Err(Refusal::AlpnMismatch);
        }
        Ok(())
    })
    .await
}

#[cfg(target_os = "linux")]
pub(crate) fn serve(settings: &RelaySettings) {
    use std::os::{
        linux::net::SocketAddrExt,
        unix::net::{SocketAddr, UnixListener},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // Abstract socket, no stale files. Only a privileged local helper can read.
    if std::env::var_os("INVOCATION_ID").is_none() {
        return;
    }
    let Ok(addr) = SocketAddr::from_abstract_name(b"frivane.connection.v1") else {
        return;
    };
    let Ok(listener) = UnixListener::bind_addr(&addr) else {
        return;
    };
    if listener.set_nonblocking(true).is_err() {
        return;
    }
    let Ok(listener) = tokio::net::UnixListener::from_std(listener) else {
        return;
    };
    tokio::spawn(async {
        loop {
            let network = tokio::task::spawn_blocking(uplink).await.ok().flatten();
            aegis_client::connection::network_changed(network);
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        }
    });
    let settings = settings.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            if !stream.peer_cred().is_ok_and(|cred| cred.uid() == 0) {
                continue;
            }
            let command =
                tokio::time::timeout(std::time::Duration::from_secs(3), stream.read_u8()).await;
            let data = match command {
                Ok(Ok(b'S')) => {
                    serde_json::to_vec(&aegis_client::connection::connection_status_v1())
                }
                Ok(Ok(b'D')) => {
                    // The desktop text view reads the installer's IPv6 record here.
                    let mut report = run(Some(&settings)).await;
                    report.server_ipv6 = crate::profile::relay_ipv6::server_ipv6();
                    serde_json::to_vec(&report)
                }
                _ => continue,
            };
            if let Ok(data) = data {
                let _ = tokio::time::timeout(
                    std::time::Duration::from_secs(1),
                    stream.write_all(&data),
                )
                .await;
            }
        }
    });
}

#[cfg(target_os = "linux")]
fn uplink() -> Option<aegis_client::connection::wire::Network> {
    use aegis_client::connection::wire::Network;
    let table = std::fs::read_to_string("/proc/net/route").ok()?;
    let (_, name) = table
        .lines()
        .filter_map(|row| {
            let cols: Vec<_> = row.split_whitespace().collect();
            if cols.get(1) != Some(&"00000000")
                || cols.get(7) != Some(&"00000000")
                || cols[0] == "aegis-tun0"
            {
                return None;
            }
            Some((cols[6].parse::<u32>().ok()?, cols[0]))
        })
        .min()?;
    let dir = std::path::Path::new("/sys/class/net").join(name);
    if dir.join("wireless").exists() || dir.join("phy80211").exists() {
        Some(Network::Wifi)
    } else if name.starts_with("ww") || name.starts_with("rmnet") {
        Some(Network::Mobile)
    } else if dir.join("device").exists()
        && std::fs::read_to_string(dir.join("type")).ok()?.trim() == "1"
    {
        Some(Network::Ethernet)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_client::connection::wire::Transport;
    use std::sync::Arc;

    #[tokio::test]
    async fn real_local_handshakes_and_safe_export() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let ca = dir.path().join("ca.pem");
        std::fs::write(&ca, cert.cert.pem()).unwrap();
        let tls = |alpn: &[u8]| {
            let mut server = rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.cert.der().clone()],
                    rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der())
                        .into(),
                )
                .unwrap();
            server.alpn_protocols = vec![alpn.to_vec()];
            server
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls(b"h2")));
        let quic = quinn::Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(
                quinn::crypto::rustls::QuicServerConfig::try_from(tls(b"h3")).unwrap(),
            )),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let cfg = RelaySettings {
            server: listener.local_addr().unwrap().to_string(),
            server_name: "localhost".into(),
            masque_server: Some(quic.local_addr().unwrap().to_string()),
            ca_cert: Some(ca.clone()),
            masque_ca_cert: Some(ca),
            tls_backend: aegis_core::config_types::RelayTlsBackend::Rustls,
            transport_priority: vec![Family::GrpcStream, Family::MasqueDerived],
            auth_token: "never-share-this".into(),
            ..Default::default()
        };
        let tcp = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let _ = acceptor.accept(stream).await;
        });
        let udp = tokio::spawn(async move {
            if let Some(incoming) = quic.accept().await {
                if let Ok(conn) = incoming.await {
                    conn.closed().await;
                }
            }
        });
        let report = run(Some(&cfg)).await;
        tcp.abort();
        udp.abort();
        let json = serde_json::to_string(&report).unwrap();
        for bad in ["127.0.0.1", "localhost", "never-share-this", "ca.pem"] {
            assert!(!json.contains(bad));
        }
        for t in [Transport::GrpcStream, Transport::Quic] {
            let result = report
                .diagnostics_v1
                .iter()
                .find(|r| r.transport == Some(t))
                .unwrap();
            assert_eq!(result.refusal_site, None, "{t:?}");
        }
    }
}
