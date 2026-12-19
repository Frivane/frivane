//! Live private broker TLS checks, using the product's explicit relay provider.
use crate::carrier::local_auth_tests::IdentityFixture;
use std::{sync::Arc, time::Duration};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{rustls, TlsAcceptor, TlsConnector};

pub(super) fn acceptor(fixture: &IdentityFixture) -> anyhow::Result<TlsAcceptor> {
    acceptor_with(fixture, aegis_core::tls_provider::relay())
}

fn acceptor_with(
    fixture: &IdentityFixture,
    provider: Arc<rustls::crypto::CryptoProvider>,
) -> anyhow::Result<TlsAcceptor> {
    use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(
            CertificateDer::pem_file_iter(&fixture.outer_ca)?.collect::<Result<Vec<_>, _>>()?,
            PrivateKeyDer::from_pem_file(fixture.directory.path().join("outer.key"))?,
        )?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}

fn hybrid(state: &rustls::CommonState, side: &str) {
    let group = state.negotiated_key_exchange_group().map(|g| g.name());
    eprintln!("private broker {side}: {group:?}");
    assert_eq!(group, Some(rustls::NamedGroup::X25519MLKEM768));
    assert_eq!(
        state.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    assert_eq!(state.handshake_kind(), Some(rustls::HandshakeKind::Full));
}

pub(super) async fn handshake(
    connector: TlsConnector,
    fixture: &IdentityFixture,
) -> anyhow::Result<()> {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let acceptor = acceptor(fixture)?;
        let client = async {
            let tcp = TcpStream::connect(listener.local_addr()?).await?;
            super::broker_tls::connect(&connector, "site.test".try_into()?, tcp)
                .await
                .map_err(anyhow::Error::from)
        };
        let server = async {
            let (tcp, _) = listener.accept().await?;
            acceptor.accept(tcp).await.map_err(anyhow::Error::from)
        };
        let (client, server) = tokio::try_join!(client, server)?;
        // Observe both peers before asserting, including in the causal RED.
        eprintln!(
            "private broker groups: client={:?}, server={:?}",
            client
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|g| g.name()),
            server
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|g| g.name())
        );
        hybrid(client.get_ref().1, "client");
        hybrid(server.get_ref().1, "server");
        anyhow::Ok(())
    })
    .await?
}

#[cfg(feature = "sfu-media-vp8")]
#[tokio::test]
async fn broker_tls_held_pem_negotiates_hybrid() -> anyhow::Result<()> {
    let fixture = IdentityFixture::new()?;
    let ca = std::fs::read(&fixture.outer_ca)?;
    let connector = super::broker_tls::from_held_pem(&ca)?;
    handshake(connector, &fixture).await
}

#[tokio::test]
async fn broker_tls_refuses_classical_before_admission() -> anyhow::Result<()> {
    let fixture = IdentityFixture::new()?;
    let connector = super::broker_tls::from_roots(aegis_core::secure_channel::load_trust_roots(
        &fixture.outer_ca,
    )?)?;
    handshake(connector.clone(), &fixture).await?;
    let mut classic = rustls::crypto::ring::default_provider();
    classic.kx_groups = vec![rustls::crypto::ring::kx_group::X25519];
    let acceptor = acceptor_with(&fixture, Arc::new(classic))?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let tcp = TcpStream::connect(listener.local_addr()?).await?;
    let (peer, _) = listener.accept().await?;
    let name = "site.test".try_into()?;
    let (client, server) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(
            super::broker_tls::connect(&connector, name, tcp),
            acceptor.accept(peer)
        )
    })
    .await?;
    assert_eq!(
        client.unwrap_err().kind(),
        std::io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        server?
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .unwrap()
            .name(),
        rustls::NamedGroup::X25519
    );
    Ok(())
}
