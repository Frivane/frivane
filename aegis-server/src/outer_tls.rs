//! Explicit configuration boundary for the main TCP listener's ECH support.
use serde::Deserialize;
use std::path::PathBuf;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EchSettings {
    pub key_file: PathBuf,
    pub public_name: String,
    pub public_cert: PathBuf,
    pub public_key: PathBuf,
}

pub fn deserialize_ech<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<EchSettings>, D::Error> {
    let value = Option::<EchSettings>::deserialize(deserializer)?;
    if value.is_some() && !cfg!(feature = "server-ech") {
        return Err(serde::de::Error::custom(
            "server ECH requires the explicit server-ech build feature",
        ));
    }
    Ok(value)
}

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub(crate) trait NegotiatedAlpn {
    fn alpn_protocol(&self) -> Option<&[u8]>;
}

impl<S> NegotiatedAlpn for tokio_rustls::server::TlsStream<S> {
    fn alpn_protocol(&self) -> Option<&[u8]> {
        self.get_ref().1.alpn_protocol()
    }
}

#[derive(Clone)]
pub(crate) enum Acceptor {
    Rustls(tokio_rustls::TlsAcceptor),
    #[cfg(feature = "server-ech")]
    Ech(aegis_ech_server::Acceptor),
}

impl Acceptor {
    pub(crate) fn new(cfg: &crate::config::ServerConfig) -> anyhow::Result<Self> {
        if let Some(ech) = &cfg.transport.ech {
            #[cfg(feature = "server-ech")]
            return Ok(Self::Ech(aegis_ech_server::Acceptor::new(
                &cfg.cert,
                &cfg.key,
                &ech.public_cert,
                &ech.public_key,
                &ech.key_file,
                &ech.public_name,
            )?));
            #[cfg(not(feature = "server-ech"))]
            {
                let _ = ech;
                anyhow::bail!("server ECH requires the explicit server-ech build feature");
            }
        }
        Ok(Self::Rustls(tokio_rustls::TlsAcceptor::from(
            crate::tls::load_server_config(&cfg.cert, &cfg.key)?,
        )))
    }

    pub(crate) async fn accept<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        io: S,
    ) -> anyhow::Result<Stream<S>> {
        match self {
            Self::Rustls(acceptor) => Ok(Stream::Rustls(Box::new(acceptor.accept(io).await?))),
            #[cfg(feature = "server-ech")]
            Self::Ech(acceptor) => {
                let stream = acceptor.accept(io).await?;
                tracing::debug!(event_code = "server_ech_accepted", "server ECH accepted");
                Ok(Stream::Ech(stream))
            }
        }
    }
}

pub(crate) enum Stream<S> {
    Rustls(Box<tokio_rustls::server::TlsStream<S>>),
    #[cfg(feature = "server-ech")]
    Ech(aegis_ech_server::TlsStream<S>),
}

impl<S: AsyncRead + AsyncWrite + Unpin> NegotiatedAlpn for Stream<S> {
    fn alpn_protocol(&self) -> Option<&[u8]> {
        match self {
            Self::Rustls(stream) => stream.get_ref().1.alpn_protocol(),
            #[cfg(feature = "server-ech")]
            Self::Ech(stream) => stream.alpn_protocol(),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Stream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Rustls(stream) => Pin::new(stream).poll_read(cx, buf),
            #[cfg(feature = "server-ech")]
            Self::Ech(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Stream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Rustls(stream) => Pin::new(stream).poll_write(cx, buf),
            #[cfg(feature = "server-ech")]
            Self::Ech(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Rustls(stream) => Pin::new(stream).poll_flush(cx),
            #[cfg(feature = "server-ech")]
            Self::Ech(stream) => Pin::new(stream).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Rustls(stream) => Pin::new(stream).poll_shutdown(cx),
            #[cfg(feature = "server-ech")]
            Self::Ech(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

#[cfg(test)]
#[path = "outer_tls_tests.rs"]
mod tests;
