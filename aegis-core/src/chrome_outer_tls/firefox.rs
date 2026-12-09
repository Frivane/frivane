//! Explicit laboratory Firefox TLS over the existing authenticated driver.
use super::*;
use aegis_family_firefox::{apply::AppliedTls, bindings::PreparedContext};

#[derive(Clone)]
pub struct FirefoxOuterConnector {
    inner: ChromeOuterConnector,
}

impl FirefoxOuterConnector {
    /// A laboratory selection must already have been admitted by the client
    /// catalog. It never changes the release or default constructors.
    pub fn new(
        roots: rustls::RootCertStore,
        alpn: &[Vec<u8>],
        plan: AppliedTls,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(
            plan.plan().transport == aegis_browser_profile::Transport::Tcp,
            "TCP TLS driver requires a TCP Firefox plan"
        );
        anyhow::ensure!(!roots.is_empty(), "explicit outer TLS roots required");
        anyhow::ensure!(!alpn.is_empty(), "outer ALPN list required");
        alpn_wire(alpn)?;
        let verifier = WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(rustls::crypto::ring::default_provider()),
        )
        .build()
        .map_err(|_| anyhow::anyhow!("explicit outer TLS roots refused"))?;
        let config = Arc::new(Config {
            firefox: Some(plan),
            #[cfg(feature = "external-identity")]
            external: None,
            verifier,
            alpn: alpn.to_vec(),
            ech_config_list: None,
            profile: aegis_chrome_profile::chrome_stable(),
        });
        let probe = ServerName::try_from("outer.invalid").expect("static DNS name");
        Session::new(&config, &probe)?;
        Ok(Self {
            inner: ChromeOuterConnector { config },
        })
    }
    pub async fn connect<IO>(
        &self,
        name: ServerName<'static>,
        io: IO,
    ) -> io::Result<ChromeTlsStream<IO>>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        self.inner.connect(name, io).await
    }
}

pub(super) fn new_session(config: &Config, name: &ServerName<'static>) -> anyhow::Result<Session> {
    let plan = config
        .firefox
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("Firefox TLS plan missing"))?;
    let ctx = PreparedContext::new(plan.clone(), &config.alpn).map_err(anyhow::Error::msg)?;
    let session = ctx
        .new_session(matches!(name, ServerName::DnsName(_)))
        .map_err(anyhow::Error::msg)?;
    Session::from_prepared(
        config,
        name,
        ContextOwner(ctx.into_raw()),
        Some(SslOwner(session.into_raw())),
    )
}
