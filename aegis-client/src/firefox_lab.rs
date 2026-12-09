//! Explicit Firefox laboratory selection over the authenticated TLS/H2 path.
//! This API does not participate in release bundles or change the default.
use aegis_browser_catalog::firefox_lab::{select_firefox_lab, FirefoxLabSelection};
use aegis_browser_profile::{FamilyRules, H2Plan, RequestKind, Transport};
use aegis_core::chrome_outer_tls::{ChromeTlsStream, FirefoxOuterConnector};
use aegis_family_firefox::{apply::AppliedTls, FirefoxRules};

#[path = "firefox_quic.rs"]
mod quic;

#[derive(Clone)]
pub struct FirefoxLabClient {
    selected: FirefoxLabSelection,
    tls: FirefoxOuterConnector,
    h2: H2Plan,
    roots: rustls::RootCertStore,
}

impl FirefoxLabClient {
    /// Both the exact content ID and the laboratory opt-in are required.
    /// A signed release BrowserProfileId cannot authorize this constructor.
    pub fn new(
        id: &str,
        allow_unqualified: bool,
        roots: rustls::RootCertStore,
    ) -> anyhow::Result<Self> {
        let selected = select_firefox_lab(id, allow_unqualified).map_err(anyhow::Error::msg)?;
        let os = aegis_browser_profile::ClientOs::host()
            .ok_or_else(|| anyhow::anyhow!("Firefox laboratory OS is unsupported"))?;
        anyhow::ensure!(
            FirefoxRules::allowed_on(os) != aegis_browser_profile::OsAdmission::Refused,
            "Firefox family refuses this OS"
        );
        let p = selected.profile();
        let plan = AppliedTls::new(FirefoxRules::tls_plan(p, Transport::Tcp))
            .map_err(anyhow::Error::msg)?;
        let alpn = p
            .tls
            .hello
            .alpn
            .iter()
            .map(|name| name.as_bytes().to_vec())
            .collect::<Vec<_>>();
        let tls = FirefoxOuterConnector::new(roots.clone(), &alpn, plan)?;
        let h2 = FirefoxRules::h2_plan(p, RequestKind::FetchPost);
        aegis_web_carrier::firefox_profile_h2_builder(&h2)?;
        Ok(Self {
            selected,
            tls,
            h2,
            roots,
        })
    }

    /// Capture gaps remain visible even after all stack limits are applied.
    pub fn not_captured(&self) -> &[String] {
        &self.selected.profile().not_captured
    }

    pub fn remaining_violations(&self) -> Result<Vec<&'static str>, &'static str> {
        aegis_family_firefox::apply::remaining_violations(self.selected.profile())
    }

    pub fn id(&self) -> &'static str {
        self.selected.id()
    }

    pub async fn connect_tls<IO>(
        &self,
        name: rustls::pki_types::ServerName<'static>,
        io: IO,
    ) -> std::io::Result<ChromeTlsStream<IO>>
    where
        IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        self.tls.connect(name, io).await
    }

    /// The caller drives the returned connection as with stock h2. Request
    /// identity still requires the separate capture campaign; this laboratory
    /// API supplies the measured connection and pseudo-header plan only.
    pub async fn connect_h2<IO>(
        &self,
        name: rustls::pki_types::ServerName<'static>,
        io: IO,
    ) -> std::io::Result<(
        h2::client::SendRequest<bytes::Bytes>,
        h2::client::Connection<ChromeTlsStream<IO>, bytes::Bytes>,
    )>
    where
        IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let stream = self.connect_tls(name, io).await?;
        if stream.alpn_protocol() != Some(b"h2".as_slice()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Firefox H2 ALPN not negotiated",
            ));
        }
        aegis_web_carrier::firefox_h2_handshake(stream, &self.h2).await
    }

    pub fn prepare_request<B>(&self, request: &mut http::Request<B>) -> Result<(), &'static str> {
        aegis_family_firefox::apply::h2_request(&self.h2, request)
    }

    /// Validate the complete transport recipe before constructing an endpoint.
    pub fn check_quic_support(&self) -> Result<(), &'static str> {
        aegis_family_firefox::apply::check_quic_support(&FirefoxRules::quic_plan(
            self.selected.profile(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_browser_catalog::firefox_lab::FIREFOX_160_LAB_ID;
    #[test]
    fn firefox_client_requires_lab_flag_and_applies_quic() {
        let roots = rustls::RootCertStore::empty();
        let error = FirefoxLabClient::new(FIREFOX_160_LAB_ID, false, roots.clone())
            .err()
            .unwrap();
        assert!(error.to_string().contains("laboratory flag"));
        assert!(FirefoxLabClient::new("firefox-160.0-unknown", true, roots.clone()).is_err());
        let cert = rcgen::generate_simple_self_signed(vec!["outer.invalid".into()]).unwrap();
        let mut roots = roots;
        roots.add(cert.cert.der().clone()).unwrap();
        let client = FirefoxLabClient::new(FIREFOX_160_LAB_ID, true, roots).unwrap();
        assert_eq!(client.id(), FIREFOX_160_LAB_ID);
        assert!(client.check_quic_support().is_ok());
        assert!(client.quic_configs().is_ok());
    }
}

#[cfg(test)]
#[path = "firefox_quic_tests.rs"]
mod quic_tests;
