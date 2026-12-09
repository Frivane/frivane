//! Chrome-class enrolled QUIC outer TLS (aegis-quic-boring), shared by the
//! binary relay and the held provider.
//!
//! The ClientHello is the profile's Chrome QUIC one, the same as MASQUE's.
//! What the rustls enrolled QUIC context enforced stays enforced: only the
//! explicit outer roots authenticate the relay (the rustls WebPKI verifier
//! runs in AWS-LC's certificate callback; no AWS-LC or platform store is
//! loaded), the dialed name or IP is the verified identity, TLS 1.3 only, the
//! device certificate answers the relay's CertificateRequest, and there is no
//! resumption, 0-RTT or key log. A configuration this stack cannot build is an
//! error; no rustls config is substituted.
//! The provider opts into the vendored Chrome-157 fresh Initial candidate.
//! Whole-flight equivalence is not claimed until the candidate is measured.

use aegis_quic_boring::session::client_config::ChromeQuicClientConfig;
use aegis_quic_boring::verify::{ClientIdentity, PeerVerifier};
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use std::sync::Arc;

const ALERT_BAD_CERTIFICATE: u8 = 42;
const ALERT_UNSUPPORTED_CERTIFICATE: u8 = 43;
const ALERT_CERTIFICATE_EXPIRED: u8 = 45;
const ALERT_UNKNOWN_CA: u8 = 48;

/// The rustls WebPKI verifier over the explicit roots.
struct ExplicitRoots(Arc<rustls::client::WebPkiServerVerifier>);

impl PeerVerifier for ExplicitRoots {
    fn verify(&self, chain: &[&[u8]], server_name: &str) -> Result<(), u8> {
        let name =
            ServerName::try_from(server_name.to_owned()).map_err(|_| ALERT_BAD_CERTIFICATE)?;
        let (leaf, intermediates) = chain.split_first().ok_or(ALERT_BAD_CERTIFICATE)?;
        let leaf = CertificateDer::from(leaf.to_vec());
        let intermediates = intermediates
            .iter()
            .map(|der| CertificateDer::from(der.to_vec()))
            .collect::<Vec<_>>();
        self.0
            .verify_server_cert(&leaf, &intermediates, &name, &[], UnixTime::now())
            .map_err(|error| match error {
                rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer) => {
                    ALERT_UNKNOWN_CA
                }
                rustls::Error::InvalidCertificate(
                    rustls::CertificateError::Expired | rustls::CertificateError::NotValidYet,
                ) => ALERT_CERTIFICATE_EXPIRED,
                _ => ALERT_BAD_CERTIFICATE,
            })?;
        // Authenticated, but Chrome-class TLS cannot finish with an Ed25519
        // key. This alert is sent only here (see `refusal`).
        if aegis_core::outer_tls_refusal::certificate_key_is_ed25519(&leaf) {
            return Err(ALERT_UNSUPPORTED_CERTIFICATE);
        }
        Ok(())
    }
}

/// The typed refusal behind a Chrome-class enrolled QUIC handshake error:
/// this client refused an authenticated Ed25519 leaf, which is terminal. A
/// close with `handshake_failure` before any certificate is not: a rustls
/// relay with an Ed25519 key sends one, and so can anyone on path
/// (`enrolled_quic_failure`), so it names no relay key.
pub fn refusal(
    error: &quinn::ConnectionError,
) -> Option<aegis_core::outer_tls_refusal::RelayOuterKeyNotChromeCompatible> {
    use aegis_core::outer_tls_refusal::RelayOuterKeyNotChromeCompatible as Refusal;
    match error {
        quinn::ConnectionError::TransportError(local)
            if local.code == quinn::TransportErrorCode::crypto(ALERT_UNSUPPORTED_CERTIFICATE) =>
        {
            Some(Refusal::Ed25519Leaf)
        }
        _ => None,
    }
}

/// Parsed explicit roots and device identity; each route attempt gets a
/// fresh QUIC config (and so a fresh AWS-LC context and token store).
pub struct PreparedChromeQuic {
    verifier: Arc<ExplicitRoots>,
    identity: ClientIdentity,
    profile: &'static aegis_chrome_profile::ChromeProfile,
    selected_id: Option<String>,
}

impl PreparedChromeQuic {
    pub fn new(
        roots: rustls::RootCertStore,
        certs: &[CertificateDer<'static>],
        key: &PrivateKeyDer<'static>,
    ) -> anyhow::Result<Self> {
        Self::new_for_profile_selection(roots, certs, key, None)
    }

    /// Only a catalog entry with a complete measured QUIC transport recipe
    /// may construct the enrolled outer handshake. The selected profile is
    /// retained across every fresh attempt, including its TLS and ALPN bytes.
    pub fn new_for_profile_selection(
        roots: rustls::RootCertStore,
        certs: &[CertificateDer<'static>],
        key: &PrivateKeyDer<'static>,
        selected_id: Option<&str>,
    ) -> anyhow::Result<Self> {
        let profile =
            aegis_chrome_profile::profile_for_selection(selected_id).map_err(anyhow::Error::msg)?;
        anyhow::ensure!(
            profile.quic.transport.has_complete_recipe(),
            "unmeasured signed Chrome QUIC transport recipe"
        );
        anyhow::ensure!(!roots.is_empty(), "enrolled QUIC outer roots required");
        anyhow::ensure!(!certs.is_empty(), "enrolled QUIC certificate absent");
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(rustls::crypto::ring::default_provider()),
        )
        .build()
        .map_err(|_| anyhow::anyhow!("enrolled QUIC outer roots refused"))?;
        let prepared = Self {
            verifier: Arc::new(ExplicitRoots(verifier)),
            identity: ClientIdentity {
                chain: certs.iter().map(|cert| cert.to_vec()).collect(),
                key: zeroize::Zeroizing::new(key.secret_der().to_vec()),
                external: None,
            },
            profile,
            selected_id: selected_id.map(str::to_owned),
        };
        // Build once now, so a key AWS-LC refuses fails before any socket.
        prepared.config(true)?;
        Ok(prepared)
    }

    /// Same as [`Self::new`] for a key that cannot be exported. `signer` is
    /// the only copy of the signing capability; `key` stays empty.
    pub fn external(
        roots: rustls::RootCertStore,
        certs: &[CertificateDer<'static>],
        signer: Arc<dyn aegis_quic_boring::ExternalSigner>,
        selected_id: Option<&str>,
    ) -> anyhow::Result<Self> {
        let profile =
            aegis_chrome_profile::profile_for_selection(selected_id).map_err(anyhow::Error::msg)?;
        anyhow::ensure!(
            profile.quic.transport.has_complete_recipe(),
            "unmeasured signed Chrome QUIC transport recipe"
        );
        anyhow::ensure!(!roots.is_empty(), "enrolled QUIC outer roots required");
        anyhow::ensure!(!certs.is_empty(), "enrolled QUIC certificate absent");
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(rustls::crypto::ring::default_provider()),
        )
        .build()
        .map_err(|_| anyhow::anyhow!("enrolled QUIC outer roots refused"))?;
        let prepared = Self {
            verifier: Arc::new(ExplicitRoots(verifier)),
            identity: ClientIdentity {
                chain: certs.iter().map(|cert| cert.to_vec()).collect(),
                key: zeroize::Zeroizing::new(Vec::new()),
                external: Some(signer),
            },
            profile,
            selected_id: selected_id.map(str::to_owned),
        };
        prepared.config(true)?;
        Ok(prepared)
    }

    /// One attempt's QUIC client config. `send_sni` is false for an IP
    /// authority, which is still the verified identity.
    pub fn config(&self, send_sni: bool) -> anyhow::Result<quinn::ClientConfig> {
        let selected = aegis_chrome_profile::profile_for_selection(self.selected_id.as_deref())
            .map_err(anyhow::Error::msg)?;
        anyhow::ensure!(
            std::ptr::eq(selected, self.profile),
            "prepared Chrome QUIC profile identity changed"
        );
        let config = ChromeQuicClientConfig::with_verifier_and_identity_for_selection(
            self.profile.quic.alpn_wire(),
            self.verifier.clone(),
            &self.identity,
            send_sni,
            self.selected_id.as_deref(),
        )
        .map_err(|error| anyhow::anyhow!("chrome-like enrolled QUIC config: {error}"))?;
        // Selection follows the actual crypto provider, not a settings label:
        // Quinn retains this opt-in even if a caller supplies transport limits.
        Ok(quinn::ClientConfig::new(Arc::new(config)))
    }
}

#[cfg(test)]
mod profile_selection_tests {
    use super::*;
    use rcgen::{generate_simple_self_signed, CertifiedKey};

    #[test]
    fn unqualified_quic_profile_refuses_before_root_or_key_parsing() {
        let key = PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(Vec::new()));
        let error = PreparedChromeQuic::new_for_profile_selection(
            rustls::RootCertStore::empty(),
            &[],
            &key,
            Some("chrome-158.0.8127.18-unqualified"),
        )
        .err()
        .expect("unqualified QUIC profile must refuse");
        assert!(error
            .to_string()
            .contains("unsupported browser profile identity"));
    }

    #[test]
    fn prepared_identity_drift_refuses_before_config_creation() {
        let CertifiedKey { cert, key_pair } =
            generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let key = PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
            key_pair.serialize_der(),
        ));
        let mut prepared = PreparedChromeQuic::new_for_profile_selection(
            roots,
            &[cert.der().clone()],
            &key,
            Some(aegis_chrome_profile::active_browser_profile_id()),
        )
        .unwrap();
        assert!(prepared.config(true).is_ok());
        prepared.selected_id = Some("chrome-158.0.8127.18-unqualified".into());
        let error = prepared.config(true).expect_err("ID drift must refuse");
        assert!(error
            .to_string()
            .contains("unsupported browser profile identity"));
    }
}
