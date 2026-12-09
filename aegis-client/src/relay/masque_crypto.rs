//! QUIC crypto selection for the MASQUE transport.
//!
//! MASQUE is the one relay transport that speaks QUIC, and until now it always
//! used rustls — so while the TCP transports presented a Chrome ClientHello,
//! MASQUE presented a rustls one. This module is the single seam where that is
//! decided, so the three MASQUE entry points cannot drift apart.
//!
//! With the `chrome-like-quic` feature and the Chrome-like backend selected,
//! the handshake goes through `aegis-quic-boring`, whose ClientHello is
//! checked against the Chrome ClientHello family (random bytes are not equal).
//! Its fresh Initial framing is a source candidate, not measured whole-flight
//! equivalence; the carrier conformance flag stays false pending lab evidence.
//! An unsigned legacy request may fall back to rustls. A signed browser ID
//! never changes its ClientHello class after Chrome QUIC setup fails.
//! Configured-only trust retains the same restricted anchors on legacy fallback.

use std::io::Read;
use std::path::Path;
use std::sync::Arc;

use aegis_core::{MasqueTrustMode, RelaySettings, RelayTlsBackend};
use rustls::pki_types::{pem::PemObject, CertificateDer};

use super::{load_roots, RelayTransportAuthority};

/// Validate a signed browser selection before roots, identity files or a
/// crypto config can be read. A signed catalog entry must carry its own
/// complete QUIC transport recipe; no future entry inherits Chrome 157's.
pub(super) fn signed_chrome_quic_required(settings: &RelaySettings) -> anyhow::Result<bool> {
    let Some(id) = settings.browser_profile_id.as_deref() else {
        return Ok(false);
    };
    let profile =
        aegis_chrome_profile::profile_for_selection(Some(id)).map_err(anyhow::Error::msg)?;
    anyhow::ensure!(
        profile.quic.transport.has_complete_recipe()
            && settings.tls_backend == RelayTlsBackend::ChromeLikeExperimental
            && cfg!(feature = "chrome-like-quic"),
        "signed browser profile requires Chrome QUIC backend"
    );
    Ok(true)
}

fn selected_quic_alpn(settings: &RelaySettings) -> anyhow::Result<Vec<Vec<u8>>> {
    let profile =
        aegis_chrome_profile::profile_for_selection(settings.browser_profile_id.as_deref())
            .map_err(anyhow::Error::msg)?;
    Ok(profile.quic.alpn_wire())
}

#[cfg(all(test, feature = "chrome-like-tls"))]
mod ech_tests;

#[cfg(test)]
mod configured_anchor_tests;

#[cfg(all(test, feature = "chrome-like-quic"))]
mod enrolled_chrome_tests;

#[cfg(all(test, feature = "chrome-like-quic"))]
mod quic_first_flight_tests;

#[cfg(all(test, feature = "chrome-like-quic"))]
mod chrome_live_quic_tests;

/// Build the QUIC client config for a MASQUE session.
pub(crate) fn masque_quic_client_config(
    settings: &RelaySettings,
    authority: &RelayTransportAuthority,
) -> anyhow::Result<quinn::ClientConfig> {
    anyhow::ensure!(
        settings.inner_tls.is_none(),
        "MASQUE is unavailable with inner TLS v1"
    );
    #[cfg(feature = "chrome-like-quic")]
    let signed_chrome = signed_chrome_quic_required(settings)?;
    #[cfg(not(feature = "chrome-like-quic"))]
    signed_chrome_quic_required(settings)?;
    if settings.tls_backend == RelayTlsBackend::Rustls {
        aegis_explain::emit(
            aegis_explain::Module::Quic,
            aegis_explain::Decision::Selected,
            aegis_explain::Reason::ExplicitRustls,
            aegis_explain::Metrics::default(),
        );
    }
    let ech_required =
        settings.ech_config_list.is_some() || settings.ech_config_list_base64.is_some();
    if ech_required {
        anyhow::ensure!(
            authority.send_sni && authority.authority_host == settings.server_name,
            "required QUIC ECH requires the pinned relay DNS server_name"
        );
    }
    // An explicit configured-only request is validated before backend selection.
    // Keep its fresh roots for Rustls fallback; Chrome reads only the same CA
    // path through its existing CaFile mode, never the platform union.
    let configured_roots = if settings.masque_trust_mode == MasqueTrustMode::ConfiguredCaOnly {
        Some(masque_roots_with(settings, load_roots)?)
    } else {
        None
    };
    let _ca = settings
        .masque_ca_cert
        .as_deref()
        .or(settings.ca_cert.as_deref());

    #[cfg(feature = "chrome-like-quic")]
    if settings.tls_backend == RelayTlsBackend::ChromeLikeExperimental {
        match chrome_quic_client_config(
            settings,
            _ca,
            settings.masque_trust_mode,
            authority.send_sni,
        ) {
            Ok(config) => return Ok(config),
            // Required ECH keeps the configured backend: the ECH list stays
            // on the Chrome-like stack or the session fails. No rustls
            // fallback with a different ClientHello.
            Err(err) if signed_chrome => {
                return Err(err.context("signed browser profile has no Chrome QUIC config"));
            }
            Err(err) if ech_required => {
                return Err(err.context("required QUIC ECH has no chrome-like QUIC config"));
            }
            Err(err) => {
                // Preserve the existing backend fallback. Configured-only
                // roots were validated above and remain exclusive below.
                aegis_explain::emit(
                    aegis_explain::Module::Quic,
                    aegis_explain::Decision::RustlsFallback,
                    aegis_explain::Reason::BackendRefused,
                    aegis_explain::Metrics::default(),
                );
                tracing::warn!(
                    error = %err,
                    "chrome-like QUIC crypto unavailable; falling back to rustls for MASQUE"
                );
            }
        }
    }

    #[cfg(not(feature = "chrome-like-quic"))]
    if settings.tls_backend == RelayTlsBackend::ChromeLikeExperimental {
        anyhow::ensure!(
            !ech_required,
            "required QUIC ECH with tls_backend=chrome_like_experimental needs the \
             chrome-like-quic feature; set tls_backend=rustls to use rustls"
        );
        // Same shape as the TCP backend's feature-less fallback: a build
        // without the feature still connects, just with a rustls fingerprint.
        aegis_explain::emit(
            aegis_explain::Module::Quic,
            aegis_explain::Decision::RustlsFallback,
            aegis_explain::Reason::BackendUnavailable,
            aegis_explain::Metrics::default(),
        );
        tracing::warn!(
            "masque chrome-like QUIC not compiled in (needs the chrome-like-quic feature); \
             falling back to rustls for this MASQUE session"
        );
    }

    match configured_roots {
        Some(roots) => rustls_quic_client_config_from_roots(settings, authority, roots),
        None => rustls_quic_client_config(settings, authority),
    }
}

/// Enrolled H3 uses only the issued outer CA and a fresh QUIC context. It
/// never falls through to the legacy MASQUE token or platform trust union.
///
/// `tls_backend = chrome_like_experimental` with `chrome-like-quic` builds the
/// aegis-quic-boring Chrome QUIC ClientHello with the same roots (verified by
/// the rustls WebPKI verifier), name, ALPN and device certificate. A failure
/// to build it is an error, never rustls. Without the feature, and for an
/// explicit `rustls`, it is the rustls context below.
pub(crate) fn enrolled_h3_client_config(
    settings: &RelaySettings,
    authority: &RelayTransportAuthority,
) -> anyhow::Result<quinn::ClientConfig> {
    anyhow::ensure!(
        settings.inner_tls.is_some()
            && settings.masque_server.is_none()
            && settings.masque_server_name.is_none()
            && settings.ech_config_list.is_none()
            && settings.ech_config_list_base64.is_none(),
        "enrolled H3 requires pinned direct QUIC and inner device TLS"
    );
    signed_chrome_quic_required(settings)?;
    let roots = configured_masque_roots(settings.ca_cert.as_deref())?;
    let identity = settings.inner_tls.as_ref().expect("checked inner TLS");
    if identity
        .cert
        .parent()
        .is_some_and(aegis_client::device_key_ops::marker_in)
    {
        return enrolled_h3_keystore_config(settings, roots, identity, authority);
    }
    let (certs, key) = aegis_core::secure_channel::enrolled_quic_client_identity(identity)?;
    match settings.tls_backend {
        RelayTlsBackend::Rustls => {
            aegis_explain::emit(
                aegis_explain::Module::Quic,
                aegis_explain::Decision::Selected,
                aegis_explain::Reason::ExplicitRustls,
                aegis_explain::Metrics::default(),
            );
        }
        RelayTlsBackend::ChromeLikeExperimental => {
            #[cfg(feature = "chrome-like-quic")]
            return chrome_enrolled_h3_client_config(
                roots,
                certs,
                key,
                authority,
                settings.browser_profile_id.as_deref(),
            );
            #[cfg(not(feature = "chrome-like-quic"))]
            warn_enrolled_chrome_quic_not_compiled_in();
        }
    }
    let mut crypto = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_root_certificates(roots)
    .with_client_auth_cert(certs, key)?;
    crypto.alpn_protocols = selected_quic_alpn(settings)?;
    crypto.enable_sni = authority.send_sni;
    crypto.resumption = rustls::client::Resumption::disabled();
    crypto.enable_early_data = false;
    crypto.key_log = Arc::new(rustls::NoKeyLog);
    quinn_config(crypto)
}

fn enrolled_h3_keystore_config(
    settings: &RelaySettings,
    roots: rustls::RootCertStore,
    identity: &aegis_core::secure_channel::ClientSettings,
    authority: &RelayTransportAuthority,
) -> anyhow::Result<quinn::ClientConfig> {
    if !aegis_client::device_key_ops::installed() {
        anyhow::bail!(aegis_client::device_key_ops::SIGNER_UNAVAILABLE);
    }
    let certs = aegis_core::secure_channel::enrolled_client_certificate(identity)?;
    match settings.tls_backend {
        RelayTlsBackend::Rustls => rustls_keystore_h3(roots, certs, authority),
        RelayTlsBackend::ChromeLikeExperimental => {
            #[cfg(feature = "chrome-like-quic")]
            {
                let signer = aegis_client::device_key_ops::external_signer().map_err(|_| {
                    anyhow::anyhow!(aegis_client::device_key_ops::SIGNER_UNAVAILABLE)
                })?;
                aegis_client::chrome_enrolled_quic::PreparedChromeQuic::external(
                    roots,
                    &certs,
                    signer,
                    settings.browser_profile_id.as_deref(),
                )?
                .config(authority.send_sni)
            }
            #[cfg(not(feature = "chrome-like-quic"))]
            {
                let _ = (roots, certs, authority);
                anyhow::bail!(
                    "enrolled QUIC cannot sign a keystore identity without chrome-like-quic"
                );
            }
        }
    }
}

fn rustls_keystore_h3(
    roots: rustls::RootCertStore,
    certs: Vec<CertificateDer<'static>>,
    authority: &RelayTransportAuthority,
) -> anyhow::Result<quinn::ClientConfig> {
    let key = aegis_client::device_key_ops::signing_key()
        .map_err(|_| anyhow::anyhow!(aegis_client::device_key_ops::SIGNER_UNAVAILABLE))?;
    let certified = rustls::sign::CertifiedKey::new(certs, key);
    certified
        .keys_match()
        .map_err(|_| anyhow::anyhow!("signer does not match the certificate"))?;
    let mut crypto = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_root_certificates(roots)
    .with_client_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(certified)));
    crypto.alpn_protocols = aegis_chrome_profile::chrome_stable().quic.alpn_wire();
    crypto.enable_sni = authority.send_sni;
    crypto.resumption = rustls::client::Resumption::disabled();
    crypto.enable_early_data = false;
    crypto.key_log = Arc::new(rustls::NoKeyLog);
    quinn_config(crypto)
}

#[cfg(not(feature = "chrome-like-quic"))]
fn warn_enrolled_chrome_quic_not_compiled_in() {
    aegis_explain::emit(
        aegis_explain::Module::Quic,
        aegis_explain::Decision::RustlsFallback,
        aegis_explain::Reason::BackendUnavailable,
        aegis_explain::Metrics::default(),
    );
    static WARNED: std::sync::Once = std::sync::Once::new();
    WARNED.call_once(|| {
        tracing::error!(
            "enrolled QUIC requests the Chrome-class ClientHello, but this binary lacks \
             the chrome-like-quic feature; it uses the rustls QUIC ClientHello"
        );
    });
}

#[cfg(feature = "chrome-like-quic")]
fn chrome_enrolled_h3_client_config(
    roots: rustls::RootCertStore,
    certs: Vec<CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
    authority: &RelayTransportAuthority,
    selected_id: Option<&str>,
) -> anyhow::Result<quinn::ClientConfig> {
    aegis_client::chrome_enrolled_quic::PreparedChromeQuic::new_for_profile_selection(
        roots,
        &certs,
        &key,
        selected_id,
    )?
    .config(authority.send_sni)
}

fn rustls_quic_client_config(
    settings: &RelaySettings,
    authority: &RelayTransportAuthority,
) -> anyhow::Result<quinn::ClientConfig> {
    let crypto = rustls_masque_tls_config(settings, authority)?;
    // Rustls rejects a real ECH offer at Finished if acceptance is absent.
    // Quinn's awaited connection therefore fails before any H3 request. None
    // of the three MASQUE callers uses 0-RTT or retries without this config.
    quinn_config(crypto)
}

fn rustls_quic_client_config_from_roots(
    settings: &RelaySettings,
    authority: &RelayTransportAuthority,
    roots: rustls::RootCertStore,
) -> anyhow::Result<quinn::ClientConfig> {
    quinn_config(rustls_masque_tls_config_from_roots(
        settings, authority, roots,
    )?)
}

fn quinn_config(crypto: rustls::ClientConfig) -> anyhow::Result<quinn::ClientConfig> {
    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(crypto)?;
    // A new ClientConfig retains a new token store; no per-association cache.
    Ok(quinn::ClientConfig::new(Arc::new(quic_crypto)))
}

fn rustls_masque_tls_config(
    settings: &RelaySettings,
    authority: &RelayTransportAuthority,
) -> anyhow::Result<rustls::ClientConfig> {
    let roots = masque_roots_with(settings, load_roots)?;
    rustls_masque_tls_config_from_roots(settings, authority, roots)
}

fn rustls_masque_tls_config_from_roots(
    settings: &RelaySettings,
    authority: &RelayTransportAuthority,
    roots: rustls::RootCertStore,
) -> anyhow::Result<rustls::ClientConfig> {
    super::tls_backend::rustls_client_config_for_settings_with_roots(
        settings,
        &selected_quic_alpn(settings)?,
        authority.send_sni,
        true,
        roots,
    )
}

// The callback is the unchanged platform-plus-CA loader in production. Tests
// can supply an owned synthetic platform anchor without modifying OS trust.
fn masque_roots_with(
    settings: &RelaySettings,
    legacy_loader: impl FnOnce(Option<&Path>) -> anyhow::Result<rustls::RootCertStore>,
) -> anyhow::Result<rustls::RootCertStore> {
    let ca = settings
        .masque_ca_cert
        .as_deref()
        .or(settings.ca_cert.as_deref());
    match settings.masque_trust_mode {
        MasqueTrustMode::SystemAndConfiguredCa => legacy_loader(ca),
        MasqueTrustMode::ConfiguredCaOnly => configured_masque_roots(ca),
    }
}

const CONFIGURED_CA_BYTE_CAP: u64 = 4 * 1024 * 1024;

fn configured_masque_roots(ca: Option<&Path>) -> anyhow::Result<rustls::RootCertStore> {
    let refuse = || anyhow::anyhow!("configured_ca_only MASQUE CA file refused");
    let path = ca
        .filter(|path| !path.as_os_str().is_empty())
        .ok_or_else(refuse)?;
    let file = std::fs::File::open(path).map_err(|_| refuse())?;
    let metadata = file.metadata().map_err(|_| refuse())?;
    anyhow::ensure!(
        metadata.is_file() && (1..=CONFIGURED_CA_BYTE_CAP).contains(&metadata.len()),
        "configured_ca_only MASQUE CA file refused"
    );
    let mut bytes = Vec::new();
    file.take(CONFIGURED_CA_BYTE_CAP + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| refuse())?;
    anyhow::ensure!(
        !bytes.is_empty() && bytes.len() as u64 <= CONFIGURED_CA_BYTE_CAP,
        "configured_ca_only MASQUE CA file refused"
    );
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(&bytes) {
        roots
            .add(cert.map_err(|_| refuse())?)
            .map_err(|_| refuse())?;
    }
    anyhow::ensure!(
        !roots.is_empty(),
        "configured_ca_only MASQUE CA file refused"
    );
    Ok(roots)
}

#[cfg(feature = "chrome-like-quic")]
fn chrome_quic_client_config(
    settings: &RelaySettings,
    ca: Option<&std::path::Path>,
    trust_mode: MasqueTrustMode,
    send_sni: bool,
) -> anyhow::Result<quinn::ClientConfig> {
    use aegis_quic_boring::config::ctx::Trust;
    use aegis_quic_boring::session::client_config::ChromeQuicClientConfig;

    let trust = match (trust_mode, ca) {
        (MasqueTrustMode::ConfiguredCaOnly, Some(path)) => Trust::CaFile(path.to_path_buf()),
        (MasqueTrustMode::ConfiguredCaOnly, None) => {
            anyhow::bail!("configured_ca_only MASQUE CA file refused")
        }
        (MasqueTrustMode::SystemAndConfiguredCa, Some(path)) => {
            Trust::SystemAndCaFile(path.to_path_buf())
        }
        (MasqueTrustMode::SystemAndConfiguredCa, None) => Trust::System,
    };
    let ech = aegis_client::ech_policy::effective_ech_config_list(settings)?;
    let alpn = selected_quic_alpn(settings)?;
    let config = ChromeQuicClientConfig::with_sni_and_ech_for_selection(
        alpn,
        trust,
        send_sni,
        ech,
        settings.browser_profile_id.as_deref(),
    )
    .map_err(|e| anyhow::anyhow!("chrome-like QUIC client config: {e}"))?;
    Ok(quinn::ClientConfig::new(Arc::new(config)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_quic_alpn_identity_refuses_before_endpoint() {
        let mut settings = RelaySettings::default();
        assert_eq!(selected_quic_alpn(&settings).unwrap(), vec![b"h3".to_vec()]);
        settings.browser_profile_id = Some("chrome-158.0.8127.18-unqualified".into());
        assert!(selected_quic_alpn(&settings).is_err());
    }

    /// The binary installs the process-wide rustls provider at startup; tests
    /// that exercise the rustls path have to do the same.
    fn install_rustls_provider() {
        let _ = rustls::crypto::ring::default_provider().install_default();
    }

    fn settings() -> RelaySettings {
        RelaySettings {
            server_name: "relay.example".to_string(),
            ..RelaySettings::default()
        }
    }

    #[cfg(feature = "chrome-like-quic")]
    #[test]
    fn signed_chrome_config_error_never_returns_rustls_config() {
        install_rustls_provider();
        let dir = tempfile::tempdir().unwrap();
        let empty_ca = dir.path().join("empty-ca.pem");
        std::fs::write(&empty_ca, []).unwrap();
        let mut settings = settings();
        settings.tls_backend = RelayTlsBackend::ChromeLikeExperimental;
        settings.masque_ca_cert = Some(empty_ca.clone());
        settings.browser_profile_id =
            Some(aegis_chrome_profile::active_browser_profile_id().to_owned());
        let authority = super::super::relay_transport_authority(&settings).unwrap();
        assert!(
            chrome_quic_client_config(
                &settings,
                Some(&empty_ca),
                settings.masque_trust_mode,
                authority.send_sni,
            )
            .is_err(),
            "empty CA must make Chrome setup fail"
        );
        assert!(
            masque_quic_client_config(&settings, &authority).is_err(),
            "signed Chrome identity must never return a rustls config"
        );
        settings.browser_profile_id = None;
        assert!(
            masque_quic_client_config(&settings, &authority).is_ok(),
            "legacy unsigned Chrome request keeps its existing rustls fallback"
        );
    }

    #[test]
    fn signed_chrome_id_refuses_explicit_rustls_before_crypto_or_identity_reads() {
        install_rustls_provider();
        let mut settings = settings();
        settings.tls_backend = RelayTlsBackend::Rustls;
        settings.browser_profile_id =
            Some(aegis_chrome_profile::active_browser_profile_id().to_owned());
        let authority = super::super::relay_transport_authority(&settings).unwrap();
        assert!(masque_quic_client_config(&settings, &authority).is_err());
        settings.inner_tls = Some(aegis_core::secure_channel::ClientSettings {
            kx_floor: None,
            server_name: "origin.test".into(),
            server_ca: "unread-inner-ca.pem".into(),
            cert: "unread-device.pem".into(),
            key: "unread-device.key".into(),
        });
        let error = enrolled_h3_client_config(&settings, &authority)
            .expect_err("signed ID must refuse rustls before identity file reads");
        assert!(error.to_string().contains("requires Chrome QUIC"));
    }

    #[cfg(not(feature = "chrome-like-quic"))]
    #[test]
    fn signed_chrome_id_refuses_missing_quic_feature_before_any_fallback() {
        install_rustls_provider();
        let mut settings = settings();
        settings.tls_backend = RelayTlsBackend::ChromeLikeExperimental;
        settings.browser_profile_id =
            Some(aegis_chrome_profile::active_browser_profile_id().to_owned());
        let authority = super::super::relay_transport_authority(&settings).unwrap();
        let error = masque_quic_client_config(&settings, &authority)
            .expect_err("signed ID must refuse missing Chrome QUIC feature");
        assert!(error.to_string().contains("requires Chrome QUIC"));
        settings.inner_tls = Some(aegis_core::secure_channel::ClientSettings {
            kx_floor: None,
            server_name: "origin.test".into(),
            server_ca: "unread-inner-ca.pem".into(),
            cert: "unread-device.pem".into(),
            key: "unread-device.key".into(),
        });
        let error = enrolled_h3_client_config(&settings, &authority)
            .expect_err("enrolled signed ID must refuse missing Chrome QUIC feature");
        assert!(error.to_string().contains("requires Chrome QUIC"));
        settings.inner_tls = None;
        settings.browser_profile_id = None;
        assert!(masque_quic_client_config(&settings, &authority).is_ok());
    }

    /// Unsigned legacy config keeps its historical backend fallback.
    #[test]
    fn always_yields_a_config() {
        install_rustls_provider();
        let settings = settings();
        let authority = super::super::relay_transport_authority(&settings).expect("authority");
        assert!(masque_quic_client_config(&settings, &authority).is_ok());
    }

    #[test]
    fn rustls_backend_is_honoured() {
        install_rustls_provider();
        let mut settings = settings();
        settings.tls_backend = RelayTlsBackend::Rustls;
        let authority = super::super::relay_transport_authority(&settings).expect("authority");
        assert!(masque_quic_client_config(&settings, &authority).is_ok());
    }

    /// An IP authority must not advertise SNI on either path.
    #[test]
    fn ip_authority_suppresses_sni() {
        install_rustls_provider();
        let mut settings = settings();
        settings.server_name = "192.0.2.7".to_string();
        let authority = super::super::relay_transport_authority(&settings).expect("authority");
        assert!(!authority.send_sni);
        assert!(masque_quic_client_config(&settings, &authority).is_ok());
    }

    #[test]
    fn required_ech_masque_never_falls_back_to_a_different_backend_or_name() {
        install_rustls_provider();
        use base64::Engine;
        let mut settings = settings();
        settings.ech_config_list_base64 = Some(super::super::inline_ech_fixture());
        let authority = super::super::relay_transport_authority(&settings).unwrap();
        settings.tls_backend = RelayTlsBackend::ChromeLikeExperimental;
        // Chrome-like QUIC carries the pinned ECH list itself when compiled
        // in; without the feature, required ECH refuses instead of quietly
        // switching to the rustls ClientHello.
        assert_eq!(
            masque_quic_client_config(&settings, &authority).is_ok(),
            cfg!(feature = "chrome-like-quic")
        );
        // A list only rustls can offer (DHKEM P-256) must not slide to rustls
        // under a chrome-like configuration either.
        let p256 = {
            let mut contents = vec![2, 0x00, 0x10, 0, 65];
            contents.extend([4; 65]);
            contents.extend([0, 4, 0, 1, 0, 1, 0, 13]);
            contents.extend(b"cover.example");
            contents.extend([0, 0]);
            let mut config = vec![0xfe, 0x0d];
            config.extend((contents.len() as u16).to_be_bytes());
            config.extend(contents);
            let mut list = (config.len() as u16).to_be_bytes().to_vec();
            list.extend(config);
            base64::engine::general_purpose::STANDARD.encode(list)
        };
        let pinned_x25519 = settings.ech_config_list_base64.replace(p256);
        assert!(masque_quic_client_config(&settings, &authority).is_err());
        settings.tls_backend = RelayTlsBackend::Rustls;
        assert!(masque_quic_client_config(&settings, &authority).is_ok());
        settings.ech_config_list_base64 = pinned_x25519;
        assert!(masque_quic_client_config(&settings, &authority).is_ok());
        let wrong_name =
            super::super::transport_authority_for_host("other.example", "test").unwrap();
        assert!(masque_quic_client_config(&settings, &wrong_name).is_err());
        let ip = super::super::transport_authority_for_host("192.0.2.1", "test").unwrap();
        assert!(masque_quic_client_config(&settings, &ip).is_err());
    }

    #[test]
    fn required_ech_masque_rejects_invalid_or_conflicting_pins_before_connect() {
        let mut settings = settings();
        settings.tls_backend = RelayTlsBackend::Rustls;
        let authority = super::super::relay_transport_authority(&settings).unwrap();
        settings.ech_config_list_base64 = Some("AQID".into());
        assert!(masque_quic_client_config(&settings, &authority).is_err());
        settings.ech_config_list_base64 = Some(super::super::inline_ech_fixture());
        settings.ech_config_list = Some("never-open-conflicting-config.bin".into());
        assert!(masque_quic_client_config(&settings, &authority).is_err());
    }
}
