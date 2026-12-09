//! `quinn_proto::crypto::ClientConfig` — the handle handed to quinn.
//!
//! One config owns the Chrome-like `SSL_CTX` and spawns a [`BoringSession`] per
//! connection.

use std::sync::Arc;

use quinn_proto::crypto::{ClientConfig, Session};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::ConnectError;

use crate::config::ctx::{SslCtx, Trust};
use crate::session::tls_session::BoringSession;
use crate::Error;

/// Chrome-fingerprint QUIC client config.
pub struct ChromeQuicClientConfig {
    ctx: SslCtx,
    alpn: Vec<Vec<u8>>,
    send_sni: bool,
    ech_config_list: Option<Vec<u8>>,
    verifier: Option<Arc<dyn crate::verify::PeerVerifier>>,
    external: Option<Arc<dyn crate::verify::ExternalSigner>>,
}

impl ChromeQuicClientConfig {
    /// Build a config with the given ALPN list (typically `["h3"]`) and trust
    /// anchors.
    pub fn new(alpn: Vec<Vec<u8>>, trust: Trust) -> Result<Self, Error> {
        Self::with_sni(alpn, trust, true)
    }

    /// As [`Self::new`], but able to suppress the SNI extension while keeping
    /// certificate verification against the same name.
    pub fn with_sni(alpn: Vec<Vec<u8>>, trust: Trust, send_sni: bool) -> Result<Self, Error> {
        Self::with_sni_and_ech(alpn, trust, send_sni, None)
    }

    /// As [`Self::with_sni`], offering a real ECHConfigList on the same
    /// Chrome-like QUIC ClientHello. `None` keeps ECH GREASE when the profile
    /// asks for it.
    pub fn with_sni_and_ech(
        alpn: Vec<Vec<u8>>,
        trust: Trust,
        send_sni: bool,
        ech_config_list: Option<Vec<u8>>,
    ) -> Result<Self, Error> {
        Self::with_sni_and_ech_for_selection(alpn, trust, send_sni, ech_config_list, None)
    }

    /// Resolve an authenticated catalog identity before constructing a socket.
    /// An unmeasured version is refused; no arbitrary TOML reaches this path.
    pub fn with_sni_and_ech_for_selection(
        alpn: Vec<Vec<u8>>,
        trust: Trust,
        send_sni: bool,
        ech_config_list: Option<Vec<u8>>,
        selected_id: Option<&str>,
    ) -> Result<Self, Error> {
        let profile = aegis_chrome_profile::profile_for_selection(selected_id)
            .map_err(|_| Error::Ssl("unsupported browser profile identity"))?;
        Self::with_sni_and_ech_for_catalog_profile(
            alpn,
            trust,
            send_sni,
            ech_config_list,
            profile,
            selected_id.is_some(),
        )
    }

    /// A catalog lookup has authenticated `profile` before this call. Keep
    /// every signed entry's complete transport recipe and ALPN coupled to
    /// its own TLS ClientHello; an incomplete future entry cannot inherit
    /// Chrome 157's Quinn parameters.
    fn with_sni_and_ech_for_catalog_profile(
        alpn: Vec<Vec<u8>>,
        trust: Trust,
        send_sni: bool,
        ech_config_list: Option<Vec<u8>>,
        profile: &'static aegis_chrome_profile::ChromeProfile,
        signed: bool,
    ) -> Result<Self, Error> {
        Self::validate_catalog_profile(profile, signed, &alpn)?;
        Self::with_sni_and_ech_for_profile(alpn, trust, send_sni, ech_config_list, profile)
    }

    fn validate_catalog_profile(
        profile: &aegis_chrome_profile::ChromeProfile,
        signed: bool,
        alpn: &[Vec<u8>],
    ) -> Result<(), Error> {
        if profile.measured_chrome != "157.0.8103.38" {
            return Err(Error::Ssl("unmeasured QUIC first-flight family"));
        }
        if !profile.quic.transport.has_complete_recipe() {
            return Err(Error::Ssl("unmeasured QUIC transport recipe"));
        }
        if signed && alpn != profile.quic.alpn_wire().as_slice() {
            return Err(Error::Ssl("selected QUIC ALPN mismatch"));
        }
        Ok(())
    }

    fn with_sni_and_ech_for_profile(
        alpn: Vec<Vec<u8>>,
        trust: Trust,
        send_sni: bool,
        ech_config_list: Option<Vec<u8>>,
        profile: &'static aegis_chrome_profile::ChromeProfile,
    ) -> Result<Self, Error> {
        let refs: Vec<&[u8]> = alpn.iter().map(|p| p.as_slice()).collect();
        let ctx = SslCtx::new_chrome_with_identity_for_profile(&refs, &trust, None, profile)?;
        let verifier = match trust {
            Trust::Verifier(verifier) => Some(verifier),
            _ => None,
        };
        Ok(ChromeQuicClientConfig {
            ctx,
            alpn,
            send_sni,
            ech_config_list,
            verifier,
            external: None,
        })
    }

    /// An mTLS client: `verifier` is the only peer authority and `identity`
    /// answers the server's CertificateRequest. No ECH is offered beyond the
    /// profile's GREASE.
    pub fn with_verifier_and_identity(
        alpn: Vec<Vec<u8>>,
        verifier: Arc<dyn crate::verify::PeerVerifier>,
        identity: &crate::verify::ClientIdentity,
        send_sni: bool,
    ) -> Result<Self, Error> {
        Self::with_verifier_and_identity_for_selection(alpn, verifier, identity, send_sni, None)
    }

    pub fn with_verifier_and_identity_for_selection(
        alpn: Vec<Vec<u8>>,
        verifier: Arc<dyn crate::verify::PeerVerifier>,
        identity: &crate::verify::ClientIdentity,
        send_sni: bool,
        selected_id: Option<&str>,
    ) -> Result<Self, Error> {
        let profile = aegis_chrome_profile::profile_for_selection(selected_id)
            .map_err(|_| Error::Ssl("unsupported browser profile identity"))?;
        Self::validate_catalog_profile(profile, selected_id.is_some(), &alpn)?;
        let refs: Vec<&[u8]> = alpn.iter().map(|p| p.as_slice()).collect();
        let ctx = SslCtx::new_chrome_with_identity_for_profile(
            &refs,
            &Trust::Verifier(verifier.clone()),
            Some(identity),
            profile,
        )?;
        Ok(ChromeQuicClientConfig {
            ctx,
            alpn,
            send_sni,
            ech_config_list: None,
            verifier: Some(verifier),
            external: identity.external.clone(),
        })
    }

    /// HTTP/3 over the system trust store — the common case.
    pub fn h3_system_roots() -> Result<Self, Error> {
        Self::new(vec![b"h3".to_vec()], Trust::System)
    }

    /// HTTP/3 pinned to a specific CA bundle (the AEGIS relay CA).
    pub fn h3_with_ca(ca: impl Into<std::path::PathBuf>) -> Result<Self, Error> {
        Self::new(vec![b"h3".to_vec()], Trust::CaFile(ca.into()))
    }
}

impl ClientConfig for ChromeQuicClientConfig {
    fn chrome_initial_flight(&self) -> bool {
        true
    }
    fn start_session(
        self: Arc<Self>,
        version: u32,
        server_name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn Session>, ConnectError> {
        let version = crate::crypto::version::Version::try_from(version)?;
        super::explain::started(
            match version {
                crate::crypto::version::Version::V1 => 1,
                crate::crypto::version::Version::V2 => quinn_proto::version::V2,
            },
            self.ech_config_list.is_some(),
        );
        BoringSession::new_client(
            &self.ctx,
            super::tls_session::ClientSessionParams {
                server_name,
                alpn: &self.alpn,
                transport: params,
                send_sni: self.send_sni,
                ech_config_list: self.ech_config_list.as_deref(),
                verifier: self.verifier.clone(),
                external: self.external.clone(),
                version,
            },
        )
        .map(|s| Box::new(s) as Box<dyn Session>)
        .map_err(|_| ConnectError::InvalidServerName(server_name.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fingerprint::clienthello::parse;
    use quinn_proto::transport_parameters::TransportParameters;

    #[test]
    fn builds_h3_config() {
        assert!(ChromeQuicClientConfig::h3_system_roots().is_ok());
    }

    fn first_flight(config: ChromeQuicClientConfig) -> Vec<u8> {
        let encoded = crate::session::chrome_transport::tests::quinn_enrolled_block();
        let params = TransportParameters::read(quinn_proto::Side::Server, &mut encoded.as_slice())
            .expect("minimal transport parameter");
        let mut session = Arc::new(config)
            .start_session(1, "example.com", &params)
            .expect("start synthetic local handshake");
        let mut bytes = Vec::new();
        session.write_handshake(&mut bytes);
        bytes
    }

    fn extension_body(message: &[u8], kind: u16) -> Option<&[u8]> {
        if message.first().copied() != Some(1) || message.len() < 4 {
            return None;
        }
        let hs_len = u32::from_be_bytes([0, message[1], message[2], message[3]]) as usize;
        let body = message.get(4..4 + hs_len)?;
        let mut offset = 34usize;
        offset += 1 + usize::from(*body.get(offset)?);
        let suites = u16::from_be_bytes(body.get(offset..offset + 2)?.try_into().ok()?) as usize;
        offset += 2 + suites;
        offset += 1 + usize::from(*body.get(offset)?);
        let ext_len = u16::from_be_bytes(body.get(offset..offset + 2)?.try_into().ok()?) as usize;
        offset += 2;
        let end = offset.checked_add(ext_len)?;
        if end > body.len() {
            return None;
        }
        while offset + 4 <= end {
            let id = u16::from_be_bytes(body.get(offset..offset + 2)?.try_into().ok()?);
            let len =
                u16::from_be_bytes(body.get(offset + 2..offset + 4)?.try_into().ok()?) as usize;
            offset += 4;
            let value = body.get(offset..offset + len)?;
            if id == kind {
                return Some(value);
            }
            offset += len;
        }
        None
    }

    #[test]
    fn synthetic_profile_drives_tls_and_does_not_reuse_stable_wire() {
        let mut alternate = aegis_chrome_profile::chrome_stable().clone();
        alternate.quic.tls13_ciphers.swap(0, 1);
        alternate.quic.groups.swap(0, 1);
        alternate.quic.signature_algorithms.swap(0, 1);
        alternate.quic.ech_grease = false;
        alternate.quic.alps_new_codepoint = false;
        alternate.tls.opaque_extensions[0].body = vec![0x01, 0x02];
        alternate.quic.transport.initial_max_data = Some(8_388_608);
        let alternate = Box::leak(Box::new(alternate));
        let stable_bytes =
            first_flight(ChromeQuicClientConfig::new(vec![b"h3".to_vec()], Trust::System).unwrap());
        let stable = parse(&stable_bytes).unwrap();
        let alternate_bytes = first_flight(
            ChromeQuicClientConfig::with_sni_and_ech_for_catalog_profile(
                vec![b"h3".to_vec()],
                Trust::System,
                true,
                None,
                alternate,
                true,
            )
            .unwrap(),
        );
        let selected = parse(&alternate_bytes).unwrap();
        assert_ne!(selected.real_cipher_suites(), stable.real_cipher_suites());
        assert_ne!(selected.supported_groups, stable.supported_groups);
        assert_ne!(selected.signature_algorithms, stable.signature_algorithms);
        assert!(stable.has_extension(17613), "stable ALPS fixture");
        assert!(!selected.has_extension(17613), "selected ALPS policy");
        assert!(stable.has_extension(0xfe0d), "stable ECH GREASE fixture");
        assert!(!selected.has_extension(0xfe0d), "selected ECH policy");
        assert!(selected.has_extension(0x12e0), "selected opaque extension");
        assert_eq!(
            extension_body(&alternate_bytes, 0x12e0),
            Some(&[0x01, 0x02][..])
        );
        assert_ne!(
            extension_body(&stable_bytes, 0x12e0),
            extension_body(&alternate_bytes, 0x12e0)
        );
        assert_ne!(
            extension_body(&stable_bytes, 0x0039),
            extension_body(&alternate_bytes, 0x0039),
            "selected QUIC transport parameters reused Chrome 157 bytes"
        );
        assert_eq!(selected.alpn, vec![b"h3".to_vec()]);
        assert!(
            ChromeQuicClientConfig::with_sni_and_ech_for_catalog_profile(
                vec![b"h2".to_vec()],
                Trust::System,
                true,
                None,
                alternate,
                true,
            )
            .is_err()
        );
        let mut incomplete = (*alternate).clone();
        incomplete.quic.transport.version_information = None;
        assert!(
            ChromeQuicClientConfig::with_sni_and_ech_for_catalog_profile(
                vec![b"h3".to_vec()],
                Trust::System,
                true,
                None,
                Box::leak(Box::new(incomplete)),
                true,
            )
            .is_err()
        );
    }

    #[test]
    fn unqualified_profile_refuses_before_context_or_socket() {
        assert!(ChromeQuicClientConfig::with_sni_and_ech_for_selection(
            vec![b"h3".to_vec()],
            Trust::System,
            true,
            None,
            Some(aegis_chrome_profile::active_browser_profile_id()),
        )
        .is_ok());
        let err = ChromeQuicClientConfig::with_sni_and_ech_for_selection(
            vec![b"h3".to_vec()],
            Trust::System,
            true,
            None,
            Some("chrome-158.0.8127.18-unqualified"),
        )
        .err()
        .expect("candidate must refuse");
        assert!(format!("{err}").contains("unsupported browser profile identity"));
        let err = ChromeQuicClientConfig::with_sni_and_ech_for_selection(
            vec![b"h3-29".to_vec()],
            Trust::System,
            true,
            None,
            Some(aegis_chrome_profile::active_browser_profile_id()),
        )
        .err()
        .expect("signed ALPN mismatch must refuse");
        assert!(format!("{err}").contains("selected QUIC ALPN mismatch"));
    }
}
