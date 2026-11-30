//! Client-side admission contract for signed browser selection.
//!
//! Callers must supply an ID only after validating the signed public bundle.
//! The public parser carries one active ID; no issuer automatically emits it,
//! and no second profile or per-attempt runtime selector is installed.

use aegis_chrome_profile::BrowserProfileId;
use aegis_core::config_types::BrowserProfileAttemptAdmission;
use aegis_core::{
    carrier_program::{CarrierChannel, CarrierProgramSettings},
    RelaySettings, RelayTlsBackend, TunnelTransportFamily,
};

/// The one fixed surface admitted with the current Chrome 157 capture. Other
/// catalog entries may carry Safari/IoT WebSocket and gRPC header behavior.
pub const SIGNED_CHROME_SURFACE_ID: &str = "desktop_chrome_streaming";

#[cfg(all(test, feature = "chrome-like-tls"))]
#[path = "browser_profile_fetch_tests.rs"]
mod fetch_tests;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BrowserProfileSession {
    selected: Option<BrowserProfileId>,
    // Outer None means no authenticated route snapshot was supplied. The
    // inner None is an authenticated bundle with no carrier program.
    admitted_program: Option<Option<CarrierProgramSettings>>,
    // Hashes contain no credential/path bytes. Endpoint projections are made
    // once from the authenticated immutable input, not reopened from TOML.
    admitted_attempts: Vec<([u8; 32], Option<aegis_core::fetch_post::FetchPostContract>)>,
}

fn attempt_digest(relay: &RelaySettings) -> Result<[u8; 32], &'static str> {
    use sha2::{Digest, Sha256};
    let bytes = serde_json::to_vec(relay).map_err(|_| "browser route cannot be captured")?;
    Ok(Sha256::digest(bytes).into())
}

/// Shared owner/table entrypoint. A local declaration cannot supply a mode;
/// only the authenticated snapshot can return its endpoint's finite contract.
/// Full programs must be projected first, so a caller cannot accidentally
/// turn an explicit finite route into a legacy streaming request.
pub fn fetch_post_for_attempt(
    relay: &RelaySettings,
) -> Result<Option<aegis_core::fetch_post::FetchPostContract>, &'static str> {
    let declared = relay
        .carrier_program
        .as_ref()
        .and_then(|p| p.web_response.as_ref())
        .is_some_and(|w| w.fetch_post.is_some());
    let contract = match relay.browser_profile_runtime.as_ref() {
        Some(binding) => binding.fetch_post_contract(relay)?,
        None if declared => return Err("fetch POST requires authenticated endpoint projection"),
        None => None,
    };
    if declared && contract.is_none() {
        return Err("fetch POST program must be projected before use");
    }
    Ok(contract)
}

impl BrowserProfileSession {
    /// Admit a signed selection against the complete fixed relay route set.
    /// The caller must first authenticate `signed_id`; the relay's local copy
    /// alone is not an authorization source. This conservative preflight
    /// rejects unavailable QUIC and D6 before any route may open a socket.
    pub fn admit_relay(
        signed_id: Option<&str>,
        relay: &RelaySettings,
    ) -> Result<Self, &'static str> {
        if relay.browser_profile_id.as_deref() != signed_id {
            return Err("browser profile differs from signed relay setting");
        }
        let mut session = Self::admit(signed_id, relay.tls_backend)?;
        let fetch = relay
            .carrier_program
            .as_ref()
            .and_then(|p| p.web_response.as_ref())
            .and_then(|w| w.fetch_post.clone());
        if let Some(contract) = &fetch {
            if signed_id != Some(contract.browser_profile_id.as_str()) {
                return Err("fetch POST requires its authenticated browser selection");
            }
            relay
                .carrier_program
                .as_ref()
                .ok_or("fetch POST route missing")?
                .validate_public(relay)
                .map_err(|_| "signed fetch POST route refused")?;
        }
        if session.selected.is_some() {
            session.admitted_program = Some(relay.carrier_program.clone());
        }
        session.check_relay_route(relay)?;
        // Legacy enrollment intentionally attaches protected bridge/ECH
        // overlays after early admission. Exact whole-config projections are
        // a new finite-fetch restriction, not a change to legacy sequencing.
        if fetch.is_some() {
            session
                .admitted_attempts
                .push((attempt_digest(relay)?, None));
            for endpoint in crate::relay_endpoint_policy::effective_relay_endpoints(relay) {
                let selected =
                    crate::relay_endpoint_policy::relay_settings_for_endpoint(relay, &endpoint);
                let template = if endpoint.channel == Some(CarrierChannel::WebResponse) {
                    fetch.clone()
                } else {
                    None
                };
                let digest = attempt_digest(&selected)?;
                if !session
                    .admitted_attempts
                    .iter()
                    .any(|(existing, _)| *existing == digest)
                {
                    session.admitted_attempts.push((digest, template));
                }
            }
        }
        Ok(session)
    }

    /// Recheck the pinned identity against the current relay route before a
    /// broker can acknowledge a new ingress intent. Route facts come from the
    /// settings, never from caller-supplied QUIC/WebRTC booleans.
    pub fn check_relay_route(&self, relay: &RelaySettings) -> Result<(), &'static str> {
        if relay.browser_profile_id.as_deref() != self.selected_id() {
            return Err("browser profile changed during session");
        }
        if let Some(admitted) = self.admitted_program.as_ref() {
            if relay.carrier_program.as_ref() != admitted.as_ref() {
                return Err("signed browser carrier program changed during session");
            }
        }
        if self.selected_id().is_some()
            && relay.policy.surface_profile_id.as_deref() != Some(SIGNED_CHROME_SURFACE_ID)
        {
            return Err("signed Chrome profile requires its fixed HTTP surface");
        }
        let uses_quic = relay
            .transport_priority
            .contains(&TunnelTransportFamily::MasqueDerived)
            || relay
                .udp_transport_priority
                .as_ref()
                .is_some_and(|order| order.contains(&TunnelTransportFamily::MasqueDerived))
            || relay.carrier_program.as_ref().is_some_and(|program| {
                program
                    .routes
                    .iter()
                    .any(|route| route.channel == CarrierChannel::MasqueQuic)
            });
        let uses_webrtc = relay.carrier_program.as_ref().is_some_and(|program| {
            program
                .routes
                .iter()
                .any(|route| route.channel == CarrierChannel::SfuMedia)
        });
        self.check_attempt(
            relay.browser_profile_id.as_deref(),
            relay.tls_backend,
            uses_quic,
            uses_webrtc,
        )
    }

    /// Admit an ID already read from an authenticated bundle, before a socket
    /// is opened or an identity/configuration output is written. Absent on an
    /// old bundle retains the existing implicit behavior.
    pub fn admit(
        signed_id: Option<&str>,
        configured_tls: RelayTlsBackend,
    ) -> Result<Self, &'static str> {
        let selected = match signed_id {
            None => None,
            Some(raw) => {
                let id =
                    BrowserProfileId::parse(raw).ok_or("unsupported browser profile identity")?;
                require_chrome_tls(configured_tls)?;
                Some(id)
            }
        };
        Ok(Self {
            selected,
            admitted_program: None,
            admitted_attempts: Vec::new(),
        })
    }

    pub fn selected_id(&self) -> Option<&str> {
        self.selected.as_ref().map(BrowserProfileId::as_str)
    }

    /// Check every retry and carrier before its first external effect. A
    /// failover cannot silently change the authenticated profile identity.
    pub fn check_attempt(
        &self,
        signed_id: Option<&str>,
        configured_tls: RelayTlsBackend,
        uses_quic: bool,
        uses_webrtc: bool,
    ) -> Result<(), &'static str> {
        if signed_id != self.selected_id() {
            return Err("browser profile changed during session");
        }
        if let Some(selected) = self.selected.as_ref() {
            require_chrome_tls(configured_tls)?;
            selected_route_recipe(
                selected.profile(),
                selected.as_str(),
                uses_quic,
                uses_webrtc,
            )?;
        }
        Ok(())
    }
}

impl BrowserProfileAttemptAdmission for BrowserProfileSession {
    fn fetch_post_contract(
        &self,
        relay: &RelaySettings,
    ) -> Result<Option<aegis_core::fetch_post::FetchPostContract>, &'static str> {
        BrowserProfileAttemptAdmission::check_attempt(
            self,
            relay,
            TunnelTransportFamily::GrpcStream,
        )?;
        if self.admitted_attempts.is_empty() {
            return Ok(None);
        }
        let digest = attempt_digest(relay)?;
        Ok(self
            .admitted_attempts
            .iter()
            .find(|(key, _)| *key == digest)
            .and_then(|(_, value)| value.clone()))
    }

    fn check_attempt(
        &self,
        relay: &RelaySettings,
        family: TunnelTransportFamily,
    ) -> Result<(), &'static str> {
        if self.admitted_attempts.is_empty() {
            self.check_relay_route(relay)?;
        } else {
            let digest = attempt_digest(relay)?;
            if !self.admitted_attempts.iter().any(|(key, _)| digest == *key) {
                return Err("browser endpoint projection differs from signed snapshot");
            }
        }
        BrowserProfileSession::check_attempt(
            self,
            relay.browser_profile_id.as_deref(),
            relay.tls_backend,
            family == TunnelTransportFamily::MasqueDerived,
            false,
        )
    }
}

fn require_chrome_tls(configured: RelayTlsBackend) -> Result<(), &'static str> {
    if configured != RelayTlsBackend::ChromeLikeExperimental
        || !cfg!(all(feature = "chrome-like-tls", any(unix, windows)))
    {
        return Err("Chrome TLS backend unavailable");
    }
    Ok(())
}

fn selected_route_recipe(
    profile: &aegis_chrome_profile::ChromeProfile,
    selected_id: &str,
    uses_quic: bool,
    uses_webrtc: bool,
) -> Result<(), &'static str> {
    #[cfg(not(feature = "sfu-media-vp8"))]
    let _ = selected_id;
    if uses_quic && !profile.quic.transport.has_complete_recipe() {
        return Err("signed browser profile has no complete QUIC recipe");
    }
    if uses_quic && !cfg!(feature = "chrome-like-quic") {
        return Err("Chrome QUIC backend unavailable");
    }
    if uses_webrtc {
        if !cfg!(all(
            target_os = "linux",
            feature = "chrome-like-tls",
            feature = "sfu-media-vp8"
        )) {
            return Err("signed browser profile has no installed D6/VP8 owner");
        }
        #[cfg(feature = "sfu-media-vp8")]
        aegis_webrtc::admit_d6_profile_selection(Some(selected_id))
            .map_err(|_| "signed browser profile has no measured D6 capture")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_route_refuses_incomplete_selected_quic_recipe_before_failover() {
        let measured = aegis_chrome_profile::chrome_stable();
        let mut incomplete = measured.clone();
        incomplete.quic.transport.version_information = None;
        let id = aegis_chrome_profile::active_browser_profile_id();
        assert!(selected_route_recipe(measured, id, false, false).is_ok());
        assert!(selected_route_recipe(&incomplete, id, true, false).is_err());
        assert_eq!(
            selected_route_recipe(measured, id, false, true).is_ok(),
            cfg!(all(
                target_os = "linux",
                feature = "chrome-like-tls",
                feature = "sfu-media-vp8"
            ))
        );
    }

    #[test]
    fn old_bundle_keeps_implicit_selection_and_cannot_gain_an_id_mid_session() {
        let session = BrowserProfileSession::admit(None, RelayTlsBackend::Rustls).unwrap();
        assert_eq!(session.selected_id(), None);
        assert!(session
            .check_attempt(None, RelayTlsBackend::Rustls, false, false)
            .is_ok());
        assert!(session
            .check_attempt(
                Some(aegis_chrome_profile::active_browser_profile_id()),
                RelayTlsBackend::Rustls,
                false,
                false
            )
            .is_err());
    }

    #[test]
    fn unknown_content_id_refuses_instead_of_falling_back() {
        let id = aegis_chrome_profile::active_browser_profile_id();
        let changed = format!("{}0", &id[..id.len() - 1]);
        assert!(BrowserProfileSession::admit(
            Some(&changed),
            RelayTlsBackend::ChromeLikeExperimental
        )
        .is_err());
        assert!(BrowserProfileSession::admit(
            Some("chrome-157.0.8103.38"),
            RelayTlsBackend::ChromeLikeExperimental
        )
        .is_err());
    }

    #[test]
    fn explicit_id_requires_real_chrome_backend_and_stays_sticky_across_attempts() {
        let id = aegis_chrome_profile::active_browser_profile_id();
        assert!(BrowserProfileSession::admit(Some(id), RelayTlsBackend::Rustls).is_err());
        let selected =
            BrowserProfileSession::admit(Some(id), RelayTlsBackend::ChromeLikeExperimental);
        if cfg!(all(feature = "chrome-like-tls", any(unix, windows))) {
            let session = selected.unwrap();
            assert_eq!(session.selected_id(), Some(id));
            assert!(session
                .check_attempt(
                    Some(id),
                    RelayTlsBackend::ChromeLikeExperimental,
                    false,
                    false
                )
                .is_ok());
            assert!(session
                .check_attempt(None, RelayTlsBackend::ChromeLikeExperimental, false, false)
                .is_err());
            assert!(session
                .check_attempt(Some(id), RelayTlsBackend::Rustls, false, false)
                .is_err());
            assert_eq!(
                session
                    .check_attempt(
                        Some(id),
                        RelayTlsBackend::ChromeLikeExperimental,
                        true,
                        false
                    )
                    .is_ok(),
                cfg!(feature = "chrome-like-quic")
            );
            assert_eq!(
                session
                    .check_attempt(
                        Some(id),
                        RelayTlsBackend::ChromeLikeExperimental,
                        false,
                        true
                    )
                    .is_ok(),
                cfg!(all(target_os = "linux", feature = "sfu-media-vp8"))
            );
        } else {
            assert!(selected.is_err());
        }
    }

    #[test]
    fn relay_preflight_rejects_local_id_mismatch_and_unadmitted_backends() {
        let id = aegis_chrome_profile::active_browser_profile_id();
        let mut relay = RelaySettings {
            transport_priority: vec![TunnelTransportFamily::GrpcStream],
            ..RelaySettings::default()
        };
        relay.browser_profile_id = Some(id.into());
        relay.policy.surface_profile_id = Some(SIGNED_CHROME_SURFACE_ID.into());
        assert!(BrowserProfileSession::admit_relay(None, &relay).is_err());
        assert!(
            BrowserProfileSession::admit_relay(Some(id), &relay).is_ok()
                == cfg!(all(feature = "chrome-like-tls", any(unix, windows)))
        );
        relay.tls_backend = RelayTlsBackend::Rustls;
        assert!(BrowserProfileSession::admit_relay(Some(id), &relay).is_err());
        relay.tls_backend = RelayTlsBackend::ChromeLikeExperimental;
        relay.transport_priority = vec![TunnelTransportFamily::MasqueDerived];
        assert!(
            BrowserProfileSession::admit_relay(Some(id), &relay).is_ok()
                == cfg!(all(
                    feature = "chrome-like-tls",
                    feature = "chrome-like-quic",
                    any(unix, windows)
                ))
        );
        relay.transport_priority = vec![TunnelTransportFamily::GrpcStream];
        relay.carrier_program = Some(aegis_core::carrier_program::CarrierProgramSettings {
            routes: vec![aegis_core::carrier_program::CarrierRoute {
                channel: CarrierChannel::SfuMedia,
                endpoint_index: 0,
            }],
            bridge: None,
            web_response: None,
            ech_scope: None,
            fronted_ech_authority: None,
        });
        assert_eq!(
            BrowserProfileSession::admit_relay(Some(id), &relay).is_ok(),
            cfg!(all(target_os = "linux", feature = "sfu-media-vp8"))
        );
    }

    #[cfg(feature = "chrome-like-tls")]
    #[test]
    fn signed_chrome_id_refuses_random_or_safari_surface_before_dial() {
        let id = aegis_chrome_profile::active_browser_profile_id();
        let mut relay = RelaySettings {
            browser_profile_id: Some(id.into()),
            transport_priority: vec![TunnelTransportFamily::GrpcStream],
            tls_backend: RelayTlsBackend::ChromeLikeExperimental,
            ..Default::default()
        };
        assert!(BrowserProfileSession::admit_relay(Some(id), &relay).is_err());
        relay.policy.surface_profile_id = Some("tablet_safari".into());
        assert!(BrowserProfileSession::admit_relay(Some(id), &relay).is_err());
        relay.policy.surface_profile_id = Some("desktop_chrome_streaming".into());
        assert!(BrowserProfileSession::admit_relay(Some(id), &relay).is_ok());
    }

    #[cfg(feature = "chrome-like-tls")]
    #[test]
    fn signed_session_refuses_route_drift_after_startup_admission() {
        let id = aegis_chrome_profile::active_browser_profile_id();
        let mut relay = RelaySettings {
            browser_profile_id: Some(id.into()),
            transport_priority: vec![TunnelTransportFamily::GrpcStream],
            tls_backend: RelayTlsBackend::ChromeLikeExperimental,
            ..Default::default()
        };
        relay.policy.surface_profile_id = Some(SIGNED_CHROME_SURFACE_ID.into());
        let session = BrowserProfileSession::admit_relay(Some(id), &relay).unwrap();
        assert!(session.check_relay_route(&relay).is_ok());

        relay.browser_profile_id = None;
        assert!(session.check_relay_route(&relay).is_err());
        relay.browser_profile_id = Some(id.into());
        relay.tls_backend = RelayTlsBackend::Rustls;
        assert!(session.check_relay_route(&relay).is_err());
        relay.tls_backend = RelayTlsBackend::ChromeLikeExperimental;
        relay.policy.surface_profile_id = Some("tablet_safari".into());
        assert!(session.check_relay_route(&relay).is_err());
        relay.policy.surface_profile_id = Some(SIGNED_CHROME_SURFACE_ID.into());
        relay.carrier_program = Some(aegis_core::carrier_program::CarrierProgramSettings {
            routes: vec![aegis_core::carrier_program::CarrierRoute {
                channel: CarrierChannel::SfuMedia,
                endpoint_index: 0,
            }],
            bridge: None,
            web_response: None,
            ech_scope: None,
            fronted_ech_authority: None,
        });
        assert!(session.check_relay_route(&relay).is_err());
    }

    #[cfg(all(
        target_os = "linux",
        feature = "chrome-like-tls",
        feature = "sfu-media-vp8"
    ))]
    #[test]
    fn signed_chrome157_media_route_is_pinned_before_broker() {
        let id = aegis_chrome_profile::active_browser_profile_id();
        let mut relay = RelaySettings {
            browser_profile_id: Some(id.into()),
            tls_backend: RelayTlsBackend::ChromeLikeExperimental,
            transport_priority: vec![TunnelTransportFamily::GrpcStream],
            ..Default::default()
        };
        relay.policy.surface_profile_id = Some(SIGNED_CHROME_SURFACE_ID.into());
        relay.carrier_program = Some(CarrierProgramSettings {
            routes: vec![aegis_core::carrier_program::CarrierRoute {
                channel: CarrierChannel::SfuMedia,
                endpoint_index: 0,
            }],
            bridge: None,
            web_response: None,
            ech_scope: None,
            fronted_ech_authority: None,
        });
        let session = BrowserProfileSession::admit_relay(Some(id), &relay).unwrap();
        assert!(session.check_relay_route(&relay).is_ok());
        relay.carrier_program = None;
        assert!(session.check_relay_route(&relay).is_err());
        relay.carrier_program = Some(CarrierProgramSettings {
            routes: vec![aegis_core::carrier_program::CarrierRoute {
                channel: CarrierChannel::SfuMedia,
                endpoint_index: 1,
            }],
            bridge: None,
            web_response: None,
            ech_scope: None,
            fronted_ech_authority: None,
        });
        assert!(session.check_relay_route(&relay).is_err());
        relay.browser_profile_id = Some("chrome-158.0.8127.18-unqualified".into());
        assert!(session.check_relay_route(&relay).is_err());
    }
}
