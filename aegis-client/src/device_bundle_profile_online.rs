//! Explicit online additions to an immutable four-member public device profile.
use super::{load, profile_digest, read_public, WideProductMode};
use aegis_client::browser_profile_admission::{BrowserProfileSession, SIGNED_CHROME_SURFACE_ID};
pub use aegis_client::credential_path_policy::validate_https_bridge_credential_file;
use aegis_core::{
    secure_channel::{
        ca_transition::{CaTransition, ProfileTransition},
        enrollment_tls, registry,
    },
    RelaySettings,
};
use anyhow::{ensure, Context, Result};
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use std::net::SocketAddrV4;
use std::path::{Path, PathBuf};

/// Private installed carrier intent is separate from the public four-file pin.
/// Only a missing leaf under an already trusted parent means no overlay.
pub fn load_https_bridge(
    identity: &Path,
) -> Result<Option<aegis_core::https_bridge::ClientSettings>> {
    use aegis_core::{https_bridge, secret_file};
    ensure!(
        https_bridge::clean_absolute(identity) && super::clean_absolute_directory(identity),
        "HTTPS bridge sidecar rejected"
    );
    let path = identity.join(https_bridge::SIDECAR);
    secret_file::trusted_read_parent(&path)
        .map_err(|_| anyhow::anyhow!("HTTPS bridge sidecar rejected"))?;
    let bytes = match secret_file::read(&path, 8192) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            // A disappeared parent must not be interpreted as an absent leaf.
            secret_file::trusted_read_parent(&path)
                .map_err(|_| anyhow::anyhow!("HTTPS bridge sidecar rejected"))?;
            return Ok(None);
        }
        Err(_) => return Err(anyhow::anyhow!("HTTPS bridge sidecar rejected")),
    };
    let input = std::str::from_utf8(&bytes)
        .map_err(|_| anyhow::anyhow!("HTTPS bridge sidecar rejected"))?;
    // TOML diagnostics can contain source text; discard the parser's error.
    let bridge: https_bridge::ClientSettings =
        toml::from_str(input).map_err(|_| anyhow::anyhow!("HTTPS bridge sidecar rejected"))?;
    validate_https_bridge_credential_file(&bridge)?;
    bridge
        .load_credential()
        .map_err(|_| anyhow::anyhow!("HTTPS bridge credential rejected"))?;
    Ok(Some(bridge))
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentMetadata {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "aegis_core::enrollment_route_serde::optional"
    )]
    grpc_path: Option<String>,
    protocol: String,
    authority_server: String,
    outer_server_name: String,
    inner_server_name: String,
    automatic_renewal: bool,
    renewal_policy: String,
}

#[cfg(test)]
#[path = "enrollment_metadata_tests.rs"]
mod enrollment_mount_tests;

pub fn deserialize_metadata<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<EnrollmentMetadata>, D::Error> {
    // Missing is allowed only for v1/v2; an explicit null must not make an
    // otherwise unknown online field silently acceptable in historical schemas.
    EnrollmentMetadata::deserialize(deserializer).map(Some)
}

impl EnrollmentMetadata {
    pub fn validate_ech_name(&self) -> Result<()> {
        ensure!(
            matches!(
                ServerName::try_from(self.outer_server_name.clone())?,
                ServerName::DnsName(_)
            ),
            "ECH enrollment carrier requires a DNS TLS server name"
        );
        Ok(())
    }

    pub fn validate(&self, mode: WideProductMode) -> Result<()> {
        aegis_core::enrollment_route::carrier_path(self.grpc_path.as_deref())?;
        ensure!(
            self.protocol == "aegis-enrollment-v1"
                && self.automatic_renewal
                && self.renewal_policy == "same-key-v1",
            "unsupported online enrollment or renewal policy"
        );
        validate_authority(&self.authority_server)?;
        for name in [&self.outer_server_name, &self.inner_server_name] {
            ensure!(name.len() <= 253, "enrollment TLS name is too long");
            ServerName::try_from(name.clone()).context("invalid enrollment TLS server name")?;
        }
        if matches!(
            mode,
            WideProductMode::FullWideTun | WideProductMode::GatewayLan
        ) {
            let address: SocketAddrV4 = self
                .authority_server
                .parse()
                .context("full-wide enrollment requires a pinned IPv4 authority endpoint")?;
            let ip = address.ip();
            ensure!(
                !ip.is_unspecified()
                    && !ip.is_multicast()
                    && !ip.is_broadcast()
                    && ip.octets()[..2] != [198, 18]
                    && ip.octets()[..2] != [198, 19],
                "enrollment authority is unusable or overlaps the DNS preview pool"
            );
        }
        Ok(())
    }
}

fn validate_authority(value: &str) -> Result<()> {
    ensure!(
        !value.is_empty()
            && value.len() <= 512
            && value.is_ascii()
            && !value.bytes().any(|b| b.is_ascii_whitespace()
                || b.is_ascii_control()
                || matches!(b, b'@' | b'/' | b'?' | b'#' | b'\\')),
        "enrollment authority must be a host and explicit port, without URL/userinfo"
    );
    let authority: http::uri::Authority = value.parse().context("invalid enrollment authority")?;
    ensure!(
        !authority.host().is_empty() && authority.port_u16().is_some_and(|p| p > 0),
        "enrollment authority requires a host and nonzero port"
    );
    let host = authority
        .host()
        .trim_start_matches('[')
        .trim_end_matches(']');
    ServerName::try_from(host.to_owned()).context("invalid enrollment authority host")?;
    Ok(())
}

/// Construction validates the profile and its complete four-file digest; it
/// never rewrites a prepared device's existing trust pin.
pub struct OnlineProfile {
    digest: String,
    carrier: RelaySettings,
    tls: enrollment_tls::ClientSettings,
}

/// Protected identity-record custody for a signed browser profile. Version 2
/// of the device record requires this complete pair; an old digest by itself
/// must never be interpreted as proof that the predecessor had no browser ID.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserProfileBinding {
    profile_sha256: String,
    browser_profile_id: String,
}

impl BrowserProfileBinding {
    pub fn new(profile_sha256: &str, browser_profile_id: &str) -> Result<Self> {
        aegis_core::secure_channel::enrollment::protocol::digest(profile_sha256)?;
        ensure!(
            aegis_chrome_profile::BrowserProfileId::parse(browser_profile_id).is_some(),
            "protected browser identity rejected"
        );
        Ok(Self {
            profile_sha256: profile_sha256.to_owned(),
            browser_profile_id: browser_profile_id.to_owned(),
        })
    }

    pub fn profile_sha256(&self) -> &str {
        &self.profile_sha256
    }

    pub fn browser_profile_id(&self) -> &str {
        &self.browser_profile_id
    }

    pub fn validate(&self) -> Result<()> {
        Self::new(&self.profile_sha256, &self.browser_profile_id).map(|_| ())
    }
}

#[derive(Deserialize)]
struct BrowserRecordView {
    version: u8,
    #[serde(default)]
    browser_profile_binding: Option<BrowserProfileBinding>,
}

/// Read-only view of the retained response at the stopped-ingress cut. Full
/// receipt verification and all mutations remain with the identity store.
#[derive(Deserialize)]
struct BrowserReplayView {
    profile_transition: Option<ProfileTransition>,
    successor_browser_binding: Option<BrowserProfileBinding>,
}

fn preflight_cross_id_replay(
    identity: &Path,
    predecessor: &BrowserProfileBinding,
    successor_digest: &str,
    successor_id: &str,
) -> Result<()> {
    let raw = aegis_core::secret_file::read(&identity.join("online-response.json"), 256 * 1024)
        .map_err(|_| anyhow::anyhow!("browser recovery response missing or invalid"))?;
    let saved: BrowserReplayView = serde_json::from_slice(&raw)
        .map_err(|_| anyhow::anyhow!("browser recovery response missing or invalid"))?;
    let statement = saved
        .profile_transition
        .context("browser recovery profile transition missing")?;
    let expected = BrowserProfileBinding::new(successor_digest, successor_id)?;
    ensure!(
        saved.successor_browser_binding.as_ref() == Some(&expected)
            && statement.successor_browser_profile_id.as_deref() == Some(successor_id)
            && statement.predecessor_profile_sha256 == predecessor.profile_sha256()
            && statement.successor_profile_sha256 == successor_digest,
        "browser recovery successor binding rejected"
    );
    statement
        .verify_binding(&read_public(&identity.join("device-ca.pem"))?)
        .map_err(|_| anyhow::anyhow!("browser recovery profile transition rejected"))
}

fn stored_browser_binding(identity: &Path) -> Result<Option<BrowserProfileBinding>> {
    let path = identity.join("identity.json");
    let raw = match aegis_core::secret_file::read(&path, 16 * 1024) {
        Ok(raw) => raw,
        // Library-only tests use a digest pin without a prepared identity.
        // The product renew path requires the protected record before request.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(anyhow::anyhow!("protected browser identity rejected")),
    };
    let record: BrowserRecordView = serde_json::from_slice(&raw)
        .map_err(|_| anyhow::anyhow!("protected browser identity rejected"))?;
    match (record.version, record.browser_profile_binding) {
        (1, None) => Ok(None),
        (2, Some(binding)) => {
            binding.validate()?;
            Ok(Some(binding))
        }
        _ => Err(anyhow::anyhow!("protected browser identity rejected")),
    }
}

fn pinned_browser_identity(identity: &Path, pinned_digest: &str) -> Result<Option<String>> {
    let binding = stored_browser_binding(identity)?;
    if let Some(binding) = binding.as_ref() {
        ensure!(
            binding.profile_sha256() == pinned_digest,
            "protected browser identity differs from pinned public bundle"
        );
    }
    Ok(binding.map(|binding| binding.browser_profile_id().to_owned()))
}

/// Bind the already validated public browser ID to this enrollment-only
/// carrier. The returned runtime capability is kept in memory across the
/// outer gRPC attempt; it is never copied from a local configuration file.
pub(super) fn bind_enrollment_browser_identity(
    mut carrier: RelaySettings,
    signed_id: Option<&str>,
) -> Result<RelaySettings> {
    let Some(id) = signed_id else {
        return Ok(carrier);
    };
    carrier.tls_backend = aegis_core::RelayTlsBackend::ChromeLikeExperimental;
    carrier.browser_profile_id = Some(id.to_owned());
    carrier.policy.surface_profile_id = Some(SIGNED_CHROME_SURFACE_ID.to_owned());
    carrier.transport_priority = vec![aegis_core::TunnelTransportFamily::GrpcStream];
    carrier.udp_transport_priority = Some(Vec::new());
    let session = BrowserProfileSession::admit_relay(Some(id), &carrier)
        .map_err(|_| anyhow::anyhow!("signed enrollment browser profile rejected"))?;
    carrier.browser_profile_runtime = Some(std::sync::Arc::new(session));
    Ok(carrier)
}

/// A transition request is signed against the predecessor public digest.
/// Its enrollment wire identity comes only from the protected predecessor
/// record. A distinct successor ID is allowed only for the same-CA profile
/// transition whose validated successor binding enters the response journal.
fn enrollment_browser_id_for_renewal<'a>(
    successor_id: Option<&'a str>,
    predecessor_digest: Option<&str>,
    predecessor_id: Option<&'a str>,
    profile_only_transition: bool,
) -> Result<Option<&'a str>> {
    if predecessor_digest.is_some() {
        if successor_id != predecessor_id {
            ensure!(
                profile_only_transition && successor_id.is_some() && predecessor_id.is_some(),
                "browser profile transition requires two supported signed identities"
            );
        }
        return Ok(predecessor_id);
    }
    Ok(successor_id)
}

/// Public metadata only: privileged parent must not read worker-owned stores
/// or HTTPS bridge credentials to select its exact authority TCP exception.
#[cfg(target_os = "macos")]
pub fn full_wide_authority_pin(bundle: &Path) -> Result<std::net::SocketAddr> {
    let profile = load(bundle)?;
    ensure!(
        profile.mode()? == WideProductMode::FullWideTun && profile.udp,
        "worker bundle requires full-wide-tun with UDP"
    );
    let metadata = profile
        .enrollment
        .context("worker bundle requires online identity")?;
    let address: std::net::SocketAddr = metadata
        .authority_server
        .parse()
        .map_err(|_| anyhow::anyhow!("worker authority must be a numeric pin"))?;
    ensure!(
        address.port() > 0 && !address.ip().is_unspecified() && !address.ip().is_multicast(),
        "worker authority pin rejected"
    );
    Ok(address)
}

impl OnlineProfile {
    /// Match the installed traffic configuration to the immutable public
    /// profile before local repair, network access or ingress initialization.
    pub fn for_runtime(bundle: &Path, settings: &aegis_core::Settings) -> Result<(Self, PathBuf)> {
        Self::for_runtime_with_recovery(bundle, settings, false, false)
    }

    /// Read-only admission for an explicit installed Linux SFU media owner.
    /// Ordinary startup and stopped-ingress renewal keep their old validator.
    pub fn for_runtime_sfu_capability(
        bundle: &Path,
        settings: &aegis_core::Settings,
    ) -> Result<(Self, PathBuf)> {
        Self::for_runtime_with_recovery(bundle, settings, false, true)
    }

    /// Stopped-ingress preflight immediately before authenticated RESPONSE
    /// replay. All public/config/trust and exact browser-ID checks still run;
    /// only the v2 digest may lag the already published successor pin.
    pub fn validate_before_recovery(
        bundle: &Path,
        settings: &aegis_core::Settings,
    ) -> Result<PathBuf> {
        let (_, identity) = Self::for_runtime_with_recovery(bundle, settings, true, false)?;
        Ok(identity)
    }

    fn for_runtime_with_recovery(
        bundle: &Path,
        settings: &aegis_core::Settings,
        before_recovery: bool,
        sfu_capability: bool,
    ) -> Result<(Self, PathBuf)> {
        ensure!(
            super::clean_absolute_directory(bundle),
            "online runtime bundle requires a clean absolute directory"
        );
        let public = if sfu_capability {
            super::load_snapshot_sfu_capability(bundle)?.0
        } else {
            load(bundle)?
        };
        if sfu_capability {
            let program = settings
                .relay
                .carrier_program
                .as_ref()
                .context("SFU owner requires signed route program")?;
            let media = public
                .sfu_media
                .as_ref()
                .context("SFU owner requires signed media declaration")?;
            program
                .validate_public_sfu_capability(&settings.relay, media)
                .map_err(anyhow::Error::msg)?;
            let signed_id = public
                .browser_profile_id
                .as_deref()
                .context("SFU owner requires signed Chrome profile")?;
            BrowserProfileSession::admit_relay(Some(signed_id), &settings.relay)
                .map_err(anyhow::Error::msg)?;
        }
        if public.browser_profile_id.is_some() {
            ensure!(
                cfg!(target_os = "linux"),
                "signed browser selection is not admitted on this platform"
            );
        }
        // Bind optional installed algorithms to the same immutable four-member
        // public profile before accessing any private overlay or identity file.
        // The topology snapshot, when the operator requires one, is a field of
        // this same public bandit object. It is not fetched on a new channel.
        ensure!(
            public.owned_poisson.is_none(),
            "owned poisson is a separate control operation"
        );
        ensure!(
            serde_json::to_value(&settings.relay.endpoint_bandit)?
                == serde_json::to_value(&public.endpoint_bandit)?
                && settings.relay.carrier_program == public.carrier_program
                && settings.relay.authenticated_shaping == public.authenticated_shaping
                && serde_json::to_value(&settings.privacy_plan)?
                    == serde_json::to_value(&public.privacy_plan)?
                && serde_json::to_value(&settings.direct.recent_routes)?
                    == serde_json::to_value(&public.recent_routes)?
                && settings.relay.carrier_failover == public.effective_carrier_failover(),
            "online runtime research policy differs from public profile"
        );
        let identity = settings
            .relay
            .inner_tls
            .as_ref()
            .context("online runtime requires device inner TLS")?;
        let directory = identity
            .key
            .parent()
            .context("device identity directory missing")?;
        ensure!(
            super::clean_absolute_directory(directory)
                && identity.key == directory.join("device.key")
                && identity.cert == directory.join("device.pem")
                && !directory.starts_with(bundle)
                && !bundle.starts_with(directory),
            "online runtime requires final identity files outside the public bundle"
        );
        ensure!(
            settings.relay.https_bridge == load_https_bridge(directory)?,
            "online runtime HTTPS bridge differs from private installed policy"
        );
        ensure!(
            settings.relay.web_response == crate::device_web_response::load(directory)?,
            "online runtime web-response differs from private installed policy"
        );
        let mode = public.mode_with_sfu_capability(sfu_capability)?;
        if mode == WideProductMode::GatewayLan {
            aegis_core::wide_product::validate_gateway_device_settings(
                public
                    .gateway_capability
                    .as_ref()
                    .context("gateway capability missing")?,
                public.udp,
                settings,
            )
            .map_err(anyhow::Error::msg)?;
        } else {
            let mut preview = settings.clone();
            if sfu_capability {
                // The exact signed SFU suffix was checked above. Validate
                // the remaining H2 and inner-TLS policy independently.
                preview.relay.carrier_program = None;
            }
            aegis_core::wide_product::validate_inner_tls_device_settings(
                mode,
                public.udp,
                if sfu_capability { &preview } else { settings },
            )
            .map_err(anyhow::Error::msg)?;
        }
        ensure!(
            settings.relay.server == public.relay_server
                && settings.relay.browser_profile_id == public.browser_profile_id
                && settings.relay.server_name == public.outer_server_name
                && settings.relay.endpoints == public.endpoints()
                && identity.server_name == public.inner_server_name,
            "online runtime traffic configuration differs from public profile"
        );
        ensure!(
            settings.relay.ech_config_list_base64 == public.ech_config_list
                && (public.ech_config_list.is_none() || settings.relay.ech_config_list.is_none()),
            "online runtime ECH configuration differs from public profile"
        );
        let outer_ca = settings
            .relay
            .ca_cert
            .as_deref()
            .context("outer trust missing")?;
        for (installed, member) in [
            (outer_ca, "outer-ca.pem"),
            (identity.server_ca.as_path(), "inner-ca.pem"),
            (directory.join("device-ca.pem").as_path(), "device-ca.pem"),
        ] {
            ensure!(
                read_public(installed)? == read_public(&bundle.join(member))?,
                "online runtime trust anchors differ from public profile"
            );
        }
        let mut online = if sfu_capability {
            Self::load_at(bundle, directory, None, None, false, None, true)?
        } else {
            Self::load(bundle, directory)?
        };
        online.tls.kx_floor = aegis_core::secure_channel::kx_floor_local::device_paths(
            directory,
            identity.kx_floor.as_ref(),
        )?;
        if before_recovery {
            let binding = stored_browser_binding(directory)?;
            if binding
                .as_ref()
                .map(BrowserProfileBinding::browser_profile_id)
                != public.browser_profile_id.as_deref()
            {
                let predecessor = binding
                    .as_ref()
                    .context("installed browser identity differs from protected public pin")?;
                let successor = public
                    .browser_profile_id
                    .as_deref()
                    .context("installed browser identity differs from protected public pin")?;
                preflight_cross_id_replay(directory, predecessor, online.digest(), successor)?;
            }
            if binding
                .as_ref()
                .is_some_and(|binding| binding.profile_sha256() != online.digest())
            {
                // The only caller is stopped-ingress response replay. Without
                // its retained journal, no digest lag may pass this preflight.
                aegis_core::secret_file::read(&directory.join("online-response.json"), 256 * 1024)
                    .map_err(|_| anyhow::anyhow!("browser recovery response missing or invalid"))?;
            }
        } else {
            ensure!(
                pinned_browser_identity(directory, online.digest())?.as_deref()
                    == public.browser_profile_id.as_deref(),
                "installed browser identity differs from protected public pin"
            );
        }
        ensure!(
            settings.relay.https_bridge == online.carrier.https_bridge,
            "online runtime HTTPS bridge changed during validation"
        );
        Ok((online, directory.to_owned()))
    }

    pub fn load(bundle: &Path, identity: &Path) -> Result<Self> {
        Self::load_at(bundle, identity, None, None, false, None, false)
    }

    /// Renewal against a bundle whose digest no longer matches the pin. The
    /// request keeps the pinned profile. The pin changes only after the
    /// predecessor CA's signature is checked again with the issued certificate.
    pub fn load_renewal(
        bundle: &Path,
        identity: &Path,
    ) -> Result<(Self, Option<RenewalTransition>)> {
        let ca_path = bundle.join(crate::public_profile_file::CA_TRANSITION_FILE);
        let profile_path = bundle.join(crate::public_profile_file::PROFILE_TRANSITION_FILE);
        let has_ca = ca_path
            .try_exists()
            .map_err(|_| anyhow::anyhow!("CA transition rejected"))?;
        let has_profile = profile_path
            .try_exists()
            .map_err(|_| anyhow::anyhow!("profile transition rejected"))?;
        ensure!(
            !has_ca || !has_profile,
            "public bundle transition types conflict"
        );
        if !has_ca && !has_profile {
            let online = Self::load(bundle, identity)?;
            ensure!(
                pinned_browser_identity(identity, online.digest())?.as_deref()
                    == online.browser_profile_id(),
                "protected browser identity differs from current public bundle"
            );
            return Ok((online, None));
        }
        let bundle_digest = profile_digest(bundle)?;
        let recorded = read_public(&identity.join("bundle-profile.sha256"))?;
        let pin = std::str::from_utf8(&recorded)
            .map_err(|_| anyhow::anyhow!("online profile differs from the prepared trust pin"))?
            .trim();
        let predecessor_id = pinned_browser_identity(identity, pin)?;
        if pin == bundle_digest {
            let online = Self::load(bundle, identity)?;
            ensure!(
                online.carrier.browser_profile_id.as_deref() == predecessor_id.as_deref(),
                "protected browser identity differs from current public bundle"
            );
            return Ok((online, None));
        }
        let predecessor = read_public(&identity.join("device-ca.pem"))?;
        let successor = read_public(&bundle.join("device-ca.pem"))?;
        if has_profile {
            let statement: ProfileTransition = serde_json::from_slice(&read_public(&profile_path)?)
                .map_err(|_| anyhow::anyhow!("profile transition rejected"))?;
            ensure!(
                predecessor == successor,
                "profile transition cannot change device CA"
            );
            statement
                .verify(&predecessor, registry::unix_now()?)
                .map_err(|_| anyhow::anyhow!("profile transition rejected"))?;
            ensure!(
                pin == statement.predecessor_profile_sha256
                    && bundle_digest == statement.successor_profile_sha256,
                "profile transition rejected"
            );
            let (successor_public, successor_digest, _) = super::load_snapshot(bundle)?;
            ensure!(
                successor_digest == bundle_digest,
                "profile transition bundle changed during validation"
            );
            let successor_browser_binding = successor_public
                .browser_profile_id
                .as_deref()
                .map(|id| BrowserProfileBinding::new(&successor_digest, id))
                .transpose()?;
            if predecessor_id.as_deref() != successor_public.browser_profile_id.as_deref() {
                ensure!(
                    statement.successor_browser_profile_id.as_deref()
                        == successor_public.browser_profile_id.as_deref(),
                    "cross-ID profile transition requires signed successor ID"
                );
            } else if let Some(signed_id) = statement.successor_browser_profile_id.as_deref() {
                ensure!(
                    Some(signed_id) == successor_public.browser_profile_id.as_deref(),
                    "signed successor ID differs from public bundle"
                );
            }
            return Ok((
                Self::load_at(
                    bundle,
                    identity,
                    Some(pin),
                    predecessor_id.as_deref(),
                    true,
                    Some(&bundle_digest),
                    false,
                )?,
                Some(RenewalTransition::Profile(ProfileRenewal {
                    transition: statement,
                    successor_bundle: bundle.to_owned(),
                    successor_browser_binding,
                })),
            ));
        }
        let statement: CaTransition = serde_json::from_slice(&read_public(&ca_path)?)
            .map_err(|_| anyhow::anyhow!("CA transition rejected"))?;
        statement
            .verify(&predecessor, &successor, registry::unix_now()?)
            .map_err(|_| anyhow::anyhow!("CA transition rejected"))?;
        ensure!(
            pin == statement.predecessor_profile_sha256
                && bundle_digest == statement.successor_profile_sha256
                && sha256_hex(&successor) == statement.successor_ca_sha256
                && sha256_hex(&predecessor) == statement.predecessor_ca_sha256,
            "CA transition rejected"
        );
        Ok((
            Self::load_at(
                bundle,
                identity,
                Some(pin),
                predecessor_id.as_deref(),
                false,
                Some(&bundle_digest),
                false,
            )?,
            Some(RenewalTransition::Ca(CaRenewal {
                transition: statement,
                successor_ca_pem: successor,
            })),
        ))
    }

    fn load_at(
        bundle: &Path,
        identity: &Path,
        request_profile: Option<&str>,
        predecessor_id: Option<&str>,
        profile_only_transition: bool,
        expected_successor_digest: Option<&str>,
        sfu_capability: bool,
    ) -> Result<Self> {
        let (profile, digest, _) = if sfu_capability {
            super::load_snapshot_sfu_capability(bundle)?
        } else {
            super::load_snapshot(bundle)?
        };
        if let Some(expected) = expected_successor_digest {
            ensure!(
                digest == expected,
                "transition bundle changed during enrollment preparation"
            );
        }
        let browser_id = enrollment_browser_id_for_renewal(
            profile.browser_profile_id.as_deref(),
            request_profile,
            predecessor_id,
            profile_only_transition,
        )?;
        let metadata = profile
            .enrollment
            .context("online enrollment requires a v3, v4 or v5 profile")?;
        let recorded = read_public(&identity.join("bundle-profile.sha256"))?;
        let bound = request_profile.unwrap_or(digest.as_str());
        if request_profile.is_some() {
            ensure!(
                std::str::from_utf8(&recorded)
                    .map_err(|_| {
                        anyhow::anyhow!("online profile differs from the prepared trust pin")
                    })?
                    .trim()
                    == bound,
                "online profile differs from the prepared trust pin"
            );
        } else {
            ensure!(
                recorded == digest.as_bytes(),
                "online profile differs from the prepared trust pin"
            );
        }
        if profile.ech_config_list.is_some() {
            metadata.validate_ech_name()?;
        }
        let mut carrier = RelaySettings {
            server: metadata.authority_server,
            secure_grpc_path: metadata.grpc_path,
            server_name: metadata.outer_server_name,
            ca_cert: Some(bundle.join("outer-ca.pem")),
            auth_token: String::new(),
            connect_timeout_ms: 5000,
            ..Default::default()
        };
        // Admit the signed browser identity before private sidecar reads or
        // any TLS/HTTP preparation. The later gRPC dial rechecks this in-memory
        // binding after optional enrollment overlays are applied.
        carrier = bind_enrollment_browser_identity(carrier, browser_id)?;
        carrier.https_bridge = load_https_bridge(identity)?;
        if let Some(bridge) = &carrier.https_bridge {
            bridge
                .validate_authority(&carrier.server_name)
                .map_err(|_| anyhow::anyhow!("HTTPS bridge enrollment authority rejected"))?;
        }
        if let Some(encoded) = profile.ech_config_list {
            carrier.ech_config_list_base64 = Some(encoded);
            // Required ECH rides the Chrome-class stack where it is compiled
            // in (or the dial fails before I/O); otherwise rustls, reported.
            carrier.tls_backend = aegis_core::RelayTlsBackend::ChromeLikeExperimental;
            carrier.transport_priority = vec![aegis_core::TunnelTransportFamily::GrpcStream];
            carrier.udp_transport_priority = Some(Vec::new());
            aegis_core::Settings {
                relay: carrier.clone(),
                ..Default::default()
            }
            .validate_ech()
            .map_err(anyhow::Error::msg)?;
        }
        let tls = enrollment_tls::ClientSettings {
            kx_floor: aegis_core::secure_channel::kx_floor_local::device_paths(identity, None)?,
            server_name: metadata.inner_server_name,
            server_ca: bundle.join("inner-ca.pem"),
        };
        Ok(Self {
            digest: bound.to_owned(),
            carrier,
            tls,
        })
    }
    pub fn digest(&self) -> &str {
        &self.digest
    }
    pub fn browser_profile_id(&self) -> Option<&str> {
        self.carrier.browser_profile_id.as_deref()
    }
    pub fn carrier(&self) -> &RelaySettings {
        &self.carrier
    }
    pub fn tls(&self) -> &enrollment_tls::ClientSettings {
        &self.tls
    }
}

/// A bundle may carry this beside the four profile files. It is not part of
/// the profile digest. The predecessor CA must have signed it.
pub struct CaRenewal {
    pub transition: CaTransition,
    pub successor_ca_pem: Vec<u8>,
}

pub enum RenewalTransition {
    Ca(CaRenewal),
    Profile(ProfileRenewal),
}

/// A same-CA signed successor. Enrollment still uses the protected predecessor
/// identity; this held successor binding is published only with the receipt.
pub struct ProfileRenewal {
    pub transition: ProfileTransition,
    pub successor_bundle: PathBuf,
    pub successor_browser_binding: Option<BrowserProfileBinding>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes))
}

/// The store receives only a validated intent and serializes its pin change.
/// No ordinary profile load/renew call may overwrite bundle-profile.sha256.
pub struct OnlineMigration {
    old_digest: String,
    new_digest: String,
}

impl OnlineMigration {
    pub fn validate(old_bundle: &Path, new_bundle: &Path) -> Result<Self> {
        let old = load(old_bundle)?;
        let new = load(new_bundle)?;
        ensure!(
            matches!(
                old.schema.as_str(),
                "aegis_device_bundle_v1" | "aegis_device_bundle_v2"
            ) && new.schema == "aegis_device_bundle_v3",
            "online migration requires a v1/v2 predecessor and v3 successor"
        );
        ensure!(
            old.browser_profile_id.is_none() && new.browser_profile_id.is_none(),
            "online migration cannot introduce an unbound browser identity"
        );
        ensure!(
            old.mode()? == new.mode()?
                && old.udp == new.udp
                && old.relay_server == new.relay_server
                && old.outer_server_name == new.outer_server_name
                && old.inner_server_name == new.inner_server_name,
            "online migration cannot change the relay, identity or product policy"
        );
        for name in &super::MEMBERS[1..] {
            ensure!(
                read_public(&old_bundle.join(name))? == read_public(&new_bundle.join(name))?,
                "online migration cannot replace trust anchors"
            );
        }
        Ok(Self {
            old_digest: profile_digest(old_bundle)?,
            new_digest: profile_digest(new_bundle)?,
        })
    }
    pub fn old_digest(&self) -> &str {
        &self.old_digest
    }
    pub fn new_digest(&self) -> &str {
        &self.new_digest
    }
}

#[cfg(test)]
mod browser_carrier_tests {
    use super::*;

    #[test]
    fn signed_chrome_enrollment_carrier_selects_exact_id_before_dial() {
        let id = aegis_chrome_profile::active_browser_profile_id();
        let legacy = RelaySettings::default();
        let unchanged = bind_enrollment_browser_identity(legacy.clone(), None).unwrap();
        assert!(unchanged.browser_profile_id.is_none());
        assert!(unchanged.browser_profile_runtime.is_none());
        assert_eq!(unchanged.tls_backend, legacy.tls_backend);

        let result = bind_enrollment_browser_identity(legacy.clone(), Some(id));
        if cfg!(feature = "chrome-like-tls") {
            let selected = result.unwrap();
            assert_eq!(selected.browser_profile_id.as_deref(), Some(id));
            assert_eq!(
                selected.tls_backend,
                aegis_core::RelayTlsBackend::ChromeLikeExperimental
            );
            assert_eq!(
                selected.policy.surface_profile_id.as_deref(),
                Some(SIGNED_CHROME_SURFACE_ID)
            );
            assert!(selected.browser_profile_runtime.is_some());
            let binding = selected.browser_profile_runtime.as_ref().unwrap();
            assert!(binding
                .check_attempt(&selected, aegis_core::TunnelTransportFamily::GrpcStream)
                .is_ok());
            let mut drifted = selected.clone();
            drifted.browser_profile_id = None;
            assert!(binding
                .check_attempt(&drifted, aegis_core::TunnelTransportFamily::GrpcStream)
                .is_err());
            let mut downgraded = selected.clone();
            downgraded.tls_backend = aegis_core::RelayTlsBackend::Rustls;
            assert!(binding
                .check_attempt(&downgraded, aegis_core::TunnelTransportFamily::GrpcStream)
                .is_err());
            assert_eq!(
                selected.transport_priority,
                vec![aegis_core::TunnelTransportFamily::GrpcStream]
            );
            assert_eq!(selected.udp_transport_priority, Some(Vec::new()));
        } else {
            assert!(
                result.is_err(),
                "signed Chrome must refuse without its TLS backend"
            );
        }
        assert!(bind_enrollment_browser_identity(legacy, Some("chrome-158-unqualified")).is_err());
    }

    #[test]
    fn signed_successor_renewal_refuses_without_predecessor_browser_identity() {
        let id = aegis_chrome_profile::active_browser_profile_id();
        assert_eq!(
            enrollment_browser_id_for_renewal(Some(id), None, None, false).unwrap(),
            Some(id)
        );
        assert_eq!(
            enrollment_browser_id_for_renewal(Some(id), Some("old-digest"), Some(id), false)
                .unwrap(),
            Some(id)
        );
        assert!(
            enrollment_browser_id_for_renewal(None, Some("old-digest"), Some(id), false).is_err()
        );
        assert!(
            enrollment_browser_id_for_renewal(Some(id), Some("old-digest"), None, false).is_err()
        );
        assert_eq!(
            enrollment_browser_id_for_renewal(None, Some("old-digest"), None, false).unwrap(),
            None
        );
    }

    #[test]
    fn profile_only_cross_id_renewal_keeps_protected_wire_identity() {
        let old = aegis_chrome_profile::active_browser_profile_id();
        let synthetic = "chrome-999.0.0.0-test-only";
        assert_eq!(
            enrollment_browser_id_for_renewal(
                Some(synthetic),
                Some("old-digest"),
                Some(old),
                true,
            )
            .unwrap(),
            Some(old)
        );
        assert!(enrollment_browser_id_for_renewal(
            Some(synthetic),
            Some("old-digest"),
            Some(old),
            false,
        )
        .is_err());
    }
}
