//! One shared read-only public bundle parser and installed online profile validator.
#[path = "profile_snapshot.rs"]
mod snapshot;
use crate::credential_path_policy::clean_absolute_directory;
#[cfg(test)]
use crate::public_profile_file::profile_digest_bytes;
use crate::public_profile_file::{
    read_public, CA_TRANSITION_FILE, MAX_PUBLIC_BYTES, MEMBERS, PROFILE_TRANSITION_FILE,
};
use aegis_core::secure_channel::{self, enrollment};
use aegis_core::wide_product::{
    inner_tls_device_ingress, resolve_inner_tls_device_profile, validate_inner_tls_device_settings,
    WideProductMode,
};
use anyhow::{ensure, Context, Result};
use rustls::pki_types::{pem::PemObject, CertificateDer, ServerName};
use serde::{Deserialize, Serialize};
#[cfg(test)]
use snapshot::accepted_bundle_names;
use snapshot::load_snapshot_with_capability;
pub use snapshot::profile_digest;
use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, SocketAddr, SocketAddrV4};
use std::path::Path;
#[cfg(windows)]
use std::path::PathBuf;

#[path = "device_bundle_profile_online.rs"]
pub mod online;

fn relay_transport_order_keys(order: &[aegis_core::TunnelTransportFamily]) -> Vec<String> {
    use aegis_core::TunnelTransportFamily;
    order
        .iter()
        .map(|family| match family {
            TunnelTransportFamily::LegacyTls => "legacy_tls",
            TunnelTransportFamily::HttpsWs => "https_ws",
            TunnelTransportFamily::GrpcStream => "grpc_stream",
            TunnelTransportFamily::GrpcDatagram => "grpc_datagram",
            TunnelTransportFamily::MasqueDerived => "masque_derived",
        })
        .map(ToString::to_string)
        .collect()
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PublicProfile {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_public_option"
    )]
    pub transport: Option<aegis_core::quic_v2_policy::TransportPermission>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_public_option"
    )]
    pub secure_grpc_path: Option<String>,
    /// Exact browser capture selected by the online enrolled profile digest.
    /// Absent old bundles retain their implicit behavior; explicit null is
    /// invalid. A new ID needs its own measured catalog and installed gate.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_public_option"
    )]
    pub browser_profile_id: Option<String>,
    /// Signed public route order for enrolled H2 endpoints. Absent on older
    /// bundles; included in the existing four-member bundle digest.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_public_option"
    )]
    pub carrier_program: Option<aegis_core::carrier_program::CarrierProgramSettings>,
    /// Explicit public SFU destinations and numeric ICE IP policy. This is
    /// digest-bound but inert for ordinary bundle/profile entrypoints.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_public_option"
    )]
    pub sfu_media: Option<aegis_core::carrier_program::SfuDeclaration>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_public_option"
    )]
    pub endpoint_bandit: Option<aegis_core::RelayEndpointBanditSettings>,
    pub schema: String,
    pub relay_server: String,
    pub outer_server_name: String,
    pub inner_server_name: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_endpoints"
    )]
    pub relay_endpoints: Option<Vec<PublicEndpoint>>,
    #[serde(default)]
    pub udp: bool,
    /// Optional resolver carried by the invitation bundle. Absent on older
    /// bundles. The Android session uses it instead of a built-in resolver.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_upstream: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_mode: Option<String>,
    /// Issuer-pinned v5 LAN capture authority. Older local profiles cannot
    /// acquire gateway scope by adding a private installer configuration.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_public_option"
    )]
    pub gateway_capability: Option<aegis_core::gateway_capability::GatewayCaptureCapability>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "online::deserialize_metadata"
    )]
    pub enrollment: Option<online::EnrollmentMetadata>,
    /// Explicit public ECHConfigList bytes, included in the profile digest.
    /// No filesystem paths, credentials, discovery or implicit TLS fallback.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_ech_config"
    )]
    pub ech_config_list: Option<String>,
    /// Public paired relay policy. The raw bundle digest binds these exact bytes;
    /// no credentials, private filesystem paths or carrier fallback are accepted.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_public_option"
    )]
    pub authenticated_shaping: Option<aegis_core::carrier_runtime::PrivacySettings>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_public_option"
    )]
    pub privacy_plan: Option<aegis_core::traffic_privacy::plan::PrivacyPlan>,
    /// Ranks only the already admitted managed relay transports.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_public_option"
    )]
    pub recent_routes: Option<aegis_core::brain::recent_routes::RecentRoutesSettings>,
    /// Explicit ordered-carrier failover policy for the v4 relay pool (D3).
    /// Absent: the default policy applies to a pool of two or more endpoints
    /// without an endpoint bandit. Bound by the profile digest; it only
    /// reorders the listed carriers and has no native-egress outcome.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_public_option"
    )]
    pub carrier_failover: Option<aegis_core::brain::carrier_failover::CarrierFailoverSettings>,
    /// Explicit macOS packet worker inputs, included in the signed public
    /// profile digest. Older profiles parse but cannot construct that worker.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_public_option"
    )]
    pub macos_packet: Option<MacosPacketPolicy>,
    /// In-memory direct-relay reuse for tests and the lab. The product loader
    /// does not read a file into this field. Not serialized into bundle.json.
    #[serde(skip)]
    pub carrier_idle_ms: Option<u64>,
    /// Separate owned Poisson control. Absent profiles stay on the tunnel.
    /// This is not authenticated shaping and it is not a carrier fallback.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_public_option"
    )]
    pub owned_poisson: Option<aegis_core::owned_poisson::OwnedPoissonPolicy>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MacosPacketPolicy {
    pub mtu: u16,
    /// Native NE DNS servers; the saved manager must request this exact list.
    pub dns_servers: Vec<IpAddr>,
    pub dns_upstream: SocketAddr,
    pub max_flows: u16,
    pub idle_ms: u64,
}

impl MacosPacketPolicy {
    pub fn validate(&self) -> Result<()> {
        fn usable_ip(ip: IpAddr) -> bool {
            match ip {
                IpAddr::V4(v4) => {
                    !v4.is_unspecified()
                        && !v4.is_multicast()
                        && !v4.is_loopback()
                        && !v4.is_link_local()
                        && !v4.is_broadcast()
                }
                IpAddr::V6(v6) => {
                    !v6.is_unspecified()
                        && !v6.is_multicast()
                        && !v6.is_loopback()
                        && !v6.is_unicast_link_local()
                        && v6.to_ipv4_mapped().is_none()
                }
            }
        }
        ensure!(
            (1280..=1500).contains(&self.mtu)
                && (1..=2).contains(&self.dns_servers.len())
                && self.dns_servers.iter().copied().all(usable_ip)
                && self.dns_upstream.port() != 0
                && usable_ip(self.dns_upstream.ip())
                && (1..=512).contains(&self.max_flows)
                && (1..=600_000).contains(&self.idle_ms),
            "invalid macOS packet policy"
        );
        Ok(())
    }
}

pub fn deserialize_public_option<'de, D, T>(
    deserializer: D,
) -> std::result::Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    // Absence preserves defaults; an explicitly supplied null is not a policy.
    T::deserialize(deserializer).map(Some)
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PublicEndpoint {
    pub server: String,
    pub server_name: String,
}

pub fn deserialize_endpoints<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<Vec<PublicEndpoint>>, D::Error> {
    Vec::<PublicEndpoint>::deserialize(deserializer).map(Some)
}

pub fn deserialize_ech_config<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<String>, D::Error> {
    String::deserialize(deserializer).map(Some)
}

impl PublicProfile {
    pub fn endpoints(&self) -> Vec<aegis_core::RelayEndpointSettings> {
        self.relay_endpoints
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(|endpoint| aegis_core::RelayEndpointSettings {
                server: endpoint.server.clone(),
                server_name: endpoint.server_name.clone(),
                masque_server: None,
                masque_server_name: None,
            })
            .collect()
    }

    /// The failover policy an installed client runs for this profile.
    pub fn effective_carrier_failover(
        &self,
    ) -> Option<aegis_core::brain::carrier_failover::CarrierFailoverSettings> {
        if self.carrier_failover.is_some() {
            return self.carrier_failover.clone();
        }
        // The last signed SFU endpoint is a separate, explicitly admitted
        // media capability. A generic two-endpoint H2 failover would turn it
        // into an ordinary carrier before the media owner is authorized.
        if self.sfu_media.is_some() {
            return None;
        }
        (self.endpoint_bandit.is_none()
            && self
                .relay_endpoints
                .as_ref()
                .is_some_and(|pool| pool.len() >= 2))
        .then(Default::default)
    }

    pub fn mode(&self) -> Result<WideProductMode> {
        self.mode_with_sfu_capability(false)
    }

    fn mode_with_sfu_capability(&self, sfu_capability: bool) -> Result<WideProductMode> {
        crate::quic_v2_admission::validate_profile(self)?;
        if self.schema == "aegis_device_bundle_v4" {
            let endpoints = self
                .relay_endpoints
                .as_ref()
                .context("v4 requires an explicit relay pool")?;
            ensure!(
                !endpoints.is_empty() && endpoints.len() <= 16,
                "relay pool must contain 1 to 16 endpoints"
            );
            ensure!(
                endpoints[0].server == self.relay_server
                    && endpoints[0].server_name == self.outer_server_name,
                "relay pool must begin with the primary endpoint"
            );
        } else {
            ensure!(
                self.relay_endpoints.is_none(),
                "relay pools require the v4 profile schema"
            );
        }
        let mode = match (self.schema.as_str(), self.product_mode.as_deref()) {
            ("aegis_device_bundle_v1", None) => WideProductMode::SocksOnly,
            ("aegis_device_bundle_v2", Some("socks-only")) => WideProductMode::SocksOnly,
            ("aegis_device_bundle_v2", Some("full-wide-tun")) => WideProductMode::FullWideTun,
            ("aegis_device_bundle_v3" | "aegis_device_bundle_v4", Some("socks-only")) => {
                WideProductMode::SocksOnly
            }
            ("aegis_device_bundle_v3" | "aegis_device_bundle_v4", Some("full-wide-tun")) => {
                WideProductMode::FullWideTun
            }
            ("aegis_device_bundle_v5", Some("gateway-lan")) => WideProductMode::GatewayLan,
            _ => anyhow::bail!("unsupported device bundle schema or product_mode"),
        };
        if self.browser_profile_id.is_some() {
            ensure!(
                self.enrollment.is_some()
                    && mode != WideProductMode::GatewayLan
                    && self.owned_poisson.is_none()
                    && (self.sfu_media.is_none() || sfu_capability),
                "browser profile selection requires an enrolled client bundle"
            );
        }
        if mode == WideProductMode::GatewayLan {
            // v5 is isolated from the v1-v4 carrier stack: the gateway's
            // client egress guard admits only the signed numeric H2 relay and
            // enrollment authority, so no other carrier option may be signed.
            ensure!(
                self.carrier_program.is_none()
                    && self.sfu_media.is_none()
                    && self.endpoint_bandit.is_none()
                    && self.ech_config_list.is_none()
                    && self.authenticated_shaping.is_none()
                    && self.privacy_plan.is_none()
                    && self.recent_routes.is_none()
                    && self.carrier_failover.is_none()
                    && self.macos_packet.is_none()
                    && self.carrier_idle_ms.is_none(),
                "LAN gateway profile refuses carrier, media, bandit, ECH, shaping, route and carrier-idle options"
            );
            ensure!(self.udp, "gateway capability requires explicit relay UDP");
            let relay: SocketAddrV4 = self
                .relay_server
                .parse()
                .context("gateway relay requires a numeric IPv4 H2 endpoint")?;
            ensure!(
                !relay.ip().is_unspecified()
                    && !relay.ip().is_multicast()
                    && !relay.ip().is_broadcast(),
                "gateway relay IPv4 endpoint is unusable"
            );
            self.gateway_capability
                .as_ref()
                .context("v5 gateway capability missing")?
                .validate()
                .map_err(anyhow::Error::msg)?;
        } else {
            ensure!(
                self.gateway_capability.is_none(),
                "local device bundle cannot declare LAN gateway capability"
            );
        }
        match (self.schema.as_str(), &self.enrollment) {
            (
                "aegis_device_bundle_v3" | "aegis_device_bundle_v4" | "aegis_device_bundle_v5",
                Some(metadata),
            ) => metadata.validate(mode)?,
            (
                "aegis_device_bundle_v3" | "aegis_device_bundle_v4" | "aegis_device_bundle_v5",
                None,
            ) => {
                anyhow::bail!("online profile requires explicit enrollment policy")
            }
            (_, Some(_)) => {
                anyhow::bail!("online enrollment requires a v3, v4 or v5 profile schema")
            }
            (_, None) => {}
        }
        if let Some(policy) = &self.carrier_failover {
            ensure!(
                self.schema == "aegis_device_bundle_v4"
                    && self.endpoint_bandit.is_none()
                    && self
                        .relay_endpoints
                        .as_ref()
                        .is_some_and(|pool| pool.len() >= 2),
                "carrier failover requires a v4 relay pool of two or more endpoints and no endpoint bandit"
            );
            policy.validate().map_err(anyhow::Error::msg)?;
        }
        if let Some(idle) = self.carrier_idle_ms {
            ensure!(
                (15_000..=aegis_core::config_types::DIRECT_CARRIER_IDLE_MS).contains(&idle),
                "carrier idle must leave 30s under the relay post-auth hold"
            );
        }
        if let Some(packet) = &self.macos_packet {
            ensure!(
                self.schema == "aegis_device_bundle_v4"
                    && mode == WideProductMode::FullWideTun
                    && self.udp,
                "macOS packet policy requires v4 full-wide UDP"
            );
            packet.validate()?;
        }
        if self.sfu_media.is_some() {
            ensure!(
                self.schema == "aegis_device_bundle_v4"
                    && mode == WideProductMode::FullWideTun
                    && self.udp
                    && self.carrier_program.as_ref().is_some_and(|program| {
                        program.routes.last().is_some_and(|route| {
                            route.channel == aegis_core::carrier_program::CarrierChannel::SfuMedia
                        })
                    }),
                "SFU media requires an explicit v4 full-wide route and UDP policy"
            );
        }
        if mode == WideProductMode::GatewayLan {
            aegis_core::wide_product::gateway_device_ingress(
                self.gateway_capability
                    .as_ref()
                    .context("gateway capability missing")?,
                self.udp,
            )
            .map_err(anyhow::Error::msg)?;
        } else {
            resolve_inner_tls_device_profile(mode, self.udp).map_err(anyhow::Error::msg)?;
        }
        Ok(mode)
    }
}

pub fn inspection(profile: &PublicProfile) -> Result<serde_json::Value> {
    let mode = profile.mode()?;
    let mut output = serde_json::to_value(profile)?;
    output["product_mode"] = mode.as_str().into();
    if mode == WideProductMode::GatewayLan {
        output["resolved"] = serde_json::to_value(
            profile
                .gateway_capability
                .as_ref()
                .context("gateway capability missing")?,
        )?;
        return Ok(output);
    }
    output["resolved"] = serde_json::to_value(
        resolve_inner_tls_device_profile(mode, profile.udp).map_err(anyhow::Error::msg)?,
    )?;
    Ok(output)
}

pub fn validate_ca(bytes: &[u8]) -> Result<()> {
    enrollment::validate_public_certificate_chain(bytes)?;
    let mut roots = rustls::RootCertStore::empty();
    for certificate in CertificateDer::pem_slice_iter(bytes) {
        roots.add(certificate.context("invalid public CA PEM")?)?;
    }
    ensure!(!roots.is_empty(), "public CA file has no certificates");
    Ok(())
}

/// Apply `carrier-idle.json`. The bytes are not part of the profile digest.
/// Values that do not leave 30 s under the relay's default hold are refused.
pub fn apply_carrier_idle_extension(profile: &mut PublicProfile, bytes: &[u8]) -> Result<()> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Extension {
        carrier_idle_ms: u64,
    }
    let extension: Extension =
        serde_json::from_slice(bytes).context("carrier idle extension rejected")?;
    let signed_max = aegis_core::config_types::DIRECT_CARRIER_IDLE_MS;
    let margin = aegis_core::config_types::CARRIER_IDLE_MARGIN_MS;
    ensure!(
        (15_000..=signed_max).contains(&extension.carrier_idle_ms)
            && extension.carrier_idle_ms.saturating_add(margin)
                <= aegis_core::config_types::POST_AUTH_IDLE_MS,
        "carrier idle must be 15000..{signed_max} ms and leave {margin} ms under the relay hold"
    );
    if profile.schema == "aegis_device_bundle_v5" {
        anyhow::bail!("LAN gateway profile refuses a carrier idle extension");
    }
    profile.carrier_idle_ms = Some(extension.carrier_idle_ms);
    Ok(())
}

pub fn load(directory: &Path) -> Result<PublicProfile> {
    load_snapshot(directory).map(|(profile, _, _)| profile)
}

pub fn load_snapshot(
    directory: &Path,
) -> Result<(PublicProfile, String, BTreeMap<String, String>)> {
    load_snapshot_with_capability(directory, false)
}

/// The media owner uses the same exact four-member snapshot and CA checks,
/// but admits the separately feature-gated SFU declaration before private IO.
pub fn load_snapshot_sfu_capability(
    directory: &Path,
) -> Result<(PublicProfile, String, BTreeMap<String, String>)> {
    load_snapshot_with_capability(directory, true)
}

pub fn validate_profile(bytes: &[u8]) -> Result<PublicProfile> {
    validate_profile_with_capability(bytes, false)
}

/// Only an installed provider with a complete, feature-gated media owner may
/// use this preflight. The ordinary public-profile validator still refuses
/// every `sfu_media` route.
pub fn validate_profile_sfu_capability(bytes: &[u8]) -> Result<PublicProfile> {
    validate_profile_with_capability(bytes, true)
}

fn validate_profile_with_capability(bytes: &[u8], sfu_capability: bool) -> Result<PublicProfile> {
    ensure!(
        bytes.len() as u64 <= MAX_PUBLIC_BYTES,
        "public bundle profile too large"
    );
    let profile: PublicProfile =
        serde_json::from_slice(bytes).context("invalid public bundle profile")?;
    profile.mode_with_sfu_capability(sfu_capability)?;
    if let Some(id) = profile.browser_profile_id.as_deref() {
        ensure!(
            cfg!(target_os = "linux"),
            "signed browser selection is admitted only by Linux client builds"
        );
        ensure!(
            aegis_chrome_profile::BrowserProfileId::parse(id).is_some(),
            "unsupported browser profile identity"
        );
        if profile.sfu_media.is_some() {
            ensure!(
                sfu_capability
                    && cfg!(all(
                        target_os = "linux",
                        feature = "chrome-like-tls",
                        feature = "sfu-media-vp8"
                    )),
                "signed SFU media requires the explicit Linux Chrome/VP8 owner"
            );
        }
    }
    let authority: http::uri::Authority = profile
        .relay_server
        .parse()
        .context("invalid relay address")?;
    ensure!(
        authority.port_u16().is_some_and(|port| port > 0),
        "relay address requires an explicit nonzero port"
    );
    ensure!(
        profile
            .secure_grpc_path
            .as_deref()
            .is_none_or(aegis_core::wire_route::valid),
        "invalid secure mount"
    );
    for name in [&profile.outer_server_name, &profile.inner_server_name] {
        ServerName::try_from(name.clone()).context("invalid public TLS server name")?;
    }
    // Validate the complete fixed policy before copying any public input or
    // pinning a profile. Full-wide DNS preview requires an IPv4 dial endpoint.
    // These are policy-only placeholders; never create or read these paths.
    // A Unix root is not an absolute path on Windows.
    #[cfg(windows)]
    let (identity, config) = (r"C:\AEGIS-policy\identity", r"C:\AEGIS-policy\config");
    #[cfg(not(windows))]
    let (identity, config) = ("/var/lib/aegis-identity/client", "/etc/aegis/client");
    policy_settings_inner(
        &profile,
        Path::new(identity),
        Path::new(config),
        false,
        sfu_capability,
    )?;
    Ok(profile)
}

pub fn settings(
    profile: &PublicProfile,
    identity: &Path,
    config: &Path,
) -> Result<aegis_core::Settings> {
    ensure!(
        clean_absolute_directory(identity) && clean_absolute_directory(config),
        "identity and config paths must be clean absolute directories"
    );
    ensure!(
        !directories_overlap(identity, config)?,
        "private device identity must be outside configuration snapshots"
    );
    policy_settings(profile, identity, config)
}

pub fn policy_settings(
    profile: &PublicProfile,
    identity: &Path,
    config: &Path,
) -> Result<aegis_core::Settings> {
    if profile.owned_poisson.is_some() {
        anyhow::bail!("owned poisson is a separate control operation");
    }
    policy_settings_with_overlay(profile, identity, config, true)
}

pub fn policy_settings_with_overlay(
    profile: &PublicProfile,
    identity: &Path,
    config: &Path,
    private_overlay: bool,
) -> Result<aegis_core::Settings> {
    if profile.owned_poisson.is_some() {
        anyhow::bail!("owned poisson is a separate control operation");
    }
    policy_settings_inner(profile, identity, config, private_overlay, false)
}

/// A provider-only policy rendering after full media feature and private
/// custody admission. The caller still has to capture every secret and hold
/// the signed profile bytes through the session terminal join.
pub fn policy_settings_with_overlay_sfu_capability(
    profile: &PublicProfile,
    identity: &Path,
    config: &Path,
) -> Result<aegis_core::Settings> {
    ensure!(
        clean_absolute_directory(identity) && clean_absolute_directory(config),
        "identity and config paths must be clean absolute directories"
    );
    ensure!(
        !directories_overlap(identity, config)?,
        "private device identity must be outside configuration snapshots"
    );
    if profile.owned_poisson.is_some() {
        anyhow::bail!("owned poisson is a separate control operation");
    }
    policy_settings_inner(profile, identity, config, false, true)
}

fn policy_settings_inner(
    profile: &PublicProfile,
    identity: &Path,
    config: &Path,
    private_overlay: bool,
    sfu_capability: bool,
) -> Result<aegis_core::Settings> {
    if let Some(policy) = &profile.owned_poisson {
        policy.validate().map_err(|error| anyhow::anyhow!(error))?;
        if profile.authenticated_shaping.is_some() {
            anyhow::bail!("owned poisson is a separate control operation");
        }
    }
    let mode = profile.mode_with_sfu_capability(sfu_capability)?;
    if sfu_capability && profile.browser_profile_id.is_some() {
        ensure!(
            cfg!(all(
                target_os = "linux",
                feature = "chrome-like-tls",
                feature = "sfu-media-vp8"
            )),
            "signed SFU media requires the explicit Linux Chrome/VP8 owner"
        );
        #[cfg(feature = "sfu-media-vp8")]
        aegis_webrtc::admit_d6_profile_selection(profile.browser_profile_id.as_deref())
            .map_err(|_| anyhow::anyhow!("signed SFU media capture rejected"))?;
    }
    let mut settings = aegis_core::Settings {
        mode: aegis_core::Mode::Relay,
        local_stealth_profile: aegis_core::LocalStealthProfile::LocalHardened,
        ..Default::default()
    };
    settings.ingress = if mode == WideProductMode::GatewayLan {
        aegis_core::wide_product::gateway_device_ingress(
            profile
                .gateway_capability
                .as_ref()
                .context("gateway capability missing")?,
            profile.udp,
        )
        .map_err(anyhow::Error::msg)?
    } else {
        inner_tls_device_ingress(mode, profile.udp).map_err(anyhow::Error::msg)?
    };
    if cfg!(windows) && mode == WideProductMode::FullWideTun {
        // The same public capture policy uses aegis-tun on Windows; do not
        // require an operator to rewrite a Linux redirect configuration.
        settings.ingress = aegis_core::IngressSettings {
            primary: aegis_core::IngressPrimary::Socks5,
            allow_fallback: false,
            wide: aegis_core::WideIngressSettings {
                enabled: false,
                ..Default::default()
            },
        };
        settings.windows_tunnel = Some(Default::default());
    }
    settings.socks.listen = "127.0.0.1:0".parse()?;
    if mode == WideProductMode::SocksOnly {
        settings.socks.auth_file = Some(identity.join("socks-auth.json"));
    }
    settings.relay.server.clone_from(&profile.relay_server);
    settings.relay.endpoints = profile.endpoints();
    settings
        .relay
        .server_name
        .clone_from(&profile.outer_server_name);
    settings.relay.auth_token.clear();
    settings.relay.ca_cert = Some(config.join("ca.pem"));
    settings.relay.transport_priority = vec![aegis_core::TunnelTransportFamily::GrpcStream];
    // The enrolled outer ClientHello is Chrome-class where this build carries
    // that stack; a build without it degrades to rustls and reports it
    // (`effective_tls_backend`). Roots, SNI and ECH policy are the same.
    settings.relay.tls_backend = aegis_core::RelayTlsBackend::ChromeLikeExperimental;
    settings.relay.browser_profile_id = profile.browser_profile_id.clone();
    if profile.browser_profile_id.is_some() {
        settings.relay.policy.surface_profile_id =
            Some(crate::browser_profile_admission::SIGNED_CHROME_SURFACE_ID.into());
    }
    if let Some(encoded) = &profile.ech_config_list {
        crate::ech_policy::inline_ech_config(encoded)?;
        if let Some(metadata) = &profile.enrollment {
            metadata.validate_ech_name()?;
        }
        settings.relay.ech_config_list_base64 = Some(encoded.clone());
    }
    settings.relay.wire_mimicry_mode = aegis_core::WireMimicryMode::Disabled;
    settings.relay.connect_timeout_ms = 5000;
    settings.relay.carrier_idle_ms = profile.carrier_idle_ms;
    settings.relay.udp_transport_priority = Some(if profile.udp {
        vec![aegis_core::TunnelTransportFamily::GrpcDatagram]
    } else {
        Vec::new()
    });
    settings.relay.grpc_path = secure_channel::GRPC_PATH.into();
    settings.relay.secure_grpc_path = profile.secure_grpc_path.clone();
    settings.relay.grpc_path_pool.clear();
    settings.relay.inner_tls = Some(secure_channel::ClientSettings {
        kx_floor: None,
        server_name: profile.inner_server_name.clone(),
        server_ca: config.join("inner-ca.pem"),
        cert: identity.join("device.pem"),
        key: identity.join("device.key"),
    });
    settings.relay.endpoint_bandit = profile.endpoint_bandit.clone();
    settings.relay.carrier_program = profile.carrier_program.clone();
    settings.relay.carrier_failover = profile.effective_carrier_failover();
    settings.relay.authenticated_shaping = profile.authenticated_shaping.clone();
    settings.privacy_plan = profile.privacy_plan.clone();
    settings.direct.recent_routes = profile.recent_routes.clone();
    // Public policy admission must precede the private overlay's credential I/O.
    settings
        .validate_privacy_plan()
        .map_err(anyhow::Error::msg)?;
    if let Some(recent) = &settings.direct.recent_routes {
        recent
            .validate(&relay_transport_order_keys(
                &settings.relay.transport_priority,
            ))
            .map_err(anyhow::Error::msg)?;
    }
    if private_overlay {
        settings.relay.https_bridge = online::load_https_bridge(identity)?;
        settings.relay.web_response = crate::device_web_response::load(identity)?;
    }
    settings.validate_ech().map_err(anyhow::Error::msg)?;
    // Public preflight has no private bridge credential. Validate its signed
    // route and authority/path contract, then validate the remaining device
    // policy without constructing a runnable bridge config. Render without an
    // identity is validate-only and never writes these planning settings.
    if sfu_capability {
        let program = settings
            .relay
            .carrier_program
            .as_ref()
            .context("SFU capability requires signed route program")?;
        let media = profile
            .sfu_media
            .as_ref()
            .context("SFU capability requires signed media declaration")?;
        program
            .validate_public_sfu_capability(&settings.relay, media)
            .map_err(anyhow::Error::msg)?;
        let mut preview = settings.clone();
        preview.relay.carrier_program = None;
        validate_inner_tls_device_settings(mode, profile.udp, &preview)
            .map_err(anyhow::Error::msg)?;
    } else if !private_overlay
        && settings
            .relay
            .carrier_program
            .as_ref()
            .is_some_and(|program| program.bridge.is_some() || program.web_response.is_some())
    {
        settings
            .relay
            .carrier_program
            .as_ref()
            .unwrap()
            .validate_public(&settings.relay)
            .map_err(anyhow::Error::msg)?;
        let mut preview = settings.clone();
        preview.relay.carrier_program = None;
        if mode == WideProductMode::GatewayLan {
            aegis_core::wide_product::validate_gateway_device_settings(
                profile
                    .gateway_capability
                    .as_ref()
                    .context("gateway capability missing")?,
                profile.udp,
                &preview,
            )
            .map_err(anyhow::Error::msg)?;
        } else {
            validate_inner_tls_device_settings(mode, profile.udp, &preview)
                .map_err(anyhow::Error::msg)?;
        }
    } else {
        if mode == WideProductMode::GatewayLan {
            aegis_core::wide_product::validate_gateway_device_settings(
                profile
                    .gateway_capability
                    .as_ref()
                    .context("gateway capability missing")?,
                profile.udp,
                &settings,
            )
            .map_err(anyhow::Error::msg)?;
        } else {
            validate_inner_tls_device_settings(mode, profile.udp, &settings)
                .map_err(anyhow::Error::msg)?;
        }
    }
    Ok(settings)
}

#[cfg(not(windows))]
pub fn directories_overlap(left: &Path, right: &Path) -> Result<bool> {
    Ok(left.starts_with(right) || right.starts_with(left))
}

include!("device_bundle_gateway_tests.rs");

#[cfg(windows)]
pub fn directories_overlap(left: &Path, right: &Path) -> Result<bool> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Globalization::{CompareStringOrdinal, CSTR_EQUAL};

    fn resolved(path: &Path) -> Result<PathBuf> {
        aegis_core::windows_file::reject_reparse_ancestry(path)?;
        let mut ancestor = path;
        let mut missing = Vec::new();
        loop {
            match ancestor.canonicalize() {
                Ok(mut absolute) => {
                    for part in missing.into_iter().rev() {
                        absolute.push(part);
                    }
                    return Ok(absolute);
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    missing.push(ancestor.file_name().context("directory ancestor missing")?);
                    ancestor = ancestor.parent().context("directory root missing")?;
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
    // Resolve existing short-name/drive-prefix aliases. Missing descendants
    // still require the OS ordinal case comparison, including Unicode names.
    let left = resolved(left)?;
    let right = resolved(right)?;
    for (a, b) in left.components().zip(right.components()) {
        let a: Vec<u16> = a.as_os_str().encode_wide().collect();
        let b: Vec<u16> = b.as_os_str().encode_wide().collect();
        let order = unsafe {
            CompareStringOrdinal(
                a.as_ptr(),
                a.len().try_into()?,
                b.as_ptr(),
                b.len().try_into()?,
                1,
            )
        };
        if order == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if order != CSTR_EQUAL {
            return Ok(false);
        }
    }
    Ok(true)
}

include!("device_bundle_profile_tests.rs");
