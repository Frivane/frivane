//! Public, issuer-pinned B-14 LAN gateway capture declaration.
//!
//! This is a separate capability from legacy gateway-tproxy and local
//! FullWideTun. The host LAN inventory is private administrator input; its
//! canonical digest is bound into the enrolled four-member public profile.
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayCaptureCapability {
    pub schema: String,
    pub scope_sha256: String,
    pub listen_port: u16,
    pub ip_families: Vec<String>,
    pub tcp_transport: String,
    pub udp_transport: String,
    pub dns_udp_transport: String,
    pub dns_tcp_transport: String,
    pub ipv6_policy: String,
}

impl GatewayCaptureCapability {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.schema != "aegis_lan_gateway_capability_v1"
            || self.scope_sha256.len() != 64
            || !self
                .scope_sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            || self.listen_port == 0
            || self.ip_families.len() != 1
            || self.ip_families[0] != "ipv4"
            || self.tcp_transport != "grpc_stream_inner_tls"
            || self.udp_transport != "grpc_datagram_inner_tls"
            || self.dns_udp_transport != "grpc_datagram_inner_tls"
            || self.dns_tcp_transport != "grpc_stream_inner_tls"
            || self.ipv6_policy != "deny"
        {
            return Err("signed LAN gateway capture capability is incomplete or unsafe");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateway_capability_requires_all_carried_legs_and_explicit_ipv6_deny() {
        let mut policy = GatewayCaptureCapability {
            schema: "aegis_lan_gateway_capability_v1".into(),
            scope_sha256: "a".repeat(64),
            listen_port: 15080,
            ip_families: vec!["ipv4".into()],
            tcp_transport: "grpc_stream_inner_tls".into(),
            udp_transport: "grpc_datagram_inner_tls".into(),
            dns_udp_transport: "grpc_datagram_inner_tls".into(),
            dns_tcp_transport: "grpc_stream_inner_tls".into(),
            ipv6_policy: "deny".into(),
        };
        assert!(policy.validate().is_ok());
        policy.dns_udp_transport = "native".into();
        assert!(policy.validate().is_err());
        policy.dns_udp_transport = "grpc_datagram_inner_tls".into();
        policy.ip_families.push("ipv6".into());
        assert!(policy.validate().is_err());
    }
}
