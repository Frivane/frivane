//! Platform-neutral validation of Windows system-tunnel intent.
use serde::{Deserialize, Serialize};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
};

/// The tunnel adapter a Windows kit brings. The kit decides; the client never
/// falls back from one to the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelAdapter {
    /// Wintun, signed by WireGuard LLC and Microsoft: `tunnel.driver` is
    /// exactly `wintun.dll`, the file next to aegis-client.exe.
    Wintun,
    /// The kit's own test-signed aegis-tun driver: `tunnel.driver` is empty.
    AegisTun,
}
/// `tunnel.driver` of a kit that brings Wintun.
pub const WINTUN_DRIVER: &str = "wintun.dll";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WindowsTunnelSettings {
    pub adapter_name: String,
    /// Empty for aegis-tun, `wintun.dll` for Wintun; nothing else.
    pub driver: PathBuf,
    /// Empty means both complete address families. A nonempty list is an
    /// explicit split tunnel and must never be reported as full protection.
    pub include_routes: Vec<String>,
    pub dns_upstream: SocketAddr,
    pub configure_dns: bool,
    pub kill_switch: bool,
    pub max_flows: usize,
    pub idle_timeout_secs: u64,
    pub mtu: u32,
}
impl Default for WindowsTunnelSettings {
    fn default() -> Self {
        Self {
            adapter_name: "AEGIS".into(),
            driver: PathBuf::new(),
            include_routes: vec![],
            dns_upstream: "9.9.9.9:53".parse().unwrap(),
            configure_dns: true,
            kill_switch: true,
            max_flows: 256,
            idle_timeout_secs: crate::secure_channel::default_tcp_idle_ms() / 1000,
            mtu: 1280,
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Prefix {
    pub address: IpAddr,
    pub length: u8,
}
impl Prefix {
    pub fn parse(value: &str) -> Result<Self, String> {
        let (address, length) = value.split_once('/').ok_or("route requires a prefix")?;
        let address: IpAddr = address.parse().map_err(|_| "invalid route address")?;
        let length: u8 = length.parse().map_err(|_| "invalid prefix length")?;
        let valid = match address {
            IpAddr::V4(ip) if length <= 32 => {
                u32::from(ip) & (u32::MAX.checked_shr(length.into()).unwrap_or(0)) == 0
            }
            IpAddr::V6(ip) if length <= 128 => {
                u128::from(ip) & (u128::MAX.checked_shr(length.into()).unwrap_or(0)) == 0
            }
            _ => false,
        };
        if !valid {
            return Err("route must use a canonical network prefix".into());
        }
        Ok(Self { address, length })
    }
    pub fn contains(&self, address: IpAddr) -> bool {
        match (self.address, address) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                let mask = u32::MAX.checked_shl((32 - self.length).into()).unwrap_or(0);
                u32::from(a) & mask == u32::from(b) & mask
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                let mask = u128::MAX
                    .checked_shl((128 - self.length).into())
                    .unwrap_or(0);
                u128::from(a) & mask == u128::from(b) & mask
            }
            _ => false,
        }
    }
}
pub const CLIENT_V4: Ipv4Addr = Ipv4Addr::new(198, 19, 255, 1);
pub const ANCHOR_V4: Ipv4Addr = Ipv4Addr::new(198, 19, 255, 2);
pub const CLIENT_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0xae61, 0, 0, 0, 0, 0, 1);
pub const ANCHOR_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0xae61, 0, 0, 0, 0, 0, 2);
impl WindowsTunnelSettings {
    pub fn relay_pins(&self, relay: &crate::RelaySettings) -> Result<Vec<SocketAddr>, String> {
        use crate::TunnelTransportFamily as T;
        let udp = relay
            .udp_transport_priority
            .as_deref()
            .unwrap_or(&relay.transport_priority);
        if self.include_routes.is_empty() && udp.first() != Some(&T::GrpcDatagram) {
            return Err("full system tunnel requires grpc_datagram first for UDP; QUIC DATAGRAM cannot carry arbitrary fragmented UDP sizes".into());
        }
        if !relay.transport_priority.iter().any(|t| {
            matches!(
                t,
                T::LegacyTls | T::HttpsWs | T::GrpcStream | T::MasqueDerived
            )
        }) || !udp
            .iter()
            .any(|t| matches!(t, T::GrpcDatagram | T::MasqueDerived))
        {
            return Err("system tunnel requires executable TCP and UDP relay transports".into());
        }
        let mut values = vec![];
        if relay.endpoints.is_empty() {
            values.push(relay.server.as_str());
            if let Some(v) = relay.masque_server.as_deref() {
                values.push(v);
            }
        } else {
            for endpoint in &relay.endpoints {
                values.push(endpoint.server.as_str());
                if let Some(v) = endpoint
                    .masque_server
                    .as_deref()
                    .or(relay.masque_server.as_deref())
                {
                    values.push(v);
                }
            }
        }
        let mut pins = vec![];
        for value in values {
            let addr: SocketAddr = value.parse().map_err(|_| {
                "tunnel relay requires numeric dial addresses and a separate TLS server_name"
            })?;
            let synthetic = match addr.ip() {
                IpAddr::V4(v) => v.octets()[0] == 198 && (18..=19).contains(&v.octets()[1]),
                IpAddr::V6(v) => {
                    v.to_ipv4_mapped().is_some()
                        || v.segments()[0] == 0xfd00 && v.segments()[1] == 0xae61
                }
            };
            if addr.port() == 0
                || addr.ip().is_unspecified()
                || addr.ip().is_multicast()
                || synthetic
            {
                return Err("invalid pinned relay endpoint".into());
            }
            if !pins.contains(&addr) {
                pins.push(addr);
            }
        }
        if pins.is_empty() || pins.len() > 128 {
            return Err("relay endpoint count rejected".into());
        }
        Ok(pins)
    }
    pub fn routes(&self) -> Result<Vec<Prefix>, String> {
        let values = if self.include_routes.is_empty() {
            vec![
                "0.0.0.0/1".into(),
                "128.0.0.0/1".into(),
                "::/1".into(),
                "8000::/1".into(),
            ]
        } else {
            self.include_routes.clone()
        };
        if values.len() > 128 {
            return Err("too many split routes".into());
        }
        let mut result = Vec::new();
        for value in values {
            let prefix = Prefix::parse(&value)?;
            if result.contains(&prefix) {
                return Err("duplicate capture route".into());
            }
            result.push(prefix);
        }
        Ok(result)
    }
    pub fn adapter(&self) -> Result<TunnelAdapter, String> {
        match self.driver.to_str() {
            Some("") => Ok(TunnelAdapter::AegisTun),
            Some(WINTUN_DRIVER) => Ok(TunnelAdapter::Wintun),
            _ => Err(format!(
                "Windows tunnel.driver must be empty (aegis-tun) or exactly {WINTUN_DRIVER} (Wintun)"
            )),
        }
    }
    pub fn validate(&self) -> Result<(), String> {
        self.adapter()?;
        if self.adapter_name.is_empty()
            || self.adapter_name.len() > 64
            || !self
                .adapter_name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b" -_".contains(&c))
        {
            return Err("invalid adapter name".into());
        }
        if !(1280..=1500).contains(&self.mtu)
            || !(1..=512).contains(&self.max_flows)
            || !(5..=crate::secure_channel::MAX_TCP_IDLE_MS / 1000)
                .contains(&self.idle_timeout_secs)
        {
            return Err("tunnel resource limits rejected".into());
        }
        if self.dns_upstream.port() == 0
            || self.dns_upstream.ip().is_unspecified()
            || self.dns_upstream.ip().is_multicast()
            || self.dns_upstream.ip().is_loopback()
        {
            return Err("DNS upstream must be a remote unicast resolver".into());
        }
        if self.include_routes.is_empty() && (!self.kill_switch || !self.configure_dns) {
            return Err("full tunnel requires the kill switch and tunnel DNS".into());
        }
        self.routes()?;
        Ok(())
    }
}
/// PnP device instance path of the aegis-tun software device the client
/// creates for `adapter_name`: enumerator `AEGIS` under `SWD`, instance ID
/// equal to the name-derived GUID. The driver binds the adapter by this
/// identity; tools find a live adapter by it, never by interface alias.
pub fn adapter_instance_path(adapter_name: &str) -> String {
    let guid = crate::aegis_tun_ring::stable_adapter_guid(adapter_name);
    format!("SWD\\AEGIS\\{}", crate::aegis_tun_ring::instance_id(&guid))
}

/// Parse a registry `NetCfgInstanceId` (`{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}`)
/// into the 128-bit big-endian GUID value.
pub fn parse_interface_guid(text: &str) -> Option<u128> {
    let inner = text.strip_prefix('{')?.strip_suffix('}')?;
    let groups: Vec<&str> = inner.split('-').collect();
    if groups.iter().map(|group| group.len()).collect::<Vec<_>>() != [8, 4, 4, 4, 12]
        || !inner.bytes().all(|c| c == b'-' || c.is_ascii_hexdigit())
    {
        return None;
    }
    u128::from_str_radix(&groups.concat(), 16).ok()
}

/// Repeat `query` while Windows answers ERROR_NOT_FOUND (1168), at most for
/// `limit`. Any other answer, and the last "not found", go to the caller.
pub fn while_absent<T>(
    limit: std::time::Duration,
    mut query: impl FnMut() -> std::io::Result<T>,
) -> std::io::Result<T> {
    let deadline = std::time::Instant::now() + limit;
    loop {
        match query() {
            Err(error)
                if error.raw_os_error() == Some(1168) && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            answer => return answer,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_missing_interface_is_waited_for_and_not_forever() {
        use std::{io::Error, time::Duration};
        let mut calls = 0;
        let found = while_absent(Duration::from_secs(5), || {
            calls += 1;
            if calls < 3 {
                return Err(Error::from_raw_os_error(1168));
            }
            Ok(calls)
        });
        assert_eq!(found.unwrap(), 3);

        let mut calls = 0;
        let refused: std::io::Result<()> = while_absent(Duration::from_secs(5), || {
            calls += 1;
            Err(Error::from_raw_os_error(5))
        });
        assert_eq!(refused.unwrap_err().raw_os_error(), Some(5));
        assert_eq!(calls, 1);

        let absent: std::io::Result<()> =
            while_absent(Duration::ZERO, || Err(Error::from_raw_os_error(1168)));
        assert_eq!(absent.unwrap_err().raw_os_error(), Some(1168));
    }

    #[test]
    fn full_profile_accepts_masque_tcp_with_large_datagram_transport() {
        let settings = WindowsTunnelSettings::default();
        let relay = crate::RelaySettings {
            server: "192.0.2.1:443".into(),
            transport_priority: vec![crate::TunnelTransportFamily::MasqueDerived],
            udp_transport_priority: Some(vec![crate::TunnelTransportFamily::GrpcDatagram]),
            ..Default::default()
        };
        assert_eq!(
            settings.relay_pins(&relay).unwrap(),
            vec!["192.0.2.1:443".parse::<SocketAddr>().unwrap()]
        );
    }
    #[test]
    fn full_routes_cover_both_families() {
        let cfg = WindowsTunnelSettings::default();
        cfg.validate().unwrap();
        for ip in ["1.1.1.1", "192.168.1.1", "2606:4700::1111", "fd42::1"] {
            assert_eq!(
                cfg.routes()
                    .unwrap()
                    .iter()
                    .filter(|p| p.contains(ip.parse().unwrap()))
                    .count(),
                1
            );
        }
    }
    #[test]
    fn malformed_routes_and_unsafe_scope_are_rejected() {
        for value in ["10.1.2.3/8", "::1/64", "1.1.1.1/33", "::/129", "1.1.1.1"] {
            assert!(Prefix::parse(value).is_err());
        }
        let cfg = WindowsTunnelSettings {
            kill_switch: false,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
    }
    #[test]
    fn driver_names_exactly_one_adapter_and_nothing_else() {
        let mut cfg = WindowsTunnelSettings::default();
        assert!(cfg.driver.as_os_str().is_empty());
        assert_eq!(cfg.adapter(), Ok(TunnelAdapter::AegisTun));
        assert!(cfg.validate().is_ok());
        cfg.driver = "wintun.dll".into();
        assert_eq!(cfg.adapter(), Ok(TunnelAdapter::Wintun));
        assert!(cfg.validate().is_ok());
        // No other file, no path, no other spelling: the DLL is the one
        // next to aegis-client.exe that the kit pinned.
        for other in [
            "WINTUN.DLL",
            "bin\\wintun.dll",
            "C:\\x\\wintun.dll",
            "aegis-tun.sys",
            " wintun.dll",
        ] {
            cfg.driver = other.into();
            assert!(cfg.adapter().is_err(), "{other}");
            assert!(cfg.validate().is_err(), "{other}");
        }
    }
    #[test]
    fn adapter_identity_is_the_software_device_instance_not_the_alias() {
        // The ABI's worked example: "AEGIS" -> 686fa4ce-d968-5961-926a-aa15901ee2d0.
        assert_eq!(
            adapter_instance_path("AEGIS"),
            "SWD\\AEGIS\\686FA4CE-D968-5961-926A-AA15901EE2D0"
        );
        assert_ne!(
            adapter_instance_path("AEGIS"),
            adapter_instance_path("AEGIS-Test")
        );
        assert_eq!(
            parse_interface_guid("{686fa4ce-d968-5961-926a-aa15901ee2d0}"),
            Some(0x686fa4ce_d968_5961_926a_aa15901ee2d0)
        );
        for bad in [
            "686fa4ce-d968-5961-926a-aa15901ee2d0",
            "{686fa4ce-d968-5961-926a-aa15901ee2d}",
            "{686fa4ce-d968-5961-926a-aa15901ee2dx}",
            "{686fa4ced9685961926aaa15901ee2d0}",
            "{+86fa4ce-d968-5961-926a-aa15901ee2d0}",
            "",
        ] {
            assert_eq!(parse_interface_guid(bad), None, "{bad}");
        }
    }
}
