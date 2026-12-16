//! IP Helper configuration with exact ownership of added routes. Physical
//! adapters, their default routes and their DNS configuration are never edited.
//! Which rows may be created, kept or deleted is decided in
//! [`crate::windows_route_journal`]; this module is its native route table.
use crate::tunnel_policy::{while_absent, Prefix, ANCHOR_V4, CLIENT_V4, CLIENT_V6};
pub use crate::windows_route_journal::Route;
use crate::windows_route_journal::{install_owned, release_owned, Release, RouteRows};
use crate::windows_route_owner::{InstallOwner, Proof, RouteObservation};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ptr,
};
use windows_sys::Win32::{
    NetworkManagement::{IpHelper::*, Ndis::*},
    Networking::WinSock::*,
};

/// How long a new adapter may take to get its IP interfaces and addresses.
const ADAPTER_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// The interface index, source address and next hop a packet to `ip`
/// leaves by now. The source changes with the interface's address even
/// when the gateway and its default route stay the same.
pub fn path_to(ip: IpAddr) -> io::Result<(u32, IpAddr, IpAddr)> {
    let mut row = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    check(unsafe {
        GetBestRoute2(
            ptr::null(),
            0,
            ptr::null(),
            &sockaddr(ip),
            0,
            &mut row,
            &mut source,
        )
    })?;
    Ok((row.InterfaceIndex, address(source), address(row.NextHop)))
}

/// The duplicate-address state of `address` on interface `index`
/// (`NL_DAD_STATE`: 1 tentative, 2 duplicate, 3 deprecated, 4 preferred).
pub fn address_state(index: u32, address: IpAddr) -> io::Result<i32> {
    let mut row = MIB_UNICASTIPADDRESS_ROW {
        InterfaceIndex: index,
        Address: sockaddr(address),
        ..Default::default()
    };
    check(unsafe { GetUnicastIpAddressEntry(&mut row) })?;
    Ok(row.DadState)
}

fn check(code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}
pub fn sockaddr(address: IpAddr) -> SOCKADDR_INET {
    let mut result = SOCKADDR_INET::default();
    match address {
        IpAddr::V4(ip) => {
            result.Ipv4.sin_family = AF_INET;
            result.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
        }
        IpAddr::V6(ip) => {
            result.Ipv6.sin6_family = AF_INET6;
            result.Ipv6.sin6_addr.u.Byte = ip.octets();
        }
    }
    result
}
fn address(value: SOCKADDR_INET) -> IpAddr {
    unsafe {
        if value.si_family == AF_INET {
            Ipv4Addr::from(value.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()).into()
        } else {
            Ipv6Addr::from(value.Ipv6.sin6_addr.u.Byte).into()
        }
    }
}
impl Route {
    fn key_row(&self) -> MIB_IPFORWARD_ROW2 {
        let mut row = MIB_IPFORWARD_ROW2::default();
        unsafe { InitializeIpForwardEntry(&mut row) };
        row.InterfaceLuid = NET_LUID_LH { Value: self.luid };
        row.InterfaceIndex = self.index;
        row.DestinationPrefix = IP_ADDRESS_PREFIX {
            Prefix: sockaddr(self.prefix.address),
            PrefixLength: self.prefix.length,
        };
        row.NextHop = sockaddr(self.next_hop);
        if self.next_hop.is_ipv6() {
            row.NextHop.Ipv6.Anonymous.sin6_scope_id = self.scope_id;
        }
        row
    }
    fn stamped_row(&self) -> io::Result<MIB_IPFORWARD_ROW2> {
        let stamp = self.owner().stamp().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "route has no install owner")
        })?;
        let mut row = self.key_row();
        row.Metric = self.metric;
        row.Protocol = MIB_IPPROTO_NETMGMT;
        row.ValidLifetime = u32::MAX;
        row.PreferredLifetime = stamp;
        row.Immortal = true;
        Ok(row)
    }
    fn observation(row: &MIB_IPFORWARD_ROW2) -> RouteObservation {
        let next_hop = address(row.NextHop);
        RouteObservation {
            luid: unsafe { row.InterfaceLuid.Value },
            prefix_address: address(row.DestinationPrefix.Prefix),
            prefix_length: row.DestinationPrefix.PrefixLength,
            next_hop,
            scope_id: if next_hop.is_ipv6() {
                unsafe { row.NextHop.Ipv6.Anonymous.sin6_scope_id }
            } else {
                0
            },
            metric: row.Metric,
            preferred_lifetime: row.PreferredLifetime,
            valid_lifetime: row.ValidLifetime,
            immortal: row.Immortal,
            protocol_netmgmt: row.Protocol == MIB_IPPROTO_NETMGMT,
        }
    }
    pub fn exists(&self) -> io::Result<bool> {
        IpHelper.observe(self).map(|row| row.is_some())
    }
}
/// The native route table behind the journal's create, keep and delete rules.
/// IP Helper's delete key is interface, destination prefix and next hop; it
/// ignores the owner stamp, so every delete follows a readback decision in
/// [`release_owned`]. IP Helper has no conditional delete: a third party that
/// replaces the row between that readback and the delete is outside this check.
pub struct IpHelper;
impl RouteRows for IpHelper {
    fn observe(&mut self, route: &Route) -> io::Result<Option<RouteObservation>> {
        let mut row = route.key_row();
        match unsafe { GetIpForwardEntry2(&mut row) } {
            0 => Ok(Some(Route::observation(&row))),
            1168 | 2 => Ok(None),
            code => Err(io::Error::from_raw_os_error(code as i32)),
        }
    }
    fn create(&mut self, route: &Route) -> io::Result<()> {
        check(unsafe { CreateIpForwardEntry2(&route.stamped_row()?) })
    }
    fn delete(&mut self, route: &Route) -> io::Result<bool> {
        match unsafe { DeleteIpForwardEntry2(&route.key_row()) } {
            0 => Ok(true),
            1168 | 2 => Ok(false),
            code => Err(io::Error::from_raw_os_error(code as i32)),
        }
    }
}
/// Snapshot a relay endpoint's native path BEFORE capture routes are applied.
pub fn native_route(ip: IpAddr) -> io::Result<Route> {
    let mut row = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    check(unsafe {
        GetBestRoute2(
            ptr::null(),
            0,
            ptr::null(),
            &sockaddr(ip),
            0,
            &mut row,
            &mut source,
        )
    })?;
    Ok(Route {
        luid: unsafe { row.InterfaceLuid.Value },
        index: row.InterfaceIndex,
        prefix: Prefix {
            address: ip,
            length: if ip.is_ipv4() { 32 } else { 128 },
        },
        next_hop: address(row.NextHop),
        scope_id: if ip.is_ipv6() {
            unsafe { row.NextHop.Ipv6.Anonymous.sin6_scope_id }
        } else {
            0
        },
        metric: 0,
        owner_generation: 0,
    })
}
/// Stable physical default-route fingerprint. Lifetimes do not matter; a
/// gateway/interface/metric change requires rebuilding the pinned relay path.
pub fn default_route_signature(tunnel_luid: u64) -> io::Result<Vec<(u64, String, u32)>> {
    let mut table = ptr::null_mut();
    check(unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table) })?;
    struct Table(*mut MIB_IPFORWARD_TABLE2);
    impl Drop for Table {
        fn drop(&mut self) {
            unsafe {
                FreeMibTable(self.0.cast());
            }
        }
    }
    let table = Table(table);
    let count = unsafe { (*table.0).NumEntries } as usize;
    if count > 8192 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let rows = unsafe { std::slice::from_raw_parts((*table.0).Table.as_ptr(), count) };
    let mut result = vec![];
    for row in rows {
        let luid = unsafe { row.InterfaceLuid.Value };
        if luid != tunnel_luid && row.DestinationPrefix.PrefixLength == 0 {
            result.push((luid, address(row.NextHop).to_string(), row.Metric));
        }
    }
    result.sort();
    Ok(result)
}
/// NET_LUID of the live aegis-tun adapter for `name`, found by the software
/// device the client created for it (`SWD\AEGIS\<name GUID>`), the identity
/// the driver binds. Never by interface alias: nothing sets the alias, and a
/// leftover adapter with the same alias (an old Wintun "AEGIS") is not ours.
/// `NotFound` when that device is not present.
pub fn adapter_luid(name: &str) -> io::Result<u64> {
    use windows_sys::Win32::{
        Devices::DeviceAndDriverInstallation::{
            CM_Locate_DevNodeW, CM_Open_DevNode_Key, RegDisposition_OpenExisting,
            CM_LOCATE_DEVNODE_NORMAL, CM_REGISTRY_SOFTWARE, CR_SUCCESS,
        },
        System::Registry::{RegCloseKey, RegQueryValueExW, HKEY, KEY_READ, REG_SZ},
    };
    struct Key(HKEY);
    impl Drop for Key {
        fn drop(&mut self) {
            unsafe { RegCloseKey(self.0) };
        }
    }
    let wide = |text: &str| -> Vec<u16> { text.encode_utf16().chain(Some(0)).collect() };
    let not_found = |what: &str| io::Error::new(io::ErrorKind::NotFound, what.to_owned());
    let path = wide(&crate::tunnel_policy::adapter_instance_path(name));
    let mut device = 0u32;
    if unsafe { CM_Locate_DevNodeW(&mut device, path.as_ptr(), CM_LOCATE_DEVNODE_NORMAL) }
        != CR_SUCCESS
    {
        return Err(not_found("aegis-tun software device is not present"));
    }
    let mut key: HKEY = ptr::null_mut();
    if unsafe {
        CM_Open_DevNode_Key(
            device,
            KEY_READ,
            0,
            RegDisposition_OpenExisting,
            &mut key,
            CM_REGISTRY_SOFTWARE,
        )
    } != CR_SUCCESS
        || key.is_null()
    {
        return Err(not_found("aegis-tun device has no network driver key"));
    }
    let key = Key(key);
    let value = wide("NetCfgInstanceId");
    let mut text = [0u16; 64];
    let mut bytes = (text.len() * 2) as u32;
    let mut kind = 0u32;
    check(unsafe {
        RegQueryValueExW(
            key.0,
            value.as_ptr(),
            ptr::null(),
            &mut kind,
            text.as_mut_ptr().cast(),
            &mut bytes,
        )
    })?;
    let units = (bytes as usize / 2).min(text.len());
    let text = String::from_utf16(&text[..units])
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
    let guid = crate::tunnel_policy::parse_interface_guid(text.trim_end_matches('\0'))
        .filter(|_| kind == REG_SZ)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "adapter interface GUID"))?;
    let mut luid = NET_LUID_LH { Value: 0 };
    check(unsafe {
        ConvertInterfaceGuidToLuid(&windows_sys::core::GUID::from_u128(guid), &mut luid)
    })?;
    Ok(unsafe { luid.Value })
}
/// NET_LUID of the live Wintun adapter for `name`: Wintun creates it with
/// the name-derived interface GUID the client requests. `NotFound` while no
/// session holds it (Wintun removes the adapter when the client closes it).
pub fn wintun_luid(name: &str) -> io::Result<u64> {
    let guid = crate::aegis_tun_ring::stable_adapter_guid(name);
    let guid = windows_sys::core::GUID {
        data1: guid.data1,
        data2: guid.data2,
        data3: guid.data3,
        data4: guid.data4,
    };
    let mut luid = NET_LUID_LH { Value: 0 };
    check(unsafe { ConvertInterfaceGuidToLuid(&guid, &mut luid) })?;
    Ok(unsafe { luid.Value })
}
pub struct NetworkGuard {
    pub routes: Vec<Route>,
    pub luid: u64,
    pub index: u32,
    cleanup_on_drop: bool,
}
impl NetworkGuard {
    /// Owns routes on an existing adapter without changing its address or DNS
    /// configuration. Routes added through this guard are removed on drop.
    pub fn route_only(luid: u64) -> io::Result<Self> {
        let value = NET_LUID_LH { Value: luid };
        let mut index = 0;
        check(unsafe { ConvertInterfaceLuidToIndex(&value, &mut index) })?;
        Ok(Self {
            routes: vec![],
            luid,
            index,
            cleanup_on_drop: true,
        })
    }
    pub fn configure(luid: u64, mtu: u32, dns: bool) -> io::Result<Self> {
        let value = NET_LUID_LH { Value: luid };
        let guard = Self::route_only(luid)?;
        for ip in [IpAddr::V4(CLIENT_V4), IpAddr::V6(CLIENT_V6)] {
            let mut row = MIB_UNICASTIPADDRESS_ROW::default();
            unsafe { InitializeUnicastIpAddressEntry(&mut row) };
            row.Address = sockaddr(ip);
            row.InterfaceLuid = value;
            row.OnLinkPrefixLength = if ip.is_ipv4() { 32 } else { 128 };
            row.DadState = IpDadStatePreferred;
            row.ValidLifetime = u32::MAX;
            row.PreferredLifetime = u32::MAX;
            let mut interface = MIB_IPINTERFACE_ROW::default();
            unsafe { InitializeIpInterfaceEntry(&mut interface) };
            interface.Family = if ip.is_ipv4() { AF_INET } else { AF_INET6 };
            interface.InterfaceLuid = value;
            // The adapter has its index before IPv4 and IPv6 are bound to it.
            // Until then this call says "element not found".
            while_absent(ADAPTER_WAIT, || {
                check(unsafe { GetIpInterfaceEntry(&mut interface) })
            })?;
            interface.NlMtu = mtu;
            interface.UseAutomaticMetric = false;
            interface.Metric = 0;
            interface.DadTransmits = 0;
            interface.SitePrefixLength = 0;
            interface.RouterDiscoveryBehavior = RouterDiscoveryDisabled;
            check(unsafe { SetIpInterfaceEntry(&mut interface) })?;
            check(unsafe { CreateUnicastIpAddressEntry(&row) })?;
            // Creation is not a readiness guarantee. Configure DAD before
            // adding addresses and query actual state before publishing routes
            // or SCM readiness and accepting the first DNS packet.
            let deadline = std::time::Instant::now() + ADAPTER_WAIT;
            loop {
                check(unsafe { GetUnicastIpAddressEntry(&mut row) })?;
                if row.DadState == IpDadStatePreferred {
                    break;
                }
                // Right after a restart the adapter is still down, and Windows
                // reports its addresses as invalid or deprecated until it is
                // up. Only a duplicate is final.
                if row.DadState == IpDadStateDuplicate {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        "another interface already uses the tunnel address",
                    ));
                }
                if std::time::Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!(
                            "tunnel address readiness timed out in state {}",
                            row.DadState
                        ),
                    ));
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
        }
        if dns {
            let mut guid = windows_sys::core::GUID::from_u128(0);
            check(unsafe { ConvertInterfaceLuidToGuid(&value, &mut guid) })?;
            let mut names: Vec<u16> = ANCHOR_V4
                .to_string()
                .encode_utf16()
                .chain(Some(0))
                .collect();
            let settings = DNS_INTERFACE_SETTINGS {
                Version: DNS_INTERFACE_SETTINGS_VERSION1,
                Flags: (DNS_SETTING_NAMESERVER
                    | DNS_SETTING_REGISTRATION_ENABLED
                    | DNS_SETTINGS_ENABLE_LLMNR) as u64,
                NameServer: names.as_mut_ptr(),
                RegistrationEnabled: 0,
                EnableLLMNR: 0,
                ..Default::default()
            };
            check(unsafe { SetInterfaceDnsSettings(guid, &settings) })?;
        }
        Ok(guard)
    }
    /// Create `route` with its owner stamp. The durable journal is written
    /// before this call. An identical pre-existing row is never adopted. If
    /// the readback does not carry the stamp, the row just created is removed
    /// before the error returns, so recovery never meets an unproven row from
    /// this call.
    pub fn add(&mut self, route: Route) -> io::Result<()> {
        install_owned(&mut IpHelper, &route)?;
        self.routes.push(route);
        Ok(())
    }
    /// Capture `prefix` on this adapter for `owner`. Production routes take
    /// the journal preparation's owner; a disposable test adapter may use
    /// [`InstallOwner::generate`].
    pub fn capture(&mut self, prefix: Prefix, owner: InstallOwner) -> io::Result<()> {
        let next_hop = if prefix.address.is_ipv4() {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        };
        self.add(Route {
            luid: self.luid,
            index: self.index,
            prefix,
            next_hop,
            scope_id: 0,
            metric: 0,
            owner_generation: owner.generation,
        })
    }
    /// Remove this guard's routes that still carry their stamp. A row that is
    /// no longer proven to be ours is kept in `routes` and reported.
    pub fn cleanup(&mut self) -> io::Result<()> {
        let mut error = None;
        let mut pending = vec![];
        for route in self.routes.drain(..).rev() {
            let result = release_owned(&mut IpHelper, &route, Proof::Stamp(route.owner()));
            match result {
                Ok(Release::Removed | Release::Absent) => {}
                Ok(release) => {
                    error = Some(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!("Windows route left in place ({release:?}): {route:?}"),
                    ));
                    pending.push(route);
                }
                Err(e) => {
                    error = Some(e);
                    pending.push(route);
                }
            }
        }
        self.routes = pending;
        error.map_or(Ok(()), Err)
    }
    /// Once a durable route journal is prepared, only its sequenced recovery
    /// may remove routes. A destructor cannot update the journal first.
    pub fn handoff_cleanup_to_journal(&mut self) {
        self.cleanup_on_drop = false;
    }
}
impl Drop for NetworkGuard {
    fn drop(&mut self) {
        if self.cleanup_on_drop {
            let _ = self.cleanup();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_sockaddr_roundtrips_both_families() {
        for ip in ["1.2.3.4", "2001:db8::1234"] {
            let ip: IpAddr = ip.parse().unwrap();
            assert_eq!(address(sockaddr(ip)), ip);
        }
    }
    /// The stamp is random, so one accepted route proves nothing about the next.
    #[test]
    #[ignore = "requires administrator; adds and removes one TEST-NET-3 host route at a time"]
    fn every_generated_owner_stamp_survives_the_readback() {
        let mut route = native_route("203.0.113.203".parse().unwrap()).unwrap();
        assert!(!route.exists().unwrap(), "TEST-NET-3 host route pre-exists");
        for _ in 0..32 {
            let owner = InstallOwner::generate();
            route.owner_generation = owner.generation;
            let mut guard = NetworkGuard::route_only(route.luid).unwrap();
            guard.add(route.clone()).unwrap();
            guard.cleanup().unwrap();
        }
        assert!(!route.exists().unwrap());
    }
    /// Native evidence for the owner stamp, without an adapter. The production
    /// relay route shape: a host route through the current physical gateway.
    #[test]
    #[ignore = "requires administrator; adds and removes one TEST-NET-3 host route through the current physical gateway and waits over a minute"]
    fn stamped_physical_route_keeps_its_owner_and_releases_only_itself() {
        use crate::windows_route_owner::removal_authorized;
        use std::time::Duration;
        let owner = InstallOwner::generate();
        let foreign = loop {
            let candidate = InstallOwner::generate();
            if candidate != owner {
                break candidate;
            }
        };
        let mut route = native_route("203.0.113.201".parse().unwrap()).unwrap();
        route.owner_generation = owner.generation;
        assert!(!route.exists().unwrap(), "TEST-NET-3 host route pre-exists");
        let mut guard = NetworkGuard::route_only(route.luid).unwrap();
        // `add` already requires the stamp on its immediate readback.
        guard.add(route.clone()).unwrap();
        for wait in [Duration::from_secs(2), Duration::from_secs(65)] {
            std::thread::sleep(wait);
            let observed = IpHelper.observe(&route).unwrap();
            let observed = observed.expect("stamped route disappeared");
            assert!(
                removal_authorized(owner, route.recorded(), observed),
                "Windows changed the owner stamp after {wait:?}: {observed:?}"
            );
        }
        // Neither another install's owner nor the legacy shape releases it.
        for proof in [Proof::Stamp(foreign), Proof::Legacy, Proof::ReportOnly] {
            assert_eq!(
                release_owned(&mut IpHelper, &route, proof).unwrap(),
                Release::NotOwned
            );
            assert!(route.exists().unwrap());
        }
        assert_eq!(
            release_owned(&mut IpHelper, &route, Proof::Stamp(owner)).unwrap(),
            Release::Removed
        );
        assert!(!route.exists().unwrap());
        guard.cleanup().unwrap();
        assert!(guard.routes.is_empty());
    }
    #[test]
    #[ignore = "requires administrator and a loaded aegis-tun driver; creates only an isolated adapter and two documentation host routes"]
    fn signed_adapter_routes_and_cleanup() {
        let name = format!("AEGIS-Test-{}", std::process::id());
        let mut tun = super::super::aegis_tun::AegisTun::open(&name, 1280).unwrap();
        let luid = tun.luid;
        // Exercise the native resolver API on this disposable adapter only.
        let mut network = NetworkGuard::configure(luid, 1280, true).unwrap();
        let owner = InstallOwner::generate();
        for value in ["192.0.2.123/32", "2001:db8::123/128"] {
            network
                .capture(Prefix::parse(value).unwrap(), owner)
                .unwrap();
        }
        assert_eq!(network.routes.len(), 2);
        let socket = std::net::UdpSocket::bind((CLIENT_V4, 0)).unwrap();
        socket
            .send_to(b"synthetic native capture", ("192.0.2.123", 12345))
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            if let Some(packet) = tun.receive().unwrap() {
                if packet[0] >> 4 == 4 && packet.ends_with(b"synthetic native capture") {
                    break;
                }
            }
            assert!(
                std::time::Instant::now() < deadline,
                "packet never reached signed adapter"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let routes = network.routes.clone();
        network.cleanup().unwrap();
        network.cleanup().unwrap();
        for route in routes {
            assert_ne!(unsafe { GetIpForwardEntry2(&mut route.key_row()) }, 0);
        }
        drop(network);
        drop(tun);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            // Windows keeps the absent node and its interface index; the IP
            // interface is what leaves with the adapter.
            let mut interface = MIB_IPINTERFACE_ROW::default();
            unsafe { InitializeIpInterfaceEntry(&mut interface) };
            interface.Family = AF_INET;
            interface.InterfaceLuid = NET_LUID_LH { Value: luid };
            if unsafe { GetIpInterfaceEntry(&mut interface) } != 0 {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "adapter removal did not complete"
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }
}
