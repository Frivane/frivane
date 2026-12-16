//! Read-only IP Helper facts. No DNS, ARP request or other probing is sent.
//! Rows adapt to the existing parser shared with Linux and its state tests.
use super::{Facts, System};
use std::{net::Ipv4Addr, ptr};
use windows_sys::Win32::{
    NetworkManagement::{IpHelper::*, Ndis::*},
    Networking::WinSock::*,
};

struct Table(*mut std::ffi::c_void);
impl Drop for Table {
    fn drop(&mut self) {
        // SAFETY: IP Helper allocated this table; this guard owns it.
        unsafe { FreeMibTable(self.0) };
    }
}

fn interface(name: &str) -> Option<MIB_IF_ROW2> {
    let luid = u64::from_str_radix(name.strip_prefix("luid")?, 16).ok()?;
    let mut row = MIB_IF_ROW2 {
        InterfaceLuid: NET_LUID_LH { Value: luid },
        ..Default::default()
    };
    // SAFETY: row is an initialized, writable structure for this call.
    (unsafe { GetIfEntry2(&mut row) } == 0).then_some(row)
}

fn route_text(luid: u64, gateway: Ipv4Addr, metric: u32) -> String {
    format!(
        "luid{luid:016x} 00000000 {:08X} 0003 0 0 {metric} 00000000\n",
        u32::from_le_bytes(gateway.octets())
    )
}

fn neighbour_text(row: &MIB_IPNET_ROW2) -> Option<String> {
    let usable = [
        NlnsReachable,
        NlnsStale,
        NlnsDelay,
        NlnsProbe,
        NlnsPermanent,
    ];
    if !usable.contains(&row.State)
        || row.PhysicalAddressLength == 0
        || row.PhysicalAddressLength as usize > row.PhysicalAddress.len()
    {
        return None;
    }
    // SAFETY: caller obtained an IPv4-only IP Helper table.
    let gateway = unsafe { Ipv4Addr::from(row.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()) };
    let bytes = &row.PhysicalAddress[..row.PhysicalAddressLength as usize];
    if bytes.iter().all(|byte| *byte == 0) {
        return None;
    }
    let hardware = bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":");
    // SAFETY: Value is the documented scalar view of NET_LUID_LH.
    let luid = unsafe { row.InterfaceLuid.Value };
    Some(format!("{gateway} 0x1 0x2 {hardware} * luid{luid:016x}\n"))
}

impl Facts for System {
    fn routes(&self) -> Option<String> {
        let mut table = ptr::null_mut();
        // SAFETY: the API writes an owned table pointer; the guard frees it.
        if unsafe { GetIpForwardTable2(AF_INET, &mut table) } != 0 || table.is_null() {
            return None;
        }
        let _owned = Table(table.cast());
        // SAFETY: the flexible array contains NumEntries initialized rows.
        let rows = unsafe {
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize)
        };
        let mut text = "Iface Destination Gateway Flags RefCnt Use Metric Mask\n".to_owned();
        for row in rows {
            if row.DestinationPrefix.PrefixLength != 0 || row.Loopback || row.ValidLifetime == 0 {
                continue;
            }
            // SAFETY: this is an IPv4 table; the two union members match it.
            let gateway =
                unsafe { Ipv4Addr::from(row.NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()) };
            if gateway.is_unspecified() {
                continue;
            }
            let mut ip = MIB_IPINTERFACE_ROW::default();
            // SAFETY: initialization and lookup write only this live structure.
            unsafe { InitializeIpInterfaceEntry(&mut ip) };
            ip.Family = AF_INET;
            ip.InterfaceLuid = row.InterfaceLuid;
            if unsafe { GetIpInterfaceEntry(&mut ip) } != 0 || !ip.Connected {
                continue;
            }
            // SAFETY: Value is the scalar LUID view populated by IP Helper.
            let luid = unsafe { row.InterfaceLuid.Value };
            text.push_str(&route_text(
                luid,
                gateway,
                row.Metric.saturating_add(ip.Metric),
            ));
        }
        Some(text)
    }

    fn neighbours(&self) -> String {
        let mut text = "IP address HW type Flags HW address Mask Device\n".to_owned();
        let mut table = ptr::null_mut();
        // SAFETY: the API writes an owned table pointer; the guard frees it.
        if unsafe { GetIpNetTable2(AF_INET, &mut table) } != 0 || table.is_null() {
            return text;
        }
        let _owned = Table(table.cast());
        // SAFETY: IP Helper initialized NumEntries rows in this allocation.
        let rows = unsafe {
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize)
        };
        for row in rows {
            if let Some(line) = neighbour_text(row) {
                text.push_str(&line);
            }
        }
        text
    }

    fn resolves_neighbours(&self, name: &str) -> bool {
        !interface(name).is_some_and(|row| matches!(row.Type, 23 | 131))
    }

    fn link_type(&self, name: &str) -> &'static str {
        match interface(name).map(|row| row.Type) {
            Some(6) => "wired",
            Some(71) => "wifi",
            Some(23 | 131) => "point_to_point",
            _ => "other",
        }
    }
}

#[cfg(test)]
mod tests;
