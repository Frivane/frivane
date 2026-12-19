//! Local read-only named pipes. No client input is parsed by the service.
use aegis_client::connection::{
    self,
    wire::{Check, Network, Refusal},
};
use aegis_core::{windows_tunnel::network, RelaySettings};
use std::time::{Duration, Instant};
use tokio::{io::AsyncWriteExt, net::windows::named_pipe::ServerOptions};
use windows_sys::Win32::NetworkManagement::{
    IpHelper::{ConvertInterfaceLuidToIndex, GetIfEntry2, MIB_IF_ROW2},
    Ndis::NET_LUID_LH,
};

fn uplink(settings: &RelaySettings) -> Option<Network> {
    let addr: std::net::SocketAddr = settings.server.parse().ok()?;
    let (index, _, _) = network::path_to(addr.ip()).ok()?;
    // SAFETY: index selects the interface, remaining fields are output.
    let mut row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
    row.InterfaceIndex = index;
    if unsafe { GetIfEntry2(&mut row) } != 0 {
        return None;
    }
    match row.Type {
        6 => Some(Network::Ethernet),
        71 => Some(Network::Wifi),
        243 | 244 => Some(Network::Mobile),
        _ => None,
    }
}

fn route(luid: u64, ip: &str) -> Option<Refusal> {
    let mut tunnel = 0;
    // SAFETY: the LUID is the open tunnel's and the output lives through the call.
    if unsafe { ConvertInterfaceLuidToIndex(&NET_LUID_LH { Value: luid }, &mut tunnel) } != 0 {
        return Some(Refusal::RouteLookup);
    }
    match ip.parse().ok().and_then(|ip| network::path_to(ip).ok()) {
        Some((index, _, _)) if index == tunnel => None,
        Some(_) => Some(Refusal::OutsideTunnel),
        None => Some(Refusal::RouteLookup),
    }
}

// Read the system resolver list into aligned storage. Every configured
// resolver reported here must be the tunnel anchor and route to this LUID.
fn dns(luid: u64) -> Result<(), Refusal> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetNetworkParams, FIXED_INFO_W2KSP1};
    let mut bytes = 0;
    // SAFETY: null output with a zero size is the size query.
    unsafe {
        GetNetworkParams(std::ptr::null_mut(), &mut bytes);
    }
    let size = std::mem::size_of::<FIXED_INFO_W2KSP1>();
    if !(size..=65536).contains(&(bytes as usize)) {
        return Err(Refusal::ResolverRead);
    }
    let mut buf = vec![FIXED_INFO_W2KSP1::default(); (bytes as usize).div_ceil(size)];
    // SAFETY: the aligned buffer covers bytes and outlives the linked list.
    if unsafe { GetNetworkParams(buf.as_mut_ptr(), &mut bytes) } != 0 {
        return Err(Refusal::ResolverRead);
    }
    let mut entry = &buf[0].DnsServerList;
    loop {
        let raw = entry.IpAddress.String.map(|b| b as u8);
        let text = std::str::from_utf8(raw.split(|b| *b == 0).next().unwrap_or_default())
            .map_err(|_| Refusal::ResolverParse)?;
        let ip = text
            .parse::<std::net::Ipv4Addr>()
            .map_err(|_| Refusal::ResolverParse)?;
        if ip != aegis_core::tunnel_policy::ANCHOR_V4 {
            return Err(Refusal::OutsideTunnel);
        }
        if let Some(reason) = route(luid, text) {
            return Err(reason);
        }
        // SAFETY: GetNetworkParams links these nodes in the live buffer.
        let Some(next) = (unsafe { entry.Next.as_ref() }) else {
            return Ok(());
        };
        entry = next;
    }
}

pub(crate) async fn serve(settings: RelaySettings, luid: u64) {
    let started = Instant::now();
    connection::network_changed(uplink(&settings));
    tokio::join!(
        listen(&settings, luid, started, false),
        listen(&settings, luid, started, true)
    );
}

async fn listen(settings: &RelaySettings, luid: u64, started: Instant, checks: bool) {
    let name = if checks { "diagnostics" } else { "status" };
    loop {
        let Ok(mut pipe) = ServerOptions::new()
            .first_pipe_instance(true)
            .access_inbound(false)
            .reject_remote_clients(true)
            .create(format!(
                r"\\.\pipe\Frivane.{}.{}.v1",
                std::process::id(),
                name
            ))
        else {
            return;
        };
        if pipe.connect().await.is_err() {
            continue;
        }
        let bytes = if checks {
            let mut r = crate::relay::diagnose::run(Some(settings)).await;
            for row in &mut r.diagnostics_v1 {
                row.refusal_site = match row.check {
                    Check::DnsRoute => dns(luid).err(),
                    Check::Ipv4Route => route(luid, "192.0.2.1"),
                    Check::Ipv6Route => route(luid, "2001:db8::1"),
                    _ => row.refusal_site,
                };
            }
            serde_json::to_vec(&r)
        } else {
            connection::network_changed(uplink(settings));
            let mut s = connection::connection_status_v1();
            s.running = true;
            s.uptime_ms = Some(started.elapsed().as_millis() as u64);
            serde_json::to_vec(&s)
        };
        if let Ok(bytes) = bytes {
            let _ = tokio::time::timeout(Duration::from_secs(2), async {
                pipe.write_u32(bytes.len() as u32).await?;
                pipe.write_all(&bytes).await
            })
            .await;
        }
        tokio::time::sleep(Duration::from_millis(if checks { 1000 } else { 80 })).await;
    }
}
