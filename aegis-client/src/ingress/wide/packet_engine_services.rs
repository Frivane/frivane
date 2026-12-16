//! Actual existing binary relay/event owner adapter. No admission/ready flag;
//! this changes neither transport selection nor TLS/lease/renewal policy.
use aegis_client::{
    packet_engine::services::{EngineEvent, EventSink, RelayServices, RelayWork},
    relay_runtime_types::{ConnectTarget, UdpPacket},
};
use aegis_core::RelaySettings;
use tokio::{net::TcpStream, sync::mpsc};
pub(crate) struct ClientRelayServices;
impl EventSink for ClientRelayServices {
    fn emit(
        &self,
        level: &'static str,
        event: EngineEvent,
        message: &'static str,
        fields: serde_json::Value,
    ) {
        use crate::runtime_events::RuntimeEventCode as Existing;
        let code = match event {
            EngineEvent::WideTunSmoltcpTcpFlowEstablished => {
                Existing::WideTunSmoltcpTcpFlowEstablished
            }
            EngineEvent::WideNfqueueBackendError => Existing::WideNfqueueBackendError,
            EngineEvent::Ipv6UdpSessionCreated => Existing::Ipv6UdpSessionCreated,
            EngineEvent::Ipv6UdpResponseDelivered => Existing::Ipv6UdpResponseDelivered,
            EngineEvent::DnsFakeIpAssigned => Existing::DnsFakeIpAssigned,
            EngineEvent::DnsFakeIpMappingHit => Existing::DnsFakeIpMappingHit,
        };
        crate::runtime_event_stream::emit(level, code, message, fields);
    }
}
impl RelayServices for ClientRelayServices {
    /// On Windows the tunnel answers AAAA questions itself (NODATA), as on
    /// Android (`android_routes::dns_ipv4_only`). A then gets a synthetic
    /// address and the relay resolves the name, so it picks a family it can
    /// reach. With a relayed AAAA answer the application took IPv6 first, the
    /// tunnel accepted the connection, and a relay without IPv6 could only
    /// reset it: too late for the application to try IPv4. IPv6 literals
    /// still enter the tunnel.
    fn dns_ipv4_only(&self, _source: std::net::IpAddr) -> bool {
        cfg!(windows)
    }

    fn tcp<'a>(
        &'a self,
        local: TcpStream,
        settings: &'a RelaySettings,
        host: String,
        port: u16,
    ) -> RelayWork<'a, ()> {
        let relayed = crate::relay::run_relay_tunnel(local, settings, host, port, None, None, None);
        #[cfg(windows)]
        let relayed = async move {
            // Each flow's end goes to the opt-in path record: number, port,
            // time and outcome, never the host. Its carrier dials carry the
            // same number. It shows what a stall after a rebuild is.
            use crate::windows_path_events as events;
            let flow = events::next_flow();
            let started = std::time::Instant::now();
            let result = events::FLOW.scope(flow, relayed).await;
            events::note_global(format_args!(
                "flow {flow} port={port} ms={} {}",
                started.elapsed().as_millis(),
                match &result {
                    Ok(()) => "ok".to_string(),
                    Err(error) => format!("error={:.160}", format!("{error:#}")),
                }
            ));
            result
        };
        Box::pin(relayed)
    }
    fn udp_once<'a>(
        &'a self,
        settings: &'a RelaySettings,
        target: ConnectTarget,
        payload: &'a [u8],
    ) -> RelayWork<'a, Vec<u8>> {
        Box::pin(crate::relay::run_relay_udp_datagram_once(
            settings, target, payload,
        ))
    }
    fn udp_flow<'a>(
        &'a self,
        settings: &'a RelaySettings,
        host: &'a str,
        port: u16,
        outbound: mpsc::Receiver<Vec<u8>>,
        incoming: mpsc::Sender<UdpPacket>,
    ) -> RelayWork<'a, ()> {
        Box::pin(crate::relay::run_relay_udp_flow(
            settings, host, port, outbound, incoming,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_windows_tunnel_answers_aaaa_itself() {
        for source in ["198.19.255.1", "fd00:ae61:5::1"] {
            assert_eq!(
                ClientRelayServices.dns_ipv4_only(source.parse().unwrap()),
                cfg!(windows)
            );
        }
    }
}
