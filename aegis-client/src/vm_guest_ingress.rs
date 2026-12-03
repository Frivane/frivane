//! Adapter for guest-wide DNS intents; SOCKS requests keep their target.
use crate::ingress::{IngressKind, IngressSessionIntent, IngressTransport};

pub fn retarget(intent: &mut IngressSessionIntent, settings: &aegis_core::Settings) {
    if !settings.ingress.wide.enabled || intent.kind != IngressKind::WidePrimary {
        return;
    }
    let target = match &mut intent.transport {
        IngressTransport::TcpConnect(tcp) => &mut tcp.target,
        IngressTransport::UdpDatagram(_) | IngressTransport::UdpAssociate(_) => return,
    };
    let (host, port) = aegis_client::vm_runtime::dns::relay_target(
        target.host.clone(),
        target.port,
        settings.ingress.wide.dns_relay_upstream,
    );
    target.host = host;
    target.port = port;
}
