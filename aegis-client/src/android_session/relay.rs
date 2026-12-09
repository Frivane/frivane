use super::*;

pub(super) struct AndroidRelay(pub(super) Arc<authorization::Authorization>);

impl EventSink for AndroidRelay {
    fn emit(
        &self,
        level: &'static str,
        _event: EngineEvent,
        message: &'static str,
        _fields: serde_json::Value,
    ) {
        if level != "info" {
            diagnostic(&format!("{level} {message}"));
        }
    }
}

impl RelayServices for AndroidRelay {
    fn dns_ipv4_only(&self, _source: IpAddr) -> bool {
        crate::android_routes::dns_ipv4_only()
    }

    fn tcp<'a>(
        &'a self,
        local: TcpStream,
        settings: &'a RelaySettings,
        host: String,
        port: u16,
    ) -> RelayWork<'a, ()> {
        Box::pin(async move {
            self.0.check()?;
            let result =
                crate::relay::run_relay_tunnel(local, settings, host, port, None, None, None).await;
            self.0.observe(&result);
            if result.is_ok() {
                promote_connected();
            }
            result
        })
    }

    fn udp_once<'a>(
        &'a self,
        settings: &'a RelaySettings,
        target: ConnectTarget,
        payload: &'a [u8],
    ) -> RelayWork<'a, Vec<u8>> {
        Box::pin(async move {
            self.0.check()?;
            let result = crate::relay::run_relay_udp_datagram_once(settings, target, payload).await;
            self.0.observe(&result);
            if result.is_ok() {
                promote_connected();
            }
            result
        })
    }

    fn udp_flow<'a>(
        &'a self,
        settings: &'a RelaySettings,
        host: &'a str,
        port: u16,
        outbound: mpsc::Receiver<Vec<u8>>,
        incoming: mpsc::Sender<UdpPacket>,
    ) -> RelayWork<'a, ()> {
        Box::pin(async move {
            self.0.check()?;
            let result =
                crate::relay::run_relay_udp_flow(settings, host, port, outbound, incoming).await;
            self.0.observe(&result);
            if result.is_ok() {
                promote_connected();
            }
            result
        })
    }
}
