//! Device refusal evidence retained across the relay's error context.
use aegis_client::device_certificate_status::{device_refusal, DeviceRefusal};
use aegis_core::tunnel::TunnelStatus;

pub(super) type TerminalDetails = (
    String,
    Option<&'static str>,
    Vec<String>,
    Option<DeviceRefusal>,
);

pub(crate) fn refusal(error: &anyhow::Error) -> Option<DeviceRefusal> {
    device_refusal(error).or_else(|| {
        error.chain().find_map(|source| {
            if let Some(terminal) = source.downcast_ref::<super::RelayTerminalFailure>() {
                return terminal.device_refusal;
            }
            source
                .downcast_ref::<super::RelayTunnelResponseError>()
                .and_then(|response| {
                    (response.status == TunnelStatus::AuthFailed).then_some(DeviceRefusal::Rejected)
                })
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_tcp_and_udp_reports_retain_typed_refusals() {
        for expected in [
            Some(DeviceRefusal::Expired),
            Some(DeviceRefusal::Revoked),
            None,
        ] {
            let original = match expected {
                Some(reason) => reason.into(),
                None => std::io::Error::from(std::io::ErrorKind::ConnectionRefused).into(),
            };
            let (message, error_kind, error_chain, device_refusal) =
                super::super::relay_terminal_error_details(Some(original), "relay failed");
            let summarized = super::super::RelayTerminalFailure {
                device_refusal,
                message,
                error_kind,
                error_chain,
                target: None,
                port: None,
                relay_server: String::new(),
                relay_server_name: String::new(),
                attempts_total: 1,
                planned_transports: Vec::new(),
                last_transport: None,
            };
            assert_eq!(refusal(&anyhow::Error::new(summarized)), expected);
        }
    }

    #[test]
    fn authenticated_auth_failed_stops_but_target_and_transport_errors_do_not() {
        for (status, expected) in [
            (TunnelStatus::AuthFailed, Some(DeviceRefusal::Rejected)),
            (TunnelStatus::BadTarget, None),
            (TunnelStatus::TransportUnavailable, None),
        ] {
            let error = super::super::tunnel_response_error("device", status, "".into());
            assert_eq!(refusal(&error.context("relay")), expected);
        }
    }
}
