//! A guest may reorder a trusted TCP grant; it cannot manufacture one from UDP.
use aegis_core::{
    carrier_program::{CarrierChannel, CarrierProgramSettings, CarrierRoute},
    secure_channel, RelayEndpointSettings, RelaySettings, RelayTlsBackend, TunnelTransportFamily,
};
use std::path::PathBuf;

fn authenticated() -> RelaySettings {
    let mut relay = RelaySettings::default();
    relay.auth_token.clear();
    relay.ca_cert = Some("outer-ca.pem".into());
    relay.tls_backend = RelayTlsBackend::Rustls;
    relay.transport_priority = vec![TunnelTransportFamily::GrpcStream];
    relay.udp_transport_priority = Some(vec![]);
    relay.inner_tls = Some(secure_channel::ClientSettings {
        kx_floor: None,
        server_name: "inner.example".into(),
        server_ca: PathBuf::from("inner-ca.pem"),
        cert: PathBuf::from("device.pem"),
        key: PathBuf::from("device.key"),
    });
    relay.endpoints = (0..2)
        .map(|_| RelayEndpointSettings {
            server: "192.0.2.10:443".into(),
            server_name: "relay.example".into(),
            masque_server: None,
            masque_server_name: None,
        })
        .collect();
    relay
}

fn plan(channels: &[CarrierChannel]) -> CarrierProgramSettings {
    CarrierProgramSettings {
        routes: channels
            .iter()
            .enumerate()
            .map(|(endpoint_index, channel)| CarrierRoute {
                channel: *channel,
                endpoint_index,
            })
            .collect(),
        bridge: None,
        web_response: None,
        ech_scope: None,
        fronted_ech_authority: None,
    }
}

#[test]
fn udp_only_signed_program_needs_an_explicit_tcp_grant_from_issuer() {
    let mut relay = authenticated();
    relay.endpoints.truncate(1);
    assert!(plan(&[CarrierChannel::MasqueQuic])
        .validate_public(&relay)
        .is_err());
    relay.endpoints.push(relay.endpoints[0].clone());
    let granted = plan(&[CarrierChannel::MasqueQuic, CarrierChannel::DirectH2]);
    relay.carrier_program = Some(granted.clone());
    granted.validate_public(&relay).unwrap();
    relay.validate_inner_tls_transport().unwrap();
    // Application UDP uses this already admitted TCP H2 endpoint too.
    assert_eq!(granted.udp_indices().collect::<Vec<_>>(), vec![1]);
    for variant in 0..3 {
        let mut weakened = relay.clone();
        match variant {
            0 => weakened.inner_tls = None,
            1 => weakened.ca_cert = None,
            _ => weakened.auth_token = "legacy-token".into(),
        }
        assert!(granted.validate_public(&weakened).is_err());
    }
}
