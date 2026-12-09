use super::*;

fn settings(matching: bool, allowed: bool) -> (RelaySettings, Vec<EffectiveRelayEndpoint>) {
    let mut relay = super::super::tests::pool(false);
    relay.server_name = format!("quic-v2-{:x}.test", rand::random::<u64>());
    relay.endpoints[0].server_name = relay.server_name.clone();
    relay.endpoints[1] = relay.endpoints[0].clone();
    if !matching {
        relay.endpoints[1].server = "192.0.2.11:443".into();
    }
    relay.carrier_program = Some(aegis_core::carrier_program::CarrierProgramSettings {
        routes: vec![
            aegis_core::carrier_program::CarrierRoute {
                channel: CarrierChannel::MasqueQuic,
                endpoint_index: 0,
            },
            aegis_core::carrier_program::CarrierRoute {
                channel: CarrierChannel::DirectH2,
                endpoint_index: 1,
            },
        ],
        bridge: None,
        web_response: None,
        ech_scope: None,
        fronted_ech_authority: None,
    });
    relay.quic_v2.enabled = true;
    if allowed {
        relay.quic_v2_runtime = Some(Arc::new(
            aegis_core::quic_v2_policy::Admission::from_authenticated_profile(&relay),
        ));
    }
    set_test_network(&relay, NetworkKey::from_bytes([71; 16]));
    let endpoints = super::super::super::effective_relay_endpoints(&relay);
    (relay, endpoints)
}
fn prepare(relay: &RelaySettings, endpoints: &[EffectiveRelayEndpoint]) -> Session {
    Session::prepare_in(relay, endpoints, None, SystemTime::now())
        .unwrap()
        .unwrap()
}

#[test]
fn quic_v2_h2_evidence_cannot_cross_sessions_or_servers_or_bypass_permission() {
    for (matching, allowed) in [(true, true), (true, false), (false, true)] {
        let (relay, endpoints) = settings(matching, allowed);
        let session = prepare(&relay, &endpoints);
        let quic = session.ticket(0);
        quic.version_one_result(true);
        quic.version_one_result(true);
        assert!(
            prepare(&relay, &endpoints).ticket(1).h2_probe().is_none(),
            "H2 from a different session"
        );
        let probe = session.ticket(1).h2_probe();
        assert_eq!(probe.is_some(), matching && allowed);
        if let Some((_, reservation)) = probe {
            assert!(
                session.ticket(1).h2_probe().is_none(),
                "concurrent probe reserved"
            );
            drop(reservation);
            assert!(
                session.ticket(1).h2_probe().is_some(),
                "cancelled trial released"
            );
        }
    }
}
