//! Carrier channels follow stable signed endpoint identities across route order.
use super::{tests::fixture_profile, *};

#[test]
fn reordered_routes_keep_channel_bound_to_signed_endpoint() {
    let (policy, payload) = fixture_profile(|profile| {
        profile["relay_endpoints"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "server":"127.0.0.2:443", "server_name":"direct.test"
            }));
        profile["carrier_program"] = serde_json::json!({"routes":[
            {"channel":"direct_h2","endpoint_index":1},
            {"channel":"https_ws","endpoint_index":0}
        ]});
    });
    let mut prepared = PreparedCryptoInputs::from_snapshot(policy, payload).unwrap();
    assert_eq!(prepared.carrier().endpoint_id().0, 1);
    assert_eq!(
        prepared.selected_channel().unwrap(),
        CarrierChannel::DirectH2
    );
    let direct = prepared.carrier_request(Purpose::Traffic).unwrap();
    assert_eq!(direct.uri().path(), secure_channel::GRPC_PATH);
    assert_eq!(direct.uri().host(), Some("direct.test"));

    prepared.select_carrier(1, None).unwrap();
    assert_eq!(prepared.carrier().endpoint_id().0, 0);
    assert_eq!(
        prepared.selected_channel().unwrap(),
        CarrierChannel::HttpsWs
    );
    let ws = prepared.carrier_request(Purpose::Traffic).unwrap();
    assert_eq!(ws.method(), http::Method::CONNECT);
    assert_eq!(ws.uri().path(), SECURE_WS_PATH);
    assert_eq!(ws.uri().host(), Some("relay.test"));
    assert!(ws.extensions().get::<h2::ext::Protocol>().is_some());
    assert!(prepared.channel_for(2).is_err());
}
