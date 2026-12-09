use super::*;
use crate::device_bundle_profile::validate_profile;
use serde_json::{json, Value};

fn profile() -> Value {
    json!({
        "schema":"aegis_device_bundle_v4", "relay_server":"192.0.2.1:443",
        "outer_server_name":"relay.test", "inner_server_name":"inner.test",
        "relay_endpoints":[
            {"server":"192.0.2.1:443", "server_name":"relay.test"},
            {"server":"192.0.2.1:443", "server_name":"relay.test"}
        ],
        "carrier_program":{"routes":[
            {"channel":"masque_quic", "endpoint_index":1},
            {"channel":"direct_h2", "endpoint_index":0}
        ]},
        "enrollment":{"protocol":"aegis-enrollment-v1", "authority_server":"192.0.2.1:9445",
            "outer_server_name":"relay.test", "inner_server_name":"enroll.test",
            "automatic_renewal":true, "renewal_policy":"same-key-v1"},
        "transport":{"quic_v2_fallback":true}, "udp":true, "product_mode":"full-wide-tun"
    })
}
#[test]
fn quic_v2_permission_roundtrips_in_signed_profile_without_enabling_client() {
    let value = profile();
    let parsed = validate_profile(&serde_json::to_vec(&value).unwrap()).unwrap();
    assert!(parsed.transport.as_ref().unwrap().quic_v2_fallback);
    assert_eq!(
        serde_json::to_value(&parsed).unwrap()["transport"],
        value["transport"]
    );
    assert!(!Settings::default().relay.quic_v2.enabled);
}
#[test]
fn quic_v2_permission_requires_same_server_authenticated_control() {
    for mutate in [0, 1, 2, 3] {
        let mut value = profile();
        match mutate {
            0 => {
                value.as_object_mut().unwrap().remove("enrollment");
            }
            1 => value["relay_endpoints"][1]["server"] = json!("192.0.2.2:443"),
            2 => value["relay_endpoints"][1]["server_name"] = json!("other.test"),
            _ => {
                value.as_object_mut().unwrap().remove("carrier_program");
            }
        }
        assert!(
            validate_profile(&serde_json::to_vec(&value).unwrap()).is_err(),
            "case {mutate}"
        );
    }
}
