//! Клиент упал и procd исчерпал перезапуски: status и журнал сторожа называют причину, а не молчат.
use aegis_openwrt_gateway::readiness::{client_down, CLIENT_DOWN};
use serde_json::json;

#[test]
fn stopped_client_instance_is_reported() {
    let crashed = json!({"aegis":{"instances":{
        "guard":{"running":true,"pid":900},
        "client":{"running":false,"exit_code":1}}}});
    assert!(client_down(&crashed));
    assert!(CLIENT_DOWN.contains("procd"));
}

#[test]
fn running_or_unknown_client_keeps_original_reason() {
    for services in [
        json!({"aegis":{"instances":{"client":{"running":true,"pid":901}}}}),
        // Во время start экземпляр ещё не объявлен; служба не найдена; ответ без полей.
        json!({"aegis":{"instances":{"guard":{"running":true}}}}),
        json!({}),
        json!({"aegis":{"instances":{"client":{}}}}),
    ] {
        assert!(!client_down(&services), "{services}");
    }
}
