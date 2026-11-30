//! Pin every byte of the product builder's initial control frames.
use super::*;

#[test]
fn initial_settings_and_connection_update_keep_their_wire_bytes() {
    let (relay, f) = pooled();
    let gate = WorkGate::new();
    f.runtime.block_on(async {
        let conn = f.dial(&loopback(), &limiter(), &gate).await.unwrap();
        let carrier = conn.open_carrier(&f.crypto).await.unwrap();
        drop(carrier);
        drop(conn);
    });
    let frames = relay.connection(0).frames();
    let settings = frames
        .iter()
        .find(|f| f.from_client && f.kind == frame_type::SETTINGS && f.flags == 0)
        .expect("initial SETTINGS");
    println!("initial SETTINGS payload: {:?}", settings.payload);
    // Golden bytes of the unchanged builder (also present on the base revision).
    assert_eq!(settings.stream, 0);
    assert_eq!(settings.payload, [0, 4, 0, 2, 0, 0]);
    let update = frames
        .iter()
        .find(|f| f.from_client && f.kind == frame_type::WINDOW_UPDATE && f.stream == 0)
        .expect("initial connection WINDOW_UPDATE");
    assert_eq!(update.flags, 0);
    assert_eq!(update.payload, [0, 239, 0, 1]); // 15_663_105
}
