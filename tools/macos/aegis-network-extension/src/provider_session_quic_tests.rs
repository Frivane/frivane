//! What a session over enrolled QUIC needs from its epoch: the leak arm takes
//! over the UDP leased before it, and no ACK channel is ever pre-warmed.
use super::*;

/// A pre-warmed ACK channel does not exist over QUIC or web response: a
/// session there that tried one ended right after it became ready.
#[test]
fn a_standalone_session_never_prewarms_an_ack_channel() {
    let limiter = EstablishLimiter::new(AuthBackoff::default());
    let mut pool = Pool::new(limiter, None);
    assert!(pool.may_dial());
    pool.standalone = true;
    assert!(!pool.may_dial());
    assert!(!pool.take().may_dial());
    assert!(!pool.may_dial());
}

/// The epoch's first QUIC is leased before its arm. The arm takes the
/// tuple over, a rebuilt session leases under the same arm, and neither
/// a foreign arm nor an old lease changes what that session holds.
#[test]
fn udp_leased_before_the_arm_moves_into_it_and_survives_a_rebuild() {
    let gate = crate::leak_guard::Gate::new();
    let pins = EpochPins::default();
    let interface = RelayInterface::for_test("en0", 7);
    let relay: std::net::SocketAddr = "198.51.100.5:443".parse().unwrap();
    let other: std::net::SocketAddr = "198.51.100.6:443".parse().unwrap();
    let recorded = || GuardEndpoints::pool(&[relay], None).unwrap();
    let arm = |pins: &EpochPins| {
        pins.arm_leak(&gate, |guard| {
            (gate.arm_pins(&guard.unwrap().relays, false), ())
        })
        .0
    };
    pins.pin(&interface);
    pins.set_guard(recorded());
    assert!(
        !gate.udp_refused(relay),
        "an Open gate refuses no first dial"
    );
    let first = pins
        .authorize_udp_media_on(&gate, 0, &interface, &[relay])
        .unwrap();
    let token = arm(&pins);
    assert!(!gate.udp_refused(relay));
    assert!(gate.udp_refused(other));
    // A rebuild records its guard again and is not armed again.
    pins.set_guard(recorded());
    let rebuilt = pins
        .authorize_udp_media_on(&gate, 0, &interface, &[relay])
        .unwrap();
    drop(first);
    assert!(
        !gate.udp_refused(relay),
        "a stale lease withdrew a live one"
    );
    drop(rebuilt);
    assert!(gate.udp_refused(relay));
    // After a path change the new generation leases under the same arm.
    pins.repin(&interface);
    pins.set_guard(recorded());
    let moved = pins
        .authorize_udp_media_on(&gate, 1, &interface, &[relay])
        .unwrap();
    assert!(!gate.udp_refused(relay));
    drop(moved);
    // Another epoch's arm admits nothing of this one.
    let foreign = EpochPins::default();
    foreign.set_guard(recorded());
    let newer = arm(&foreign);
    assert!(pins
        .authorize_udp_media_on(&gate, 1, &interface, &[relay])
        .is_none());
    assert!(gate.udp_refused(relay));
    assert!(!gate.disarm(token));
    assert!(gate.disarm(newer));
}
