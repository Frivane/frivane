//! Sessions opened together against one blocked carrier.
//!
//! A browser opens its connections as a batch. With UDP blocked every one of
//! them fails on the preferred enrolled QUIC carrier at the same moment: that
//! is one observation of one block, so the carrier rests once. A later
//! failure, the recovery trial after that rest, doubles the rest as before.

use super::quic_handshake_trust::{quic_then_h2, session};
use super::*;
use aegis_core::brain::carrier_failover::CarrierState;

/// Longer than the spread of one batch, so no second trial starts inside it.
const BASE: Duration = Duration::from_secs(3);

fn network() -> NetworkKey {
    NetworkKey::derive(&[7; 32], &[b"carrier-batch"])
}

async fn burst(relay: &RelaySettings, sessions: usize) {
    let mut open = tokio::task::JoinSet::new();
    for index in 0..sessions {
        let relay = relay.clone();
        open.spawn(async move {
            let payload = format!("burst-{index}").into_bytes();
            assert_eq!(session(&relay, &payload).await, Ok(payload));
        });
    }
    while let Some(done) = open.join_next().await {
        done.unwrap();
    }
}

/// How many times the preferred carrier's rest has been raised.
fn level(relay: &RelaySettings) -> u64 {
    let now = tokio::time::Instant::now().into_std();
    let memory = inspect(relay, |controller| controller.export_memory(now)).unwrap();
    let memory: serde_json::Value = serde_json::from_slice(&memory).unwrap();
    memory["networks"][0]["breakers"][0]["level"]
        .as_u64()
        .unwrap()
}

async fn rest_is_over(relay: &RelaySettings) {
    loop {
        let now = tokio::time::Instant::now().into_std();
        match inspect(relay, |controller| controller.state(network(), 0, now)) {
            CarrierState::Cooling { remaining } => {
                assert!(remaining <= BASE, "{remaining:?}");
                tokio::time::sleep(remaining).await;
            }
            _ => return,
        }
    }
}

#[tokio::test]
async fn a_batch_on_a_blocked_carrier_rests_it_once_and_a_failed_trial_doubles_the_rest() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fixture = IdentityFixture::new().unwrap();
    let (server, _server) = start_server(enrolled_quic_config(&fixture)).await;
    let direct = FaultProxy::start(server).await;
    let udp = GatedUdp::bind("127.0.0.1:0".parse().unwrap(), server)
        .await
        .unwrap();
    udp.block(true);
    let mut relay = client(
        &fixture,
        Some(CarrierFailoverSettings {
            base_cooldown_ms: u64::try_from(BASE.as_millis()).unwrap(),
            ..failover()
        }),
    );
    quic_then_h2(&mut relay, udp.address, direct.address());
    set_test_network(&relay, network());

    burst(&relay, 8).await;
    // Sessions share the in-flight handshake. Count sessions at pool
    // entry and check the actual UDP attempt separately from retransmits.
    let mut route = relay.clone();
    route.server = udp.address.to_string();
    assert_eq!(crate::relay::secure::test_quic_attempts(&route), 8);
    assert!(udp.packets() > 0, "the shared QUIC dial reached the gate");
    assert_eq!(level(&relay), 1, "eight failures of one batch");

    rest_is_over(&relay).await;
    burst(&relay, 4).await;
    assert_eq!(level(&relay), 2, "the failed trial doubles the rest");
}
