//! DNS of a real enrolled device over its own server's QUIC: how long one
//! answer takes, and whether a burst of them keeps the session and its
//! carrier. Small on purpose: the server it asks also serves its owner.
use crate::{
    app_group::CapturedAppGroupInputs,
    bridge::LeasedPacketBridge,
    carrier_failover::{inspect, profile_identity},
    carrier_network,
    leak_guard::LEAK_GUARD,
    profile_terms::provider_terms,
    provider_session::relay::{parse_udp, production_bridge, udp_packet},
    provider_session::SessionPhase,
    provider_session_body::{spawn_link, EpochPins, LinkOptions},
    test_relay::aaaa_query,
};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{mpsc, Arc, Mutex},
    time::{Duration, Instant},
};

const ANCHOR: &str = "198.19.255.2:53";

/// Names with cached answers at any public resolver, so the figures show the
/// carrier and not the resolver's own recursion.
const NAMES: [&str; 25] = [
    "google.com",
    "youtube.com",
    "facebook.com",
    "instagram.com",
    "wikipedia.org",
    "apple.com",
    "microsoft.com",
    "netflix.com",
    "amazon.com",
    "github.com",
    "cloudflare.com",
    "debian.org",
    "kernel.org",
    "mozilla.org",
    "python.org",
    "rust-lang.org",
    "ubuntu.com",
    "reddit.com",
    "linkedin.com",
    "whatsapp.com",
    "bing.com",
    "yahoo.com",
    "adobe.com",
    "wordpress.org",
    "zoom.us",
];
const PREFIXES: [&str; 4] = ["", "www.", "m.", "mail."];

/// Each answer's time by query number; a question with no answer, or with
/// the engine's own SERVFAIL, is absent.
pub(crate) struct Burst {
    pub(crate) asked: usize,
    pub(crate) times: Vec<Duration>,
    pub(crate) refused: usize,
    pub(crate) took: Duration,
}

impl Burst {
    pub(crate) fn percentile(&self, share: usize) -> Duration {
        let mut times = self.times.clone();
        times.sort();
        times
            .get((times.len() * share / 100).min(times.len().saturating_sub(1)))
            .copied()
            .unwrap_or_default()
    }
}

/// Ask every name of `names` from its own application port, at most
/// `parallel` unanswered at once, each for at most `patience`.
pub(crate) fn burst(
    bridge: &LeasedPacketBridge,
    names: &[String],
    (parallel, first_port): (usize, u16),
    patience: Duration,
) -> Burst {
    let anchor: SocketAddr = ANCHOR.parse().unwrap();
    let began = Instant::now();
    let mut waiting = names.iter().enumerate();
    let mut open: HashMap<u16, (Instant, Vec<u8>)> = HashMap::new();
    let mut held = Burst {
        asked: names.len(),
        times: Vec::new(),
        refused: 0,
        took: Duration::ZERO,
    };
    loop {
        while open.len() < parallel {
            let Some((n, name)) = waiting.next() else {
                break;
            };
            let port = first_port + n as u16;
            let query = aaaa_query(port, name);
            let app = SocketAddr::new("198.19.255.10".parse().unwrap(), port);
            bridge.from_os(&udp_packet(app, anchor, &query)).unwrap();
            open.insert(port, (Instant::now(), query));
        }
        if open.is_empty() {
            break;
        }
        let mut delivered = None;
        // A lost session closes its bridge: what is open stays unanswered.
        if bridge
            .deliver_to_os(|packet| {
                delivered = Some(packet.to_vec());
                Ok(())
            })
            .is_err()
        {
            break;
        }
        if let Some((from, to, answer)) = delivered.as_deref().and_then(parse_udp) {
            if from == anchor {
                if let Some((asked, query)) = open.remove(&to.port()) {
                    if aegis_core::dns_response::is_valid_relay_response(&query, &answer)
                        && answer[3] & 15 != 2
                    {
                        held.times.push(asked.elapsed());
                    } else {
                        held.refused += 1;
                    }
                }
            }
        } else if delivered.is_none() {
            std::thread::sleep(Duration::from_millis(1));
        }
        open.retain(|_, (asked, _)| asked.elapsed() < patience);
    }
    held.took = began.elapsed();
    held
}

#[test]
#[ignore = "needs a real enrolled device; set AEGIS_ENROLLED_ROOT to the directory holding Aegis/"]
fn a_real_enrolled_device_keeps_its_session_through_a_dns_burst() {
    let root = std::path::PathBuf::from(
        std::env::var("AEGIS_ENROLLED_ROOT").expect("AEGIS_ENROLLED_ROOT"),
    );
    let capture = || CapturedAppGroupInputs::capture_test_root(&root);
    let terms = provider_terms(capture).unwrap();
    let profile = profile_identity(&terms.profile_sha256);
    let pins = EpochPins::default();
    let (phase_tx, phases) = mpsc::channel();
    let (armed_tx, armed) = mpsc::channel();
    let armed_tx = Mutex::new(armed_tx);
    let mut session = spawn_link(
        crate::configuration::SavedProviderIntent {
            lan_access: crate::configuration::LanAccess::Block,
            generation: "live-generation-1".into(),
            policy: terms.policy().unwrap(),
        },
        capture().unwrap(),
        move |phase| {
            let _ = phase_tx.send(phase);
        },
        (None, production_bridge()),
        LinkOptions {
            pinned: Some(pins.clone()),
            physical: true,
            armed: Some(Arc::new(move |services, gate| {
                let _ = armed_tx.lock().unwrap().send((services, gate));
            })),
            ..LinkOptions::default()
        },
    )
    .unwrap();
    let phase = phases.recv_timeout(Duration::from_secs(25)).ok();
    assert_eq!(phase, Some(SessionPhase::Ready), "{:?}", session.refusal());
    let arm = pins
        .arm_leak(&LEAK_GUARD, |guard| {
            (LEAK_GUARD.arm_pins(&guard.unwrap().relays, false), ())
        })
        .0;
    let held = armed.recv_timeout(Duration::from_secs(1)).unwrap();
    // As the provider does once the system applied its settings.
    held.0.limiter().mark_epoch_running();
    let probe = session.probe();
    let active = || inspect(profile, |held| held.active(carrier_network::current())).flatten();
    let names: Vec<String> = PREFIXES
        .iter()
        .flat_map(|prefix| NAMES.iter().map(move |name| format!("{prefix}{name}")))
        .collect();
    let mut bad = Vec::new();
    for (round, (pause, count, parallel)) in [(3, 10, 1), (0, 20, 5), (3, 100, 20), (10, 10, 1)]
        .into_iter()
        .enumerate()
    {
        std::thread::sleep(Duration::from_secs(pause));
        let first = 41_000 + round as u16 * 1_000;
        let got = burst(
            probe.bridge(),
            &names[..count],
            (parallel, first),
            Duration::from_secs(12),
        );
        println!(
            "DNSBURST {count} by {parallel}: answered {} refused {} of {}, median {:?}, p90 {:?}, \
             max {:?}, all in {:?}, session {:?}, carrier {:?}",
            got.times.len(),
            got.refused,
            got.asked,
            got.percentile(50),
            got.percentile(90),
            got.percentile(100),
            got.took,
            session.refusal(),
            active(),
        );
        if got.times.len() != count || session.refusal().is_some() || active() != Some(0) {
            bad.push((count, parallel));
        }
    }
    drop(held);
    let joined = session.try_join(Duration::from_secs(10));
    assert!(LEAK_GUARD.disarm(arm));
    assert!(joined);
    assert!(bad.is_empty(), "{bad:?}");
}
