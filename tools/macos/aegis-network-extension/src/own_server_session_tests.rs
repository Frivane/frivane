//! The own-server profile, as `aegis-provision` writes it, in the provider.
//!
//! Before CHG-2026-11-12-09 an own server's profile had no `macos_packet`
//! section, so the provider refused every session with
//! `session_packet_config_refused` and the host got no profile terms. These
//! tests take the exact bytes the installer signs, for both carrier
//! choices, through the provider's own checks: the invitation admission,
//! the held policy, the profile terms the host saves the VPN configuration
//! from, the packet worker inputs, and a whole armed session whose DNS
//! leaves the engine only inside the relay, towards the signed upstream.
use crate::{
    app_group::CapturedAppGroupInputs,
    bound_relay_policy::BoundRelayPolicy,
    invite_package::InvitePackage,
    policy::{FullWide, DNS_ANCHOR_V4, DNS_ANCHOR_V6},
    profile_terms::{provider_terms, ProfileTerms, TERMS_REFUSED},
    provider_session::relay::{production_bridge, recorder, round_trip, runtime, start_armed},
    provider_session::SessionPhase,
    provider_session_body::tests::store_locked,
    test_fixture::ReadyTree,
    test_relay::{
        aaaa_query,
        pool::{PoolConfig, StreamStep},
        AckReply, RelayIdentity, TestRelay, DNS_ANSWER_V6,
    },
};
use aegis_core::secure_channel::{enrollment, Transport};
use std::{
    net::{IpAddr, SocketAddr},
    path::Path,
    time::Duration,
};

/// `aegis_provision::profile::profile_bytes(FullWideTun, 10.97.0.1, 443,
/// 9445, 22, ProfileOffer::current(Quic), ..)`: the provision test checks
/// the same literal.
const OWN_SERVER_QUIC_PROFILE: &str = concat!(
    r#"{"carrier_program":{"routes":[{"channel":"masque_quic","endpoint_index":1},"#,
    r#"{"channel":"direct_h2","endpoint_index":0}]},"#,
    r#""enrollment":{"authority_server":"10.97.0.1:9445","automatic_renewal":true,"#,
    r#""inner_server_name":"enroll.own.aegis.invalid","outer_server_name":"relay.own.aegis.invalid","#,
    r#""protocol":"aegis-enrollment-v1","renewal_policy":"same-key-v1"},"#,
    r#""inner_server_name":"inner.own.aegis.invalid","#,
    r#""macos_packet":{"dns_servers":["198.19.255.2","fd00:ae61::2"],"dns_upstream":"9.9.9.9:53","#,
    r#""idle_ms":120000,"max_flows":256,"mtu":1280},"#,
    r#""outer_server_name":"relay.own.aegis.invalid","#,
    r#""product_mode":"full-wide-tun","relay_endpoints":["#,
    r#"{"server":"10.97.0.1:443","server_name":"relay.own.aegis.invalid"},"#,
    r#"{"server":"10.97.0.1:443","server_name":"relay.own.aegis.invalid"}],"#,
    r#""relay_server":"10.97.0.1:443","schema":"aegis_device_bundle_v4","udp":true}"#
);

/// The same server with `--carriers tcp-only`.
const OWN_SERVER_TCP_PROFILE: &str = concat!(
    r#"{"enrollment":{"authority_server":"10.97.0.1:9445","automatic_renewal":true,"#,
    r#""inner_server_name":"enroll.own.aegis.invalid","outer_server_name":"relay.own.aegis.invalid","#,
    r#""protocol":"aegis-enrollment-v1","renewal_policy":"same-key-v1"},"#,
    r#""inner_server_name":"inner.own.aegis.invalid","#,
    r#""macos_packet":{"dns_servers":["198.19.255.2","fd00:ae61::2"],"dns_upstream":"9.9.9.9:53","#,
    r#""idle_ms":120000,"max_flows":256,"mtu":1280},"#,
    r#""outer_server_name":"relay.own.aegis.invalid","#,
    r#""product_mode":"full-wide-tun","relay_endpoints":["#,
    r#"{"server":"10.97.0.1:443","server_name":"relay.own.aegis.invalid"}],"#,
    r#""relay_server":"10.97.0.1:443","schema":"aegis_device_bundle_v4","udp":true}"#
);

/// A server installed before the section (CHG-2026-11-11-24): what every
/// own server signed until this change.
const LEGACY_TCP_PROFILE: &str = concat!(
    r#"{"enrollment":{"authority_server":"10.97.0.1:9445","automatic_renewal":true,"#,
    r#""inner_server_name":"enroll.own.aegis.invalid","outer_server_name":"relay.own.aegis.invalid","#,
    r#""protocol":"aegis-enrollment-v1","renewal_policy":"same-key-v1"},"#,
    r#""inner_server_name":"inner.own.aegis.invalid","outer_server_name":"relay.own.aegis.invalid","#,
    r#""product_mode":"full-wide-tun","relay_endpoints":["#,
    r#"{"server":"10.97.0.1:443","server_name":"relay.own.aegis.invalid"}],"#,
    r#""relay_server":"10.97.0.1:443","schema":"aegis_device_bundle_v4","udp":true}"#
);

const UPSTREAM: &str = "9.9.9.9:53";

fn anchors() -> Vec<IpAddr> {
    vec![IpAddr::V4(DNS_ANCHOR_V4), IpAddr::V6(DNS_ANCHOR_V6)]
}

fn own_packet_section() -> serde_json::Value {
    serde_json::from_str::<serde_json::Value>(OWN_SERVER_TCP_PROFILE).unwrap()["macos_packet"]
        .clone()
}

/// One CA copied into the three CA files, as the installer publishes them.
fn one_ca() -> Vec<u8> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    params.self_signed(&key).unwrap().pem().into_bytes()
}

fn bundle(profile: &[u8], ca: &[u8]) -> [Vec<u8>; 4] {
    [profile.to_vec(), ca.to_vec(), ca.to_vec(), ca.to_vec()]
}

/// What a Mac does with a bundle before and at the start of its tunnel: the
/// invitation file is admitted, the held policy is built, the profile
/// terms authorize the saved VPN configuration, and the packet worker gets
/// its inputs from the signed section only.
fn assert_starts_a_mac_tunnel(public: [Vec<u8>; 4], relay: SocketAddr) {
    let token = enrollment::new_invitation_token();
    InvitePackage::new("own-device", public.clone(), token).expect("invitation refused");
    let path = Path::new("/private/tmp/own-server-session-tests");
    let policy = BoundRelayPolicy::from_snapshot(public, None, path, path).unwrap();
    let terms = policy.signed_runtime_terms().unwrap();
    assert_eq!(terms.relay, relay.ip());
    assert_eq!(terms.dns, anchors().as_slice());
    assert_eq!(terms.mtu, 1280);
    // The host saves exactly these terms (`--save-profile`).
    let saved = FullWide::new(terms.relay, terms.dns.to_vec(), terms.mtu).unwrap();
    let config = policy.packet_config(saved.mtu(), saved.dns()).unwrap();
    assert_eq!(config.dns_upstream, UPSTREAM.parse::<SocketAddr>().unwrap());
    assert_eq!(config.max_flows, 256);
    assert_eq!(config.idle, Duration::from_millis(120_000));
    assert_eq!(config.mtu, 1280);
    assert_eq!(config.relay.server, relay.to_string());
    // A saved configuration with other DNS or MTU is not this bundle's.
    assert!(policy.packet_config(1400, saved.dns()).is_err());
    assert!(policy
        .packet_config(saved.mtu(), &["192.0.2.53".parse().unwrap()])
        .is_err());
}

#[test]
fn own_server_tcp_only_bundle_starts_a_mac_tunnel_and_a_legacy_one_cannot() {
    let ca = one_ca();
    let relay: SocketAddr = "10.97.0.1:443".parse().unwrap();
    assert_starts_a_mac_tunnel(bundle(OWN_SERVER_TCP_PROFILE.as_bytes(), &ca), relay);
    // The profile every own server signed before: admitted as an
    // invitation and as a policy, but no packet worker and no terms.
    let legacy = bundle(LEGACY_TCP_PROFILE.as_bytes(), &ca);
    InvitePackage::new(
        "own-device",
        legacy.clone(),
        enrollment::new_invitation_token(),
    )
    .unwrap();
    let path = Path::new("/private/tmp/own-server-session-tests");
    let policy = BoundRelayPolicy::from_snapshot(legacy, None, path, path).unwrap();
    assert!(policy.signed_runtime_terms().is_err());
    assert!(policy.packet_config(1280, &anchors()).is_err());
}

/// The QUIC profile is held only where the provider owns enrolled QUIC.
#[test]
fn own_server_quic_bundle_starts_a_mac_tunnel_where_enrolled_quic_is_built() {
    let ca = one_ca();
    let public = bundle(OWN_SERVER_QUIC_PROFILE.as_bytes(), &ca);
    let path = Path::new("/private/tmp/own-server-session-tests");
    if cfg!(feature = "enrolled-quic") {
        assert_starts_a_mac_tunnel(public, "10.97.0.1:443".parse().unwrap());
    } else {
        assert!(BoundRelayPolicy::from_snapshot(public, None, path, path).is_err());
    }
}

/// A held App Group tree whose bundle is the own-server profile byte for
/// byte: the host's profile-terms query answers from it.
fn own_server_tree(profile: &str) -> ReadyTree {
    let relay: SocketAddr = "10.97.0.1:443".parse().unwrap();
    let value: serde_json::Value = serde_json::from_str(profile).unwrap();
    ReadyTree::pooled_amended(relay, &[], move |held| *held = value)
}

fn terms_of(tree: &ReadyTree) -> Result<ProfileTerms, &'static str> {
    provider_terms(|| CapturedAppGroupInputs::capture_test_root(tree.root()))
}

#[test]
fn the_host_gets_profile_terms_from_a_held_own_server_tree() {
    let tree = own_server_tree(OWN_SERVER_TCP_PROFILE);
    let held = std::fs::read(tree.aegis().join("bundle/bundle.json")).unwrap();
    assert_eq!(held, OWN_SERVER_TCP_PROFILE.as_bytes());
    let terms = terms_of(&tree).unwrap();
    assert_eq!(terms.relay, "10.97.0.1:443".parse::<SocketAddr>().unwrap());
    assert_eq!(terms.dns, anchors());
    assert_eq!(terms.mtu, 1280);
    assert_eq!(terms.profile_sha256, tree.profile_sha256());
    terms.policy().unwrap();
    let mut inputs = CapturedAppGroupInputs::capture_test_root(tree.root()).unwrap();
    let policy = BoundRelayPolicy::capture(&mut inputs).unwrap();
    let config = policy.packet_config(1280, &anchors()).unwrap();
    assert_eq!(config.dns_upstream, UPSTREAM.parse::<SocketAddr>().unwrap());
    // Before this change the provider answered an own-server tree so.
    let legacy = own_server_tree(LEGACY_TCP_PROFILE);
    assert_eq!(terms_of(&legacy).unwrap_err(), TERMS_REFUSED);
    if cfg!(feature = "enrolled-quic") {
        let quic = own_server_tree(OWN_SERVER_QUIC_PROFILE);
        let terms = terms_of(&quic).unwrap();
        assert_eq!((terms.dns, terms.mtu), (anchors(), 1280));
    }
}

/// A whole armed session on the own-server packet section: Ready, a name the
/// engine answers itself stays local, and an AAAA question leaves only as a
/// relay UDP Open to the signed upstream.
#[test]
fn an_own_server_session_sends_dns_upstream_only_through_the_relay() {
    let listener = TestRelay::bind();
    let tree = ReadyTree::pooled_amended(listener.local_addr().unwrap(), &[], |profile| {
        profile["macos_packet"] = own_packet_section();
    });
    let relay = TestRelay::spawn_streams(
        listener,
        RelayIdentity::for_tree(&tree),
        PoolConfig {
            reply: Some(AckReply::for_tree(&tree)),
            ..PoolConfig::default()
        },
    );
    let (trace, _steps) = recorder();
    let (mut session, phases, (_services, gate)) = start_armed(&tree, production_bridge(), trace);
    let probe = session.probe();
    let bridge = probe.bridge();
    let app: SocketAddr = "198.19.255.10:40001".parse().unwrap();
    let anchor: SocketAddr = "198.19.255.2:53".parse().unwrap();
    let query = aaaa_query(0x0b01, "own-server.example.test");
    let answer = round_trip(
        bridge,
        &crate::provider_session::relay::udp_packet(app, anchor, &query),
        anchor,
        app,
    );
    assert!(aegis_core::dns_response::is_valid_relay_response(
        &query, &answer
    ));
    assert!(answer.ends_with(&DNS_ANSWER_V6.octets()));
    let opened =
        runtime().block_on(relay.wait_count(StreamStep::Opened, 1, Duration::from_secs(1)));
    assert!(
        opened.is_some(),
        "the AAAA question never reached the relay"
    );
    let targets = relay.opened_targets();
    assert!(!targets.is_empty());
    for (host, port, transport) in &targets {
        assert_eq!(
            (host.as_str(), *port, *transport),
            ("9.9.9.9", 53, Transport::Udp),
            "{targets:?}"
        );
    }
    assert!(session.try_join(Duration::from_secs(2)));
    assert_eq!(session.phase(), SessionPhase::Joined);
    assert!(gate.drained());
    assert!(!store_locked(&tree.identity_dir()));
    assert!(phases.try_recv().is_err());
}

/// A bundle from a real own-server install (bundle.json and the three CA
/// files from the install result), through the same checks.
#[test]
#[ignore = "loads a real own-server bundle; set AEGIS_OWN_SERVER_BUNDLE_DIR"]
fn a_real_own_server_bundle_starts_a_mac_tunnel() {
    let dir = std::path::PathBuf::from(
        std::env::var("AEGIS_OWN_SERVER_BUNDLE_DIR").expect("AEGIS_OWN_SERVER_BUNDLE_DIR"),
    );
    let read = |name: &str| std::fs::read(dir.join(name)).unwrap();
    let public = [
        read("bundle.json"),
        read("outer-ca.pem"),
        read("inner-ca.pem"),
        read("device-ca.pem"),
    ];
    let profile: serde_json::Value = serde_json::from_slice(&public[0]).unwrap();
    let relay: SocketAddr = profile["relay_server"].as_str().unwrap().parse().unwrap();
    assert_starts_a_mac_tunnel(public, relay);
}

/// An enrolled device of a real own server, as the installed provider runs
/// it: the first session dials QUIC while the leak guard is Open, the arm
/// takes its UDP tuple over, TCP and DNS pass under that arm, and a second
/// session of the same epoch connects over QUIC while the gate guards. The
/// third follows a path change that cut a burst of flows mid-handshake.
#[cfg(feature = "enrolled-quic")]
#[test]
#[ignore = "needs a real enrolled device; set AEGIS_ENROLLED_ROOT to the directory holding Aegis/"]
fn a_real_enrolled_device_runs_its_tunnel_over_quic_before_and_under_the_arm() {
    use crate::{
        carrier_failover::{inspect, profile_identity},
        carrier_network,
        leak_guard::{Mode, LEAK_GUARD},
        provider_session::relay::{loopback, udp_packet},
        provider_session_body::{spawn_link, EpochPins, LinkOptions},
    };
    use aegis_client::packet_engine::services::RelayServices;
    use std::sync::{mpsc, Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let root = std::path::PathBuf::from(
        std::env::var("AEGIS_ENROLLED_ROOT").expect("AEGIS_ENROLLED_ROOT"),
    );
    let capture = || CapturedAppGroupInputs::capture_test_root(&root);
    let terms = provider_terms(capture).unwrap();
    let profile = profile_identity(&terms.profile_sha256);
    let pins = EpochPins::default();
    let mut arm = None;
    for round in 0..3 {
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
        // Route 0 of the signed program is QUIC: no failover happened.
        let active = inspect(profile, |held| held.active(carrier_network::current()));
        assert_eq!(active.flatten(), Some(0), "round {round} left QUIC");
        // What the provider does on Ready, once for the whole epoch.
        arm.get_or_insert_with(|| {
            pins.arm_leak(&LEAK_GUARD, |guard| {
                (LEAK_GUARD.arm_pins(&guard.unwrap().relays, false), ())
            })
            .0
        });
        let (services, _gate) = armed.recv_timeout(Duration::from_secs(1)).unwrap();
        // One page at once and one after several lease renewals, then many
        // connections together, then a body far larger than any buffer.
        let fetch = |host: &'static str, path: &'static str| {
            let (services, settings) = (services.clone(), services.signed_relay());
            async move {
                let (mut app, local) = loopback().await;
                let flow =
                    tokio::spawn(
                        async move { services.tcp(local, &settings, host.into(), 80).await },
                    );
                let request =
                    format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
                app.write_all(request.as_bytes()).await.unwrap();
                let mut page = Vec::new();
                let read = tokio::time::timeout(
                    Duration::from_secs(120),
                    app.take(64 << 20).read_to_end(&mut page),
                )
                .await;
                assert!(matches!(read, Ok(Ok(_))), "{path}: {read:?}");
                flow.abort();
                assert!(page.starts_with(b"HTTP/1.1 200"), "{path}");
                page.len()
            }
        };
        for (wait, count, host, path, least) in [
            (0, 1, "example.com", "/", 500),
            (12, 1, "example.com", "/", 500),
            (0, 24, "example.com", "/", 500),
            (
                0,
                1,
                "speed.cloudflare.com",
                "/__down?bytes=10485760",
                10 << 20,
            ),
        ] {
            std::thread::sleep(Duration::from_secs(wait));
            let gate = LEAK_GUARD.snapshot().0;
            assert_eq!(gate.mode, Mode::Guarding);
            assert!(!gate.udp_media.is_empty(), "round {round}: no QUIC is held");
            let began = std::time::Instant::now();
            let sizes = runtime().block_on(async {
                let pages: Vec<_> = (0..count)
                    .map(|_| tokio::spawn(fetch(host, path)))
                    .collect();
                let mut sizes = Vec::new();
                for page in pages {
                    sizes.push(page.await.unwrap());
                }
                sizes
            });
            println!(
                "LIVE round {round}: {count} x {path} in {:?}, session {:?}",
                began.elapsed(),
                session.refusal()
            );
            assert!(sizes.iter().all(|size| *size >= least), "{path}: {sizes:?}");
            assert_eq!(session.refusal(), None);
        }
        // A relay that offers no datagrams of this version gets UDP over
        // another carrier, and the next session still starts on QUIC.
        let query = aaaa_query(0x0b02, "example.com");
        let (app, anchor) = (
            "198.19.255.10:40001".parse().unwrap(),
            "198.19.255.2:53".parse().unwrap(),
        );
        let probe = session.probe();
        let packet = udp_packet(app, anchor, &query);
        let answer = round_trip(probe.bridge(), &packet, anchor, app);
        assert!(aegis_core::dns_response::is_valid_relay_response(
            &query, &answer
        ));
        if round == 1 {
            runtime().block_on(async {
                let burst: Vec<_> = (0..24)
                    .map(|_| tokio::spawn(fetch("example.com", "/")))
                    .collect();
                tokio::time::sleep(Duration::from_millis(250)).await;
                pins.repin(&pins.get().unwrap());
                burst.iter().for_each(|page| page.abort());
            });
        }
        drop(services);
        assert!(session.try_join(Duration::from_secs(10)));
    }
    assert!(LEAK_GUARD.snapshot().0.udp_media.is_empty());
    assert!(LEAK_GUARD.disarm(arm.unwrap()));
}
