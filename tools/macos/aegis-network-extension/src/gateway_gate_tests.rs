use super::*;
use crate::gateway_scope::Authority;

const VMNET: &str = r#"{"schema":1,"opt_in":true,"ip_families":["ipv4"],"capture":"macos_utun_route_to","lan":[{"interface":"bridge100","client_cidrs":["192.168.64.0/24"]}]}"#;
const NARROW: &str = r#"{"schema":1,"opt_in":true,"ip_families":["ipv4"],"capture":"macos_utun_route_to","lan":[{"interface":"bridge100","client_cidrs":["192.168.64.0/25"]}]}"#;
const MS: u64 = 1_000_000;

#[test]
fn gateway_followup_boot_restores_pending_optin_across_provider_restart() {
    let states = [
        Ok(None),
        Ok(Some(vec![])),
        Ok(Some(b"admitted".to_vec())),
        Err("denied"),
    ];
    for journal in &states {
        for marker in &states {
            let expected = !matches!((journal, marker), (Ok(None), Ok(None)));
            assert_eq!(boot_enabled(journal.clone(), marker.clone()), expected);
        }
    }
}

#[test]
fn gateway_followup_durable_ack_precedes_admission_and_persistence_failure_holds() {
    let gate = GatewayGate::new();
    let file = scope(VMNET).to_file_json();
    let admit = request(HeartbeatMode::Admit, &lan().key(), &scope(VMNET).digest());
    let mut marker = None;
    let held = answer_durable(
        &gate,
        &HeartbeatRequest::hold().encode(),
        &[],
        Some(0),
        false,
        None,
        None,
        build_policy(),
        1,
        |mode| {
            assert_eq!(mode, HeartbeatMode::Hold);
            assert!(!gate.open_at(1));
            marker = Some(b"enabled".to_vec());
            Ok(())
        },
    )
    .unwrap();
    assert!(!held.gate_open);
    // Crash before the helper's journal write: the new provider stays CLOSED.
    let restarted = GatewayGate::new();
    restarted.bootstrap(boot_enabled(Ok(None), Ok(marker.clone())));
    assert!(restarted.configured());
    assert!(!restarted.open_at(1));
    let failed = answer_durable(
        &restarted,
        &admit,
        file.as_bytes(),
        Some(0),
        true,
        Some(utun6()),
        None,
        build_policy(),
        2,
        |_| Err("gateway_persistence_failed"),
    );
    assert_eq!(failed, Err("gateway_persistence_failed"));
    assert!(!restarted.open_at(2));
    assert!(!restarted
        .judge_source(&v4("192.168.64.7", "8.8.8.8", 17, 0, 0), || 2)
        .admitted());
    let admitted = answer_durable(
        &restarted,
        &admit,
        file.as_bytes(),
        Some(0),
        true,
        Some(utun6()),
        None,
        build_policy(),
        3,
        |_| {
            assert!(marker.is_some());
            Ok(())
        },
    )
    .unwrap();
    assert!(admitted.gate_open);
    let generation = restarted.generation();
    answer_durable(
        &restarted,
        &admit,
        file.as_bytes(),
        Some(0),
        true,
        Some(utun6()),
        None,
        build_policy(),
        4,
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(
        restarted.generation(),
        generation,
        "renewal must not abort held flows"
    );
    assert_eq!(
        answer_durable(
            &restarted,
            &HeartbeatRequest::off().encode(),
            &[],
            Some(0),
            false,
            None,
            None,
            build_policy(),
            5,
            |_| Err("gateway_journal_still_enabled")
        ),
        Err("gateway_journal_still_enabled")
    );
    assert!(restarted.configured());
    assert!(!restarted.open_at(5));
    answer_durable(
        &restarted,
        &HeartbeatRequest::off().encode(),
        &[],
        Some(0),
        false,
        None,
        None,
        build_policy(),
        6,
        |_| {
            marker = None;
            Ok(())
        },
    )
    .unwrap();
    assert!(!restarted.configured());
    assert!(!boot_enabled(Ok(None), Ok(marker)));
}

#[test]
fn gateway_followup_untrusted_peer_cannot_touch_durable_state() {
    let gate = GatewayGate::new();
    assert_eq!(
        answer_durable(
            &gate,
            &HeartbeatRequest::hold().encode(),
            &[],
            Some(501),
            true,
            Some(utun6()),
            None,
            build_policy(),
            1,
            |_| panic!("untrusted peer reached persistence")
        ),
        Err("gateway_peer_not_root")
    );
    assert!(!gate.configured());
}

#[test]
fn gateway_followup_verified_closed_allows_mac_relay_start_without_lan_admission() {
    let guard: &'static crate::gateway_guard::GatewayGuard =
        Box::leak(Box::new(crate::gateway_guard::GatewayGuard::new()));
    let gate = GatewayGate::with_guard(guard);
    gate.bootstrap(true);
    assert!(guard
        .verdict(
            Some(b"en7"),
            crate::leak_guard::Direction::Outbound,
            &[],
            || 1
        )
        .is_some());
    let file = scope(VMNET).to_file_json();
    let admit = request(HeartbeatMode::Admit, &lan().key(), &scope(VMNET).digest());
    let report = answer_durable(
        &gate,
        &admit,
        file.as_bytes(),
        Some(0),
        false,
        None,
        None,
        build_policy(),
        1,
        |_| Ok(()),
    )
    .unwrap();
    assert!(!report.gate_open);
    assert!(gate.configured());
    assert!(!gate.open_at(1));
    assert!(!gate
        .judge_source(&v4("192.168.64.7", "8.8.8.8", 17, 0, 0), || 1)
        .admitted());
    assert_eq!(
        guard.verdict(
            Some(b"en7"),
            crate::leak_guard::Direction::Outbound,
            &[],
            || 1
        ),
        None,
        "the ordinary relay-only guard must be able to connect the Mac after CLOSED verification"
    );
}

#[test]
fn gateway_followup_unscoped_hold_and_off_are_root_only_and_never_admit() {
    let guard: &'static crate::gateway_guard::GatewayGuard =
        Box::leak(Box::new(crate::gateway_guard::GatewayGuard::new()));
    let gate = GatewayGate::with_guard(guard);
    for request in [HeartbeatRequest::hold(), HeartbeatRequest::off()] {
        let bytes = request.encode();
        assert_eq!(HeartbeatRequest::decode(&bytes), Ok(request.clone()));
        assert_eq!(
            answer_heartbeat(
                &gate,
                &bytes,
                &[],
                Some(501),
                false,
                None,
                None,
                build_policy(),
                1
            ),
            Err("gateway_peer_not_root")
        );
        let report = answer_heartbeat(
            &gate,
            &bytes,
            &[],
            Some(0),
            false,
            None,
            None,
            build_policy(),
            1,
        )
        .unwrap();
        assert!(!report.gate_open);
        assert!(!gate.open_at(1));
        assert_eq!(gate.configured(), request.mode == HeartbeatMode::Hold);
        let blocked = guard.verdict(
            Some(b"en7"),
            crate::leak_guard::Direction::Outbound,
            &[],
            || 1,
        );
        assert_eq!(blocked.is_some(), request.mode == HeartbeatMode::Hold);
    }
}

#[test]
fn gateway_followup_dns_policy_never_applies_to_the_mac_or_off_mode() {
    let gate = GatewayGate::new();
    let client = "192.168.64.7".parse().unwrap();
    assert!(!gate.dns_ipv4_only(client));
    gate.admit_heartbeat(&scope(VMNET), &lan(), 1);
    assert!(gate.dns_ipv4_only(client));
    for source in ["198.19.255.1", "fd00:ae61::1", "192.168.64.1", "10.0.0.7"] {
        assert!(!gate.dns_ipv4_only(source.parse().unwrap()));
    }
    gate.close();
    assert!(!gate.dns_ipv4_only(client));
}

#[test]
fn gateway_followup_torn_snapshot_keeps_ipv4_only_dns_for_a_configured_client() {
    let client = "192.168.64.7".parse().unwrap();
    let fresh = GatewayGate::new();
    fresh.version.store(1, Ordering::Release);
    assert!(
        !fresh.dns_ipv4_only(client),
        "a gate that was never configured stays off when the seqlock is torn"
    );

    let gate = GatewayGate::new();
    gate.admit_heartbeat(&scope(VMNET), &lan(), 1);
    gate.version.store(1, Ordering::Release);
    assert!(
        gate.dns_ipv4_only(client),
        "a torn read must not hand a LAN client an AAAA answer"
    );
    for source in ["198.19.255.1", "fd00:ae61::1", "192.168.64.1", "10.0.0.7"] {
        assert!(!gate.dns_ipv4_only(source.parse().unwrap()));
    }
    assert!(gate.counters()[Counter::TornSnapshot as usize] >= 1);

    let closed = GatewayGate::new();
    closed.admit_heartbeat(&scope(VMNET), &lan(), 1);
    closed.close();
    closed.version.store(1, Ordering::Release);
    assert!(!closed.dns_ipv4_only(client));
}

#[test]
fn gateway_followup_boot_blocks_before_helper_without_changing_off() {
    for enabled in [false, true] {
        let gate = GatewayGate::new();
        gate.bootstrap(enabled);
        let client = v4("192.168.64.7", "93.184.216.34", 6, 2, 0);
        assert_eq!(gate.judge_source(&client, || 1).admitted(), !enabled);
        assert_eq!(gate.admit_destination(&client, || 1), !enabled);
        let local = v4("198.19.255.1", "93.184.216.34", 6, 2, 0);
        assert_eq!(gate.judge_source(&local, || 1), SourceVerdict::Local);
        assert!(!gate.open_at(1));
    }
}

pub(crate) fn v4(src: &str, dst: &str, proto: u8, flags: u8, payload: usize) -> Vec<u8> {
    let src: Ipv4Addr = src.parse().unwrap();
    let dst: Ipv4Addr = dst.parse().unwrap();
    let l4 = if proto == 6 { 20 } else { 8 };
    let total = 20 + l4 + payload;
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64;
    p[9] = proto;
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    p[20..22].copy_from_slice(&40000u16.to_be_bytes());
    p[22..24].copy_from_slice(&443u16.to_be_bytes());
    if proto == 6 {
        p[32] = 0x50;
        p[33] = flags;
    } else {
        p[24..26].copy_from_slice(&((8 + payload) as u16).to_be_bytes());
    }
    p
}

fn v6(src: &str, dst: &str) -> Vec<u8> {
    let mut p = vec![0u8; 48];
    p[0] = 0x60;
    p[4..6].copy_from_slice(&8u16.to_be_bytes());
    p[6] = 17;
    p[7] = 64;
    p[8..24].copy_from_slice(&src.parse::<Ipv6Addr>().unwrap().octets());
    p[24..40].copy_from_slice(&dst.parse::<Ipv6Addr>().unwrap().octets());
    p
}

fn scope(text: &str) -> GatewayScope {
    GatewayScope::parse(text.as_bytes()).unwrap()
}

fn lan() -> LanGeneration {
    LanGeneration::parse_key("bridge100:23:192.168.64.1/24").unwrap()
}

fn configured(now: u64) -> GatewayGate {
    let gate = GatewayGate::new();
    gate.admit_heartbeat(&scope(VMNET), &lan(), now);
    gate
}

#[test]
fn gateway_gate_off_admits_everything_as_before() {
    let gate = GatewayGate::new();
    let never = || -> u64 { panic!("the clock is read only for a gateway client") };
    let cases = [
        v4("198.19.255.1", "93.184.216.34", 6, 0x02, 0),
        v4("192.168.64.7", "93.184.216.34", 6, 0x02, 0),
        v4("10.1.2.3", "93.184.216.34", 17, 0, 10),
        v6("fd00:ae61::1", "2001:db8::1"),
        v6("fe80::1", "2001:db8::1"),
    ];
    for packet in &cases {
        assert!(gate.judge_source(packet, never).admitted());
        assert!(gate.admit_destination(packet, never));
    }
    assert_eq!(gate.judge_source(&cases[0], never), SourceVerdict::Local);
    assert_eq!(
        gate.judge_source(&cases[1], never),
        SourceVerdict::ForeignObserved
    );
    assert_eq!(gate.judge_source(&cases[3], never), SourceVerdict::Local);
    assert!(!gate.configured());
    let counters = gate.counters();
    assert_eq!(counters[Counter::ForeignObserved as usize], 4);
    assert!(counters
        .iter()
        .enumerate()
        .all(|(i, n)| i == Counter::ForeignObserved as usize || *n == 0));
}

#[test]
fn gateway_gate_lease_is_open_at_499_ms_and_closed_at_501_ms() {
    let t0 = 10_000 * MS;
    let gate = configured(t0);
    let syn = v4("192.168.64.7", "93.184.216.34", 6, 0x02, 0);
    assert_eq!(gate.judge_source(&syn, || t0), SourceVerdict::Gateway);
    assert_eq!(
        gate.judge_source(&syn, || t0 + 499 * MS),
        SourceVerdict::Gateway
    );
    assert_eq!(
        gate.judge_source(&syn, || t0 + 500 * MS),
        SourceVerdict::Gateway
    );
    assert_eq!(
        gate.judge_source(&syn, || t0 + 501 * MS),
        SourceVerdict::GatewayClosed
    );
    assert!(gate.open_at(t0 + 499 * MS));
    assert!(!gate.open_at(t0 + 501 * MS));
    // A clock before the heartbeat is never open.
    assert!(!gate.open_at(t0 - 1));
    // A fresh heartbeat reopens it.
    gate.admit_heartbeat(&scope(VMNET), &lan(), t0 + 600 * MS);
    assert_eq!(
        gate.judge_source(&syn, || t0 + 700 * MS),
        SourceVerdict::Gateway
    );
}

#[test]
fn gateway_gate_on_drops_every_source_outside_the_scope() {
    let t0 = 10_000 * MS;
    let gate = configured(t0);
    let at = || t0 + MS;
    let cases = [
        (
            v4("198.19.255.1", "93.184.216.34", 6, 0x02, 0),
            SourceVerdict::Local,
        ),
        (v6("fd00:ae61::1", "2001:db8::1"), SourceVerdict::Local),
        (
            v4("192.168.64.7", "93.184.216.34", 17, 0, 10),
            SourceVerdict::Gateway,
        ),
        (
            v4("192.168.65.7", "93.184.216.34", 6, 0x02, 0),
            SourceVerdict::Foreign,
        ),
        (
            v4("10.0.0.7", "93.184.216.34", 6, 0x02, 0),
            SourceVerdict::Foreign,
        ),
        // The bridge's own, network and broadcast addresses.
        (
            v4("192.168.64.1", "93.184.216.34", 6, 0x02, 0),
            SourceVerdict::Foreign,
        ),
        (
            v4("192.168.64.0", "93.184.216.34", 6, 0x02, 0),
            SourceVerdict::Foreign,
        ),
        (
            v4("192.168.64.255", "93.184.216.34", 6, 0x02, 0),
            SourceVerdict::Foreign,
        ),
        // IPv6 from the LAN (an Internet Sharing client bypassing NECP).
        (v6("fe80::1", "2001:db8::1"), SourceVerdict::Foreign),
        (v6("2001:db8::7", "2001:db8::1"), SourceVerdict::Foreign),
    ];
    for (packet, verdict) in &cases {
        assert_eq!(gate.judge_source(packet, at), *verdict, "{packet:?}");
    }
    assert!(gate.configured());
}

#[test]
fn gateway_gate_output_reaches_a_client_only_while_open() {
    let t0 = 10_000 * MS;
    let gate = configured(t0);
    let to_client = v4("93.184.216.34", "192.168.64.7", 6, 0x12, 0);
    let to_local = v4("93.184.216.34", "198.19.255.1", 6, 0x12, 0);
    let to_other = v4("93.184.216.34", "192.168.65.7", 6, 0x12, 0);
    assert!(gate.admit_destination(&to_client, || t0 + 100 * MS));
    assert!(!gate.admit_destination(&to_client, || t0 + 501 * MS));
    assert!(gate.admit_destination(&to_local, || t0 + 501 * MS));
    assert!(!gate.admit_destination(&to_other, || t0 + 100 * MS));
    assert!(!gate.admit_destination(&v6("2001:db8::1", "fe80::1"), || t0));
    assert!(gate.admit_destination(&v6("2001:db8::1", "fd00:ae61::1"), || t0));
    assert_eq!(gate.counters()[Counter::OutputDropped as usize], 3);
    gate.close();
    // Off again: unchanged behaviour.
    assert!(gate.admit_destination(&to_other, || t0));
}

#[test]
fn gateway_gate_generation_advances_when_admitted_flows_must_end() {
    let gate = GatewayGate::new();
    assert_eq!(gate.generation(), 0);
    let t0 = 10_000 * MS;
    gate.admit_heartbeat(&scope(VMNET), &lan(), t0);
    let first = gate.generation();
    assert_eq!(first, 1);
    // A renewal of the same scope and generation keeps the flows.
    gate.admit_heartbeat(&scope(VMNET), &lan(), t0 + 200 * MS);
    assert_eq!(gate.generation(), first);
    assert_eq!(gate.observe(|| t0 + 300 * MS), first);
    // A lapse is observed once.
    let lapsed = gate.observe(|| t0 + 800 * MS);
    assert_eq!(lapsed, first + 1);
    assert_eq!(gate.observe(|| t0 + 900 * MS), lapsed);
    // A new scope, a new bridge generation and a close each end flows.
    gate.admit_heartbeat(&scope(NARROW), &lan(), t0 + MS * 1000);
    let narrowed = gate.generation();
    assert!(narrowed > lapsed);
    let renumbered = LanGeneration::parse_key("bridge100:24:192.168.64.1/24").unwrap();
    gate.admit_heartbeat(&scope(NARROW), &renumbered, t0 + MS * 1100);
    assert!(gate.generation() > narrowed);
    let before_close = gate.generation();
    gate.close();
    assert!(gate.generation() > before_close);
    assert!(!gate.configured());
    assert!(!gate.open_at(t0 + MS * 1100));
}

#[test]
fn gateway_gate_per_source_budgets() {
    let t0 = 10_000 * MS;
    let gate = configured(t0);
    let at = |ms: u64| move || t0 + ms * MS;
    // SYNs: 64 per second, then dropped, then a new window.
    let syn = v4("192.168.64.7", "93.184.216.34", 6, 0x02, 0);
    for _ in 0..QUOTA_SYNS_PER_SEC {
        assert_eq!(gate.judge_source(&syn, at(10)), SourceVerdict::Gateway);
    }
    assert_eq!(gate.judge_source(&syn, at(10)), SourceVerdict::Quota);
    // Non-SYN segments of the same source still pass.
    let ack = v4("192.168.64.7", "93.184.216.34", 6, 0x10, 100);
    assert_eq!(gate.judge_source(&ack, at(10)), SourceVerdict::Gateway);
    gate.admit_heartbeat(&scope(VMNET), &lan(), t0 + 1_100 * MS);
    assert_eq!(gate.judge_source(&syn, at(1_200)), SourceVerdict::Gateway);
    // Bytes: 16 MiB per second.
    let big = v4("192.168.64.8", "93.184.216.34", 17, 0, 60_000);
    let fits = (QUOTA_BYTES_PER_SEC / big.len() as u64) as usize;
    for _ in 0..fits {
        assert_eq!(gate.judge_source(&big, at(1_200)), SourceVerdict::Gateway);
    }
    assert_eq!(gate.judge_source(&big, at(1_200)), SourceVerdict::Quota);
    // Sources: 64 active at once; the 65th waits for an idle slot.
    gate.admit_heartbeat(&scope(VMNET), &lan(), t0 + 1_300 * MS);
    let mut admitted = 2; // .7 and .8 are active
    for host in 9..=100u8 {
        let packet = v4(&format!("192.168.64.{host}"), "93.184.216.34", 17, 0, 10);
        if gate.judge_source(&packet, at(1_300)) == SourceVerdict::Gateway {
            admitted += 1;
        }
    }
    assert_eq!(admitted, QUOTA_SOURCES);
    // After a second idle, slots are reused.
    gate.admit_heartbeat(&scope(VMNET), &lan(), t0 + 2_500 * MS);
    let late = v4("192.168.64.200", "93.184.216.34", 17, 0, 10);
    assert_eq!(gate.judge_source(&late, at(2_500)), SourceVerdict::Gateway);
}

#[test]
fn gateway_gate_torn_snapshot_fails_closed() {
    let gate = GatewayGate::new();
    gate.version.store(1, Ordering::Release);
    let foreign = v4("10.0.0.7", "93.184.216.34", 6, 0x02, 0);
    assert_eq!(gate.judge_source(&foreign, || 0), SourceVerdict::Foreign);
    assert!(!gate.admit_destination(&foreign, || 0));
    // The Mac's own packets are judged without the snapshot.
    let local = v4("198.19.255.1", "93.184.216.34", 6, 0x02, 0);
    assert_eq!(gate.judge_source(&local, || 0), SourceVerdict::Local);
    assert!(gate.counters()[Counter::TornSnapshot as usize] >= 1);
}

fn utun6() -> TunnelIdentity {
    TunnelIdentity {
        name: "utun6".into(),
        index: 31,
        mtu: 1280,
    }
}

fn request(mode: HeartbeatMode, lan_key: &str, digest: &str) -> Vec<u8> {
    HeartbeatRequest {
        mode,
        seq: 9,
        scope_sha256: digest.into(),
        lan: lan_key.into(),
    }
    .encode()
}

#[test]
fn gateway_heartbeat_answer_matrix() {
    let digest = scope(VMNET).digest();
    let admit = request(
        HeartbeatMode::Admit,
        "bridge100:23:192.168.64.1/24",
        &digest,
    );
    let file = scope(VMNET).to_file_json();
    let local = AuthorityPolicy::LocalOptInAllowed;
    let now = 10_000 * MS;
    let gate = GatewayGate::new();
    let answer =
        |gate: &GatewayGate, euid, ready, tunnel, cap: Option<&GatewayCapability>, policy| {
            answer_heartbeat(
                gate,
                &admit,
                file.as_bytes(),
                euid,
                ready,
                tunnel,
                cap,
                policy,
                now,
            )
        };
    assert_eq!(
        answer(&gate, Some(501), true, Some(utun6()), None, local),
        Err("gateway_peer_not_root")
    );
    assert_eq!(
        answer(&gate, None, true, Some(utun6()), None, local),
        Err("gateway_peer_not_root")
    );
    assert!(!gate.configured());
    let report = answer(&gate, Some(0), false, Some(utun6()), None, local).unwrap();
    assert_eq!(
        (report.gate_open, report.reason.as_str()),
        (false, "session_not_ready")
    );
    assert_eq!(report.tunnel, None);
    let report = answer(&gate, Some(0), true, None, None, local).unwrap();
    assert_eq!(
        (report.gate_open, report.reason.as_str()),
        (false, "tunnel_unidentified")
    );
    let report = answer(&gate, Some(0), true, Some(utun6()), None, local).unwrap();
    assert!(report.gate_open);
    assert_eq!(report.seq, 9);
    assert_eq!(report.tunnel, Some(utun6()));
    assert_eq!(report.authority, Some(Authority::LocalAdministrator));
    assert!(gate.open_at(now));
    // The signed policy without a capability refuses and closes the gate.
    assert_eq!(
        answer(
            &gate,
            Some(0),
            true,
            Some(utun6()),
            None,
            AuthorityPolicy::SignedRequired
        ),
        Err("capability_required")
    );
    // A denied capability revokes admission, not durable opt-in. Returning
    // to OFF here would restore foreign-source observation/admission.
    assert!(gate.configured());
    assert!(!gate.open_at(now));
    assert!(!gate
        .judge_source(&v4("192.168.64.7", "8.8.8.8", 17, 0, 0), || now)
        .admitted());
    let capability =
        GatewayCapability::parse(GatewayCapability::render(&scope(VMNET)).as_bytes()).unwrap();
    let report = answer(
        &gate,
        Some(0),
        true,
        Some(utun6()),
        Some(&capability),
        AuthorityPolicy::SignedRequired,
    )
    .unwrap();
    assert_eq!(report.authority, Some(Authority::IssuerSigned));
    // Mismatched inputs refuse.
    let wrong_digest = request(
        HeartbeatMode::Admit,
        "bridge100:23:192.168.64.1/24",
        &"a".repeat(64),
    );
    assert_eq!(
        answer_heartbeat(
            &gate,
            &wrong_digest,
            file.as_bytes(),
            Some(0),
            true,
            Some(utun6()),
            None,
            local,
            now
        ),
        Err("gateway_scope_digest_mismatch")
    );
    let wrong_lan = request(
        HeartbeatMode::Admit,
        "bridge101:23:192.168.64.1/24",
        &digest,
    );
    assert_eq!(
        answer_heartbeat(
            &gate,
            &wrong_lan,
            file.as_bytes(),
            Some(0),
            true,
            Some(utun6()),
            None,
            local,
            now
        ),
        Err("gateway_lan_scope_mismatch")
    );
    let other_subnet = request(
        HeartbeatMode::Admit,
        "bridge100:23:192.168.65.1/24",
        &digest,
    );
    assert_eq!(
        answer_heartbeat(
            &gate,
            &other_subnet,
            file.as_bytes(),
            Some(0),
            true,
            Some(utun6()),
            None,
            local,
            now
        ),
        Err("gateway_lan_scope_mismatch")
    );
    // Close: the gate closes and forgets the scope.
    let close = request(
        HeartbeatMode::Close,
        "bridge100:23:192.168.64.1/24",
        &digest,
    );
    let report = answer_heartbeat(
        &gate,
        &close,
        file.as_bytes(),
        Some(0),
        true,
        Some(utun6()),
        None,
        local,
        now,
    )
    .unwrap();
    assert_eq!(
        (report.gate_open, report.reason.as_str()),
        (false, "gateway_closed")
    );
    assert!(!gate.configured());
    assert_eq!(build_policy(), AuthorityPolicy::LocalOptInAllowed);
}

#[test]
fn gateway_gate_configures_and_renews_the_leak_guard_allowance() {
    use crate::gateway_guard::GatewayGuard;
    let guard: &'static GatewayGuard = Box::leak(Box::new(GatewayGuard::new()));
    let gate = GatewayGate::with_guard(guard);
    let ports = GatewayScope::parse(br#"{"schema":2,"opt_in":true,"ip_families":["ipv4"],"capture":"macos_utun_route_to","lan":[{"interface":"bridge101","client_cidrs":["192.168.2.0/24"],"port_scopes":[{"port":"en8","client_cidrs":["192.168.2.0/24"],"source_macs":["02:00:00:00:00:01"]}]}]}"#).unwrap();
    let lan = LanGeneration::parse_key("bridge101:24:192.168.2.1/24").unwrap();
    let config = guard_config(&ports, &lan);
    assert_eq!(config.members.len(), 1);
    assert_eq!(config.members[0].name, "en8");
    assert_eq!(config.members[0].macs, [[2, 0, 0, 0, 0, 1]]);
    assert_eq!(config.clients, [("192.168.2.0".parse().unwrap(), 24)]);
    assert_eq!(config.own[0], "192.168.2.1".parse::<Ipv4Addr>().unwrap());
    assert!(!guard.applies(Some(b"en8")));
    gate.admit_heartbeat(&ports, &lan, 10_000 * MS);
    assert!(guard.applies(Some(b"en8")));
    assert!(!guard.applies(Some(b"en9")));
    // A schema-1 scope (bridge or vmnet only) names no member.
    gate.admit_heartbeat(&scope(VMNET), &self::lan(), 10_100 * MS);
    assert!(!guard.applies(Some(b"en8")));
    gate.admit_heartbeat(&ports, &lan, 10_200 * MS);
    assert!(guard.applies(Some(b"en8")));
    gate.close();
    assert!(!guard.applies(Some(b"en8")));
    // The provider's own gate drives the provider's own allowance.
    assert!(GATEWAY_GATE.guard.is_some());
    assert!(GatewayGate::new().guard.is_none());
}
