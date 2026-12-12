//! Security-audit finding 5: established sessions per authenticated device.
//! These drive the session ledger directly with synthetic device keys; the
//! relay entry is covered by `aegis-server/tests/secure_device_quota.rs`.
use super::tests::fixture;
use super::*;

fn server(limits: AdmissionLimits) -> Server {
    let mut f = fixture();
    f.server.admission = limits;
    Server::load(&f.server).unwrap()
}

fn device(id: u8) -> AuthorizationLease {
    AuthorizationLease::static_allowlist([id; 32])
}

fn peer(host: u8) -> Option<IpAddr> {
    Some(IpAddr::from([192, 0, 2, host]))
}

/// (total, device counts) as currently charged.
fn charged(server: &Server) -> (usize, HashMap<DeviceKey, usize>) {
    let ledger = server.sessions.ledger.lock().unwrap();
    (ledger.total, ledger.devices.clone())
}

fn fill(
    server: &Server,
    peer: Option<IpAddr>,
    lease: &AuthorizationLease,
    held: &mut Vec<SessionPermit>,
) -> usize {
    let mut admitted = 0;
    while let Ok(permit) = server.try_acquire_session(peer, lease) {
        held.push(permit);
        admitted += 1;
    }
    admitted
}

fn assert_capacity(error: io::Error, device_quota: bool) {
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    assert!(AuthenticationFailure::from_io(&error).is_none());
    assert_eq!(
        error.to_string().contains("device session quota"),
        device_quota,
        "{error}"
    );
}

#[test]
fn device_quota_spans_peer_identities_and_is_a_capacity_refusal() {
    let server = server(AdmissionLimits {
        max_sessions: 64,
        max_sessions_per_peer: 8,
        max_sessions_per_device: Some(10),
        reserved_sessions: Some(0),
        ..Default::default()
    });
    let (a, b) = (device(0xa), device(0xb));
    let mut held = Vec::new();
    assert_eq!(fill(&server, peer(1), &a, &mut held), 8, "peer bound first");
    assert_eq!(fill(&server, peer(2), &a, &mut held), 2, "device bound");
    let refused = server.try_acquire_session(peer(3), &a).err().unwrap();
    assert_capacity(refused, true);
    // Another device on that fresh identity is unaffected.
    assert_eq!(fill(&server, peer(3), &b, &mut held), 8);
    let (total, devices) = charged(&server);
    assert_eq!(total, 18);
    assert_eq!(devices[&[0xa; 32]], 10);
    assert_eq!(devices[&[0xb; 32]], 8);
    // Releasing one of A's sessions returns exactly one device slot.
    drop(held.remove(0));
    held.push(server.try_acquire_session(peer(4), &a).unwrap());
    assert_capacity(server.try_acquire_session(peer(4), &a).err().unwrap(), true);
}

/// With R = 8 and a floor of 2, any three other devices, in either order of
/// attack, leave the victim its floor. Refusals never move an existing slot.
#[test]
fn reserve_keeps_the_floor_against_three_colluders_in_either_order() {
    let limits = AdmissionLimits {
        max_sessions: 32,
        max_sessions_per_peer: 32,
        max_sessions_per_device: Some(16),
        reserved_sessions: Some(8),
        reserved_sessions_per_device: Some(2),
        ..Default::default()
    };
    for floors_first in [false, true] {
        let server = server(limits.clone());
        let colluders: Vec<_> = (1..=3).map(device).collect();
        let mut held = Vec::new();
        if floors_first {
            for (index, lease) in colluders.iter().enumerate() {
                for _ in 0..2 {
                    held.push(
                        server
                            .try_acquire_session(peer(index as u8), lease)
                            .unwrap(),
                    );
                }
            }
        }
        for (index, lease) in colluders.iter().enumerate() {
            fill(&server, peer(index as u8), lease, &mut held);
        }
        let (total, before) = charged(&server);
        // Beyond their floors (2 each) the colluders stay out of the reserve.
        assert!(total <= 32 - 8 + 3 * 2, "colluders entered the reserve");
        let victim = device(0x99);
        let mut victim_held = Vec::new();
        for _ in 0..2 {
            victim_held.push(server.try_acquire_session(peer(9), &victim).unwrap());
        }
        // Every colluder retry is refused and nothing is displaced.
        for (index, lease) in colluders.iter().enumerate() {
            assert!(server
                .try_acquire_session(peer(index as u8), lease)
                .is_err());
        }
        let (total, after) = charged(&server);
        assert!(total <= 32);
        assert_eq!(after[&[0x99; 32]], 2);
        for id in 1..=3u8 {
            assert_eq!(after[&[id; 32]], before[&[id; 32]], "colluder {id}");
        }
    }
}

/// The reserve is finite: enough devices exhaust it, and then the next device
/// is refused rather than any established session being displaced. The exact
/// counts pin the admission rule (quota 16, heavy region 24, floor 2).
#[test]
fn exhausted_reserve_refuses_without_displacing_established_sessions() {
    let server = server(AdmissionLimits {
        max_sessions: 32,
        max_sessions_per_peer: 32,
        max_sessions_per_device: Some(16),
        reserved_sessions: Some(8),
        reserved_sessions_per_device: Some(2),
        ..Default::default()
    });
    let mut held = Vec::new();
    let admitted: Vec<_> = (1..=7u8)
        .map(|id| fill(&server, peer(id), &device(id), &mut held))
        .collect();
    assert_eq!(admitted, [16, 8, 2, 2, 2, 2, 0]);
    let (total, before) = charged(&server);
    assert_eq!(total, 32);
    let refused = server.try_acquire_session(peer(9), &device(0x99));
    assert_capacity(refused.err().unwrap(), false);
    assert_eq!(charged(&server), (32, before), "refusal moved a slot");
    // One release reopens exactly one slot, and only below a floor.
    drop(held.pop());
    let heavy = server.try_acquire_session(peer(2), &device(2));
    assert_capacity(heavy.err().unwrap(), false);
    assert!(server.try_acquire_session(peer(9), &device(0x99)).is_ok());
}

#[test]
fn session_permits_return_every_count_and_refusals_charge_nothing() {
    let server = server(AdmissionLimits {
        max_sessions: 8,
        max_sessions_per_peer: 3,
        max_sessions_per_device: Some(3),
        reserved_sessions: Some(2),
        reserved_sessions_per_device: Some(1),
        ..Default::default()
    });
    let snapshot = |server: &Server| {
        let ledger = server.sessions.ledger.lock().unwrap();
        (ledger.total, ledger.peers.clone(), ledger.devices.clone())
    };
    let mut held = Vec::new();
    for (host, id) in [
        (Some(1), 1),
        (Some(1), 2),
        (Some(1), 3),
        (Some(2), 1),
        (None, 1),
    ] {
        held.push(
            server
                .try_acquire_session(host.and_then(peer), &device(id))
                .unwrap(),
        );
    }
    held.push(server.try_acquire_session(None, &device(4)).unwrap());
    let full_heavy = snapshot(&server);
    assert_eq!(full_heavy.0, 6, "heavy region is full");
    // Peer bound, device bound and reserve refusals charge nothing.
    let refusals = [
        (peer(1), device(5), false),
        (peer(3), device(1), true),
        (peer(3), device(2), false),
    ];
    for (peer, lease, device_quota) in &refusals {
        let error = server.try_acquire_session(*peer, lease).err().unwrap();
        assert_capacity(error, *device_quota);
        assert_eq!(snapshot(&server), full_heavy);
    }
    // Devices below their floor take the reserve, then the global bound holds.
    held.push(server.try_acquire_session(peer(3), &device(5)).unwrap());
    held.push(server.try_acquire_session(peer(3), &device(6)).unwrap());
    let full = snapshot(&server);
    assert_eq!(full.0, 8);
    assert_capacity(
        server
            .try_acquire_session(peer(4), &device(7))
            .err()
            .unwrap(),
        false,
    );
    assert_eq!(snapshot(&server), full);
    // Drop in an interleaved order; the ledger must end empty.
    while !held.is_empty() {
        let index = held.len() / 2;
        drop(held.remove(index));
    }
    let (total, peers, devices) = snapshot(&server);
    assert_eq!(total, 0);
    assert!(peers.is_empty() && devices.is_empty());
    assert_eq!(server.established_sessions(), 0);
}

#[tokio::test]
async fn accepted_lease_charges_the_verified_leaf_certificate() {
    let f = fixture();
    let client = Client::load(&f.client).unwrap();
    let server = Server::load(&f.server).unwrap();
    let (client_io, server_io) = tokio::io::duplex(8192);
    let (connected, accepted) = tokio::join!(
        client.connect(client_io),
        server.accept_with_lease(server_io)
    );
    connected.unwrap();
    let (_stream, lease) = accepted.unwrap();
    let mut expected = [0u8; 32];
    hex::decode_to_slice(&f.server.allowed_client_sha256[0], &mut expected).unwrap();
    assert_eq!(lease.device(), expected);
    let permit = server.try_acquire_session(None, &lease).unwrap();
    assert_eq!(charged(&server).1[&expected], 1);
    drop(permit);
    assert_eq!(server.established_sessions(), 0);
}

#[test]
fn device_session_limits_resolve_defaults_and_refuse_invalid_values() {
    let quota = |limits: AdmissionLimits| limits.session_quota().unwrap();
    let defaults = SessionQuota {
        total: 1024,
        per_peer: 128,
        per_device: 128,
        reserved: 256,
        reserved_per_device: 8,
    };
    assert_eq!(quota(AdmissionLimits::default()), defaults);
    assert_eq!(quota(serde_json::from_str("{}").unwrap()), defaults);
    // Small existing configurations keep working with derived defaults.
    let small = |total, per_peer| AdmissionLimits {
        max_sessions: total,
        max_sessions_per_peer: per_peer,
        ..Default::default()
    };
    assert_eq!(
        quota(small(1, 1)),
        SessionQuota {
            total: 1,
            per_peer: 1,
            per_device: 1,
            reserved: 0,
            reserved_per_device: 1,
        }
    );
    assert_eq!(quota(small(4, 3)).reserved_per_device, 3);
    // A raised per-peer value (1024 of 4096) keeps a single device's capacity.
    let raised = quota(small(4096, 1024));
    assert_eq!((raised.per_device, raised.reserved), (1024, 1024));
    let explicit: AdmissionLimits = serde_json::from_str(
        r#"{"max_sessions_per_device":64,"reserved_sessions":100,"reserved_sessions_per_device":4}"#,
    )
    .unwrap();
    assert_eq!(
        quota(explicit),
        SessionQuota {
            total: 1024,
            per_peer: 128,
            per_device: 64,
            reserved: 100,
            reserved_per_device: 4,
        }
    );
    assert!(serde_json::from_str::<AdmissionLimits>(r#"{"max_sessions_per_devices":1}"#).is_err());
    let mut f = fixture();
    for limits in [
        AdmissionLimits {
            max_sessions_per_device: Some(0),
            ..Default::default()
        },
        AdmissionLimits {
            max_sessions_per_device: Some(1025),
            ..Default::default()
        },
        AdmissionLimits {
            reserved_sessions: Some(1024),
            ..Default::default()
        },
        AdmissionLimits {
            reserved_sessions_per_device: Some(0),
            ..Default::default()
        },
        AdmissionLimits {
            reserved_sessions_per_device: Some(129),
            ..Default::default()
        },
    ] {
        f.server.admission = limits;
        assert_eq!(
            Server::load(&f.server).err().unwrap().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}

/// One address that stands for many clients gets a group share of both
/// pools; a direct peer keeps its own quota and always finds room.
#[test]
fn a_group_address_holds_three_quarters_of_each_pool() {
    let server = server(AdmissionLimits {
        max_handshakes: 16,
        max_handshakes_per_peer: 2,
        max_sessions: 32,
        max_sessions_per_peer: 4,
        max_sessions_per_device: Some(1),
        reserved_sessions: Some(0),
        reserved_sessions_per_device: Some(1),
    });
    let group = peer(1).unwrap();
    let handshakes: Vec<_> =
        std::iter::from_fn(|| server.try_acquire_group_handshake(group).ok()).collect();
    assert_eq!(handshakes.len(), 12);
    let direct: Vec<_> =
        std::iter::from_fn(|| server.try_acquire_handshake(peer(2)).ok()).collect();
    assert_eq!(direct.len(), 2);

    let sessions: Vec<_> = (1..=32)
        .map_while(|id| server.try_acquire_group_session(group, &device(id)).ok())
        .collect();
    assert_eq!(sessions.len(), 24);
    // A device is still bounded on its own, whatever address it comes from.
    assert_capacity(
        server
            .try_acquire_session(peer(2), &device(1))
            .err()
            .unwrap(),
        true,
    );
    assert!(server.try_acquire_session(peer(2), &device(40)).is_ok());
    drop((handshakes, direct, sessions));
    assert_eq!(charged(&server).0, 0);
}

#[test]
fn a_group_share_is_never_below_one_peer_quota() {
    assert_eq!(group_share(128, 16), 96);
    assert_eq!(group_share(8, 8), 8);
    assert_eq!(group_share(1, 1), 1);
}

/// One subscriber owns a whole IPv6 /64, so its addresses share one quota.
#[test]
fn addresses_of_one_ipv6_prefix_share_one_quota_in_each_pool() {
    let server = server(AdmissionLimits {
        max_handshakes: 16,
        max_handshakes_per_peer: 2,
        max_sessions: 32,
        max_sessions_per_peer: 4,
        max_sessions_per_device: Some(1),
        reserved_sessions: Some(0),
        reserved_sessions_per_device: Some(1),
    });
    let near = |host: u16| Some(IpAddr::from([0x2001, 0xdb8, 0, 1, 0, 0, 0, host]));
    let far = Some(IpAddr::from([0x2001, 0xdb8, 0, 2, 0, 0, 0, 1]));
    let handshakes: Vec<_> = (1..=16)
        .filter_map(|host| server.try_acquire_handshake(near(host)).ok())
        .collect();
    assert_eq!(handshakes.len(), 2);
    assert!(server.try_acquire_handshake(far).is_ok());
    let sessions: Vec<_> = (1..=32)
        .filter_map(|id| {
            server
                .try_acquire_session(near(id.into()), &device(id))
                .ok()
        })
        .collect();
    assert_eq!(sessions.len(), 4);
    assert!(server.try_acquire_session(far, &device(40)).is_ok());
    // An IPv4-mapped address is that IPv4 address, not a member of one /64.
    let mapped = |host: u8| {
        Some(IpAddr::V6(
            std::net::Ipv4Addr::new(192, 0, 2, host).to_ipv6_mapped(),
        ))
    };
    let first = server.try_acquire_handshake(mapped(1)).unwrap();
    let second = server.try_acquire_handshake(peer(1)).unwrap();
    assert!(server.try_acquire_handshake(mapped(1)).is_err());
    assert!(server.try_acquire_handshake(mapped(2)).is_ok());
    drop((first, second, handshakes, sessions));
}
