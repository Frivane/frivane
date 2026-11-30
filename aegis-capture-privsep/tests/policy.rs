//! F20 admission: wrong UID, stale generation, extra descriptor, symlinked
//! socket and helper death are refused before a worker owns a capture handle.

use aegis_capture_privsep::policy::{
    admit_generation_file, admit_grant, admit_grant_socket, admit_grant_socket_setting,
    admit_helper_peer, admit_runtime_dir, admit_tun_identity, admit_worker_cgroup,
    admit_worker_identity, admit_worker_peer, decide_message, parse_generation, render_generation,
    GrantLedger, Liveness, NodeKind, NodeMeta, PeerCred, PolicyError, WorkerIdentity, IFF_NO_PI,
    IFF_TAP, IFF_TUN,
};
use aegis_capture_privsep::wire::{Grant, IfName, Message, OriginQuery, Refusal, Request};
use aegis_capture_privsep::GRANT_SOCKET;
use std::cell::Cell;
use std::ffi::OsStr;
use std::net::Ipv6Addr;
use std::path::PathBuf;
use std::rc::Rc;

fn worker() -> WorkerIdentity {
    WorkerIdentity { uid: 991, gid: 991 }
}

fn name() -> IfName {
    IfName::new("aegis-tun0").unwrap()
}

#[test]
fn wrong_uid_gid_or_root_peers_are_refused() {
    let ok = PeerCred {
        pid: 4242,
        uid: 991,
        gid: 991,
    };
    assert!(admit_worker_peer(&ok, &worker()).is_ok());
    for bad in [
        PeerCred { uid: 992, ..ok },
        PeerCred { gid: 992, ..ok },
        PeerCred {
            uid: 0,
            gid: 0,
            ..ok
        },
        PeerCred { pid: 1, ..ok },
        PeerCred { pid: 0, ..ok },
    ] {
        assert_eq!(
            admit_worker_peer(&bad, &worker()),
            Err(PolicyError::WorkerIdentity),
            "{bad:?}"
        );
    }
    assert_eq!(
        admit_worker_identity(&WorkerIdentity { uid: 0, gid: 991 }),
        Err(PolicyError::WorkerIdentity)
    );
    assert_eq!(
        admit_worker_identity(&WorkerIdentity { uid: 991, gid: 0 }),
        Err(PolicyError::WorkerIdentity)
    );
    assert!(admit_worker_peer(
        &PeerCred {
            pid: 42,
            uid: 0,
            gid: 0
        },
        &WorkerIdentity { uid: 0, gid: 0 }
    )
    .is_err());
    assert!(admit_helper_peer(&PeerCred {
        pid: 77,
        uid: 0,
        gid: 991
    })
    .is_ok());
    assert_eq!(
        admit_helper_peer(&PeerCred {
            pid: 77,
            uid: 991,
            gid: 991
        }),
        Err(PolicyError::HelperIdentity)
    );
    assert_eq!(
        admit_helper_peer(&PeerCred {
            pid: 1,
            uid: 0,
            gid: 0
        }),
        Err(PolicyError::HelperIdentity)
    );
}

#[test]
fn worker_cgroup_must_be_the_exact_client_service() {
    let unit = "aegis-client.service";
    assert!(admit_worker_cgroup("0::/system.slice/aegis-client.service\n", unit).is_ok());
    assert!(admit_worker_cgroup(
        "12:pids:/system.slice/aegis-client.service\n0::/system.slice/aegis-client.service\n",
        unit
    )
    .is_ok());
    let oversized = format!(
        "{}0::/system.slice/aegis-client.service\n",
        "1:x:/y\n".repeat(700)
    );
    for bad in [
        "0::/system.slice/aegis-client.service/extra\n",
        "0::/user.slice/aegis-client.service\n",
        "0::/system.slice/aegis-client-capture.service\n",
        "0::/system.slice/aegis-client.service.d\n",
        "",
        "0::/system.slice/aegis-client.service\n0::/system.slice/aegis-client.service\n",
        oversized.as_str(),
    ] {
        assert_eq!(
            admit_worker_cgroup(bad, unit),
            Err(PolicyError::WorkerCgroup),
            "{bad:?}"
        );
    }
}

#[test]
fn custody_requires_root_owner_worker_group_exact_modes_and_no_symlink() {
    let dir = NodeMeta {
        kind: NodeKind::Directory,
        uid: 0,
        gid: 991,
        mode: 0o40710,
        nlink: 2,
    };
    assert!(admit_runtime_dir(&dir, 991).is_ok());
    for bad in [
        NodeMeta { uid: 991, ..dir },
        NodeMeta { gid: 0, ..dir },
        NodeMeta {
            mode: 0o40750,
            ..dir
        },
        NodeMeta {
            mode: 0o40711,
            ..dir
        },
        NodeMeta {
            mode: 0o42710,
            ..dir
        },
        NodeMeta {
            kind: NodeKind::Symlink,
            ..dir
        },
    ] {
        assert_eq!(
            admit_runtime_dir(&bad, 991),
            Err(PolicyError::RuntimeDirectory),
            "{bad:?}"
        );
    }
    let socket = NodeMeta {
        kind: NodeKind::Socket,
        uid: 0,
        gid: 991,
        mode: 0o140660,
        nlink: 1,
    };
    assert!(admit_grant_socket(&socket, 991).is_ok());
    for bad in [
        NodeMeta {
            kind: NodeKind::Symlink,
            ..socket
        },
        NodeMeta {
            kind: NodeKind::Regular,
            ..socket
        },
        NodeMeta { uid: 991, ..socket },
        NodeMeta { gid: 992, ..socket },
        NodeMeta {
            mode: 0o140666,
            ..socket
        },
        NodeMeta { nlink: 2, ..socket },
    ] {
        assert_eq!(
            admit_grant_socket(&bad, 991),
            Err(PolicyError::GrantSocket),
            "{bad:?}"
        );
    }
    let generation = NodeMeta {
        kind: NodeKind::Regular,
        uid: 0,
        gid: 991,
        mode: 0o100640,
        nlink: 1,
    };
    assert!(admit_generation_file(&generation, 991).is_ok());
    for bad in [
        NodeMeta {
            kind: NodeKind::Symlink,
            ..generation
        },
        NodeMeta {
            mode: 0o100660,
            ..generation
        },
        NodeMeta {
            uid: 991,
            ..generation
        },
        NodeMeta {
            nlink: 2,
            ..generation
        },
    ] {
        assert_eq!(
            admit_generation_file(&bad, 991),
            Err(PolicyError::GenerationFile),
            "{bad:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn real_symlink_to_a_socket_is_refused_by_lstat_custody() {
    use std::os::unix::net::UnixListener;
    let base = std::env::temp_dir().join(format!(
        "aegis-f20-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&base).unwrap();
    let real = base.join("real.sock");
    let link = base.join("link.sock");
    let listener = UnixListener::bind(&real).unwrap();
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let linked = NodeMeta::from_metadata(&std::fs::symlink_metadata(&link).unwrap());
    let actual = NodeMeta::from_metadata(&std::fs::symlink_metadata(&real).unwrap());
    drop(listener);
    std::fs::remove_dir_all(&base).unwrap();
    assert_eq!(linked.kind, NodeKind::Symlink);
    assert_eq!(
        admit_grant_socket(&linked, linked.gid),
        Err(PolicyError::GrantSocket)
    );
    assert_eq!(actual.kind, NodeKind::Socket);
    if unsafe { libc::geteuid() } != 0 {
        // A socket owned by this unprivileged test user is never the helper's.
        assert_eq!(
            admit_grant_socket(&actual, actual.gid),
            Err(PolicyError::GrantSocket)
        );
    }
}

#[test]
fn generation_file_is_exact_nonzero_lowercase_hex() {
    assert_eq!(parse_generation(b"00000000000000ff\n"), Ok(255));
    assert_eq!(render_generation(255), "00000000000000ff\n");
    assert_eq!(
        parse_generation(render_generation(u64::MAX).as_bytes()),
        Ok(u64::MAX)
    );
    for bad in [
        &b"0000000000000000\n"[..],
        b"00000000000000FF\n",
        b"00000000000000ff",
        b"000000000000000ff\n",
        b"00000000000000fg\n",
        b"+0000000000000ff\n",
        b"",
    ] {
        assert_eq!(
            parse_generation(bad),
            Err(PolicyError::Generation),
            "{bad:?}"
        );
    }
}

#[test]
fn stale_generation_or_other_interface_is_refused_on_both_sides() {
    let request = Request {
        generation: 5,
        ifname: name(),
    };
    assert_eq!(
        decide_message(&request.encode(), false, 0, 5, &name()),
        Ok(Message::Request(request.clone()))
    );
    assert_eq!(
        decide_message(&request.encode(), false, 0, 6, &name()),
        Err(Refusal::Stale)
    );
    let other = Request {
        generation: 5,
        ifname: IfName::new("aegis-tun1").unwrap(),
    };
    assert_eq!(
        decide_message(&other.encode(), false, 0, 5, &name()),
        Err(Refusal::Malformed)
    );
    assert_eq!(
        decide_message(&request.encode(), false, 1, 5, &name()),
        Err(Refusal::Malformed)
    );
    assert_eq!(
        decide_message(&request.encode(), true, 0, 5, &name()),
        Err(Refusal::Malformed)
    );
    assert_eq!(
        decide_message(b"garbage", false, 0, 5, &name()),
        Err(Refusal::Malformed)
    );
    let query = OriginQuery {
        generation: 5,
        peer: "127.0.0.1:5000".parse().unwrap(),
    };
    assert_eq!(
        decide_message(&query.encode(), false, 0, 5, &name()),
        Ok(Message::Origin(query.clone()))
    );
    assert_eq!(
        decide_message(&query.encode(), false, 0, 4, &name()),
        Err(Refusal::Stale)
    );
    let grant = Grant {
        generation: 5,
        ifname: name(),
        ifindex: 9,
        pinned: vec![],
    };
    assert_eq!(admit_grant(&grant, 5, &name(), &[], 1), Ok(()));
    assert_eq!(
        admit_grant(&grant, 6, &name(), &[], 1),
        Err(PolicyError::StaleGeneration)
    );
    assert_eq!(
        admit_grant(
            &Grant {
                ifname: IfName::new("aegis-tun1").unwrap(),
                ..grant
            },
            5,
            &name(),
            &[],
            1
        ),
        Err(PolicyError::InterfaceMismatch)
    );
}

#[test]
fn exactly_one_descriptor_and_every_required_relay_pin() {
    let pin: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let other: Ipv6Addr = "2001:db8::2".parse().unwrap();
    let grant = Grant {
        generation: 3,
        ifname: name(),
        ifindex: 9,
        pinned: vec![pin],
    };
    for count in [0usize, 2, 3] {
        assert_eq!(
            admit_grant(&grant, 3, &name(), &[], count),
            Err(PolicyError::DescriptorCount),
            "{count}"
        );
    }
    assert_eq!(admit_grant(&grant, 3, &name(), &[pin], 1), Ok(()));
    assert_eq!(
        admit_grant(&grant, 3, &name(), &[pin, other], 1),
        Err(PolicyError::MissingPin)
    );
}

#[test]
fn tun_identity_requires_named_tun_without_packet_info() {
    let field = name().to_field();
    assert_eq!(
        admit_tun_identity(&field, IFF_TUN | IFF_NO_PI, &name()),
        Ok(())
    );
    for flags in [
        IFF_TAP | IFF_NO_PI,
        IFF_TUN,
        IFF_TUN | IFF_TAP | IFF_NO_PI,
        0,
    ] {
        assert_eq!(
            admit_tun_identity(&field, flags, &name()),
            Err(PolicyError::TunIdentity),
            "{flags:#x}"
        );
    }
    let other = IfName::new("aegis-tun1").unwrap().to_field();
    assert_eq!(
        admit_tun_identity(&other, IFF_TUN | IFF_NO_PI, &name()),
        Err(PolicyError::TunIdentity)
    );
    assert_eq!(
        admit_tun_identity(&field[..8], IFF_TUN | IFF_NO_PI, &name()),
        Err(PolicyError::TunIdentity)
    );
}

struct Fake(Rc<Cell<bool>>);

impl Liveness for Fake {
    fn alive(&self) -> bool {
        self.0.get()
    }
}

#[test]
fn one_live_grant_holder_at_a_time() {
    let mut ledger = GrantLedger::new();
    assert!(!ledger.holder_alive());
    let first = Rc::new(Cell::new(true));
    assert_eq!(ledger.admit(Fake(first.clone())), Ok(()));
    assert!(ledger.holder_alive());
    assert_eq!(
        ledger.admit(Fake(Rc::new(Cell::new(true)))),
        Err(Refusal::Busy)
    );
    first.set(false);
    assert!(!ledger.holder_alive());
    assert_eq!(ledger.admit(Fake(Rc::new(Cell::new(true)))), Ok(()));
}

#[test]
fn grant_socket_setting_is_only_the_fixed_runtime_path() {
    assert_eq!(admit_grant_socket_setting(None), Ok(None));
    assert_eq!(
        admit_grant_socket_setting(Some(OsStr::new(GRANT_SOCKET))),
        Ok(Some(PathBuf::from(GRANT_SOCKET)))
    );
    for bad in [
        "",
        "/tmp/tun.sock",
        "/run/aegis-client-capture/../x/tun.sock",
        "/run/aegis-client-capture/tun.sock/",
        "run/aegis-client-capture/tun.sock",
    ] {
        assert_eq!(
            admit_grant_socket_setting(Some(OsStr::new(bad))),
            Err(PolicyError::GrantSocket),
            "{bad:?}"
        );
    }
}
