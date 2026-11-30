//! Linux in-process entropy negative control. A per-thread seccomp filter
//! returns EIO from getrandom *after* real device TLS authentication. No RNG
//! implementation, production hook, deterministic fallback or global env edit.
use super::*;

fn refuse_os_entropy() {
    // seccomp_data.nr is the first u32 on every supported Linux architecture.
    let filter = [
        libc::sock_filter {
            code: (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16,
            jt: 0,
            jf: 0,
            k: 0,
        },
        libc::sock_filter {
            code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
            jt: 0,
            jf: 1,
            k: libc::SYS_getrandom as u32,
        },
        libc::sock_filter {
            code: (libc::BPF_RET | libc::BPF_K) as u16,
            jt: 0,
            jf: 0,
            k: libc::SECCOMP_RET_ERRNO | libc::EIO as u32,
        },
        libc::sock_filter {
            code: (libc::BPF_RET | libc::BPF_K) as u16,
            jt: 0,
            jf: 0,
            k: libc::SECCOMP_RET_ALLOW,
        },
    ];
    let program = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_ptr().cast_mut(),
    };
    // SAFETY: prctl copies the valid BPF program synchronously. No TSYNC is
    // requested: the irreversible filter is confined to this disposable thread
    // and descendants, never the test harness or another concurrent test.
    unsafe {
        assert_eq!(
            libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0),
            0,
            "no_new_privs: {}",
            std::io::Error::last_os_error()
        );
        assert_eq!(
            libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &program),
            0,
            "entropy filter: {}",
            std::io::Error::last_os_error()
        );
    }
    assert!(
        rand::RngCore::try_fill_bytes(&mut rand::rngs::OsRng, &mut [0; 32]).is_err(),
        "INVALID: entropy negative control did not activate"
    );
}

#[test]
fn research_entropy_failure_after_device_tls_never_dials_target() {
    for (name, profile) in super::research_matrix::inventory::profiles() {
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let f = research_fixture(&profile);
                let limiter = RateLimiter::new(1, 300, true);
                let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let port = target.local_addr().unwrap().port();
                let ctx = context(&f, &limiter, "192.0.2.90:443");
                let policy = TargetPolicyConfig {
                    profile: crate::config::TargetPolicyProfile::FullVpnEgress,
                    allow_local_network: true,
                    blocked_addresses: Vec::new(),
                    ..ctx.target_policy
                };
                let origin = tokio::time::Instant::now();
                let deadline = origin + std::time::Duration::from_secs(3);
                let admission = match &profile.liu_channel {
                    Some(liu) => Some(
                        secure_channel::relay_shaping::prepare_liu_admission(
                            &profile,
                            liu.traffic_context("127.0.0.1", port, secure_channel::Transport::Tcp)
                                .unwrap(),
                            origin,
                            deadline,
                        )
                        .await
                        .unwrap(),
                    ),
                    None => None,
                };
                let (client_wire, server_wire) = tokio::io::duplex(65536);
                let authenticated = std::cell::Cell::new(false);
                let server = crate::session::secure::serve_carrier_with_mode(
                    server_wire,
                    f.server.clone(),
                    &policy,
                    &limiter,
                    None,
                    None,
                    || {
                        authenticated.set(true);
                        refuse_os_entropy();
                        Ok(())
                    },
                    crate::session::secure::PrivacyMode::Relay(Some(&profile), None),
                    None,
                    Default::default(),
                    None,
                );
                let client = async {
                    let tls = f.client.connect(client_wire).await.unwrap();
                    let mut stream = secure_channel::relay_shaping::client_admitted(
                        tls,
                        Some(&profile),
                        deadline,
                        admission,
                    )
                    .await?;
                    secure_channel::write_open(
                        &mut stream,
                        &secure_channel::OpenRequest {
                            version: 1,
                            transport: secure_channel::Transport::Tcp,
                            host: "127.0.0.1".into(),
                            port,
                        },
                    )
                    .await?;
                    // A pacing/constant/adaptive worker may fail only on its
                    // first record. No ACK/target admission may follow it.
                    stream.read_u8().await?;
                    Ok::<(), std::io::Error>(())
                };
                let (server, client) =
                    tokio::time::timeout(std::time::Duration::from_secs(5), async {
                        tokio::join!(server, client)
                    })
                    .await
                    .unwrap_or_else(|_| panic!("{name}: entropy refusal did not terminate"));
                assert!(
                    authenticated.get(),
                    "{name}: failed before actual device TLS"
                );
                let server = server.unwrap_err();
                let client = client.unwrap_err();
                assert!(
                    format!("{server:#} {client}").contains("entropy"),
                    "{name}: wrong refusal: {server:#}; {client}"
                );
                assert!(
                    tokio::time::timeout(std::time::Duration::from_millis(50), target.accept())
                        .await
                        .is_err(),
                    "{name}: target dial after entropy failure"
                );
                assert!(f.server.try_acquire().is_ok(), "{name}: leaked permit");
                assert!(!limiter.is_banned("192.0.2.90".parse().unwrap()).await);
            });
        })
        .join()
        .unwrap();
    }
}
