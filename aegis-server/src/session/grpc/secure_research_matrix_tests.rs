//! Same profile inventory as the production-client refusal matrix.
use super::*;
use std::time::Duration;

#[path = "../../../../tests/research_profiles.rs"]
pub(super) mod inventory;

#[tokio::test]
async fn research_profiles_are_admitted_only_by_typed_relay_not_opaque_carriers() {
    // Dedicated owned Poisson control consumers are not relay shaping owners.
    // Unknown laboratory settings must refuse admission, never deserialize as
    // an ordinary unshaped/constant relay and silently bypass the experiment.
    for laboratory in ["poisson_channel", "poisson_insertion", "schedule_emission"] {
        let mut value = serde_json::to_value(shaping_profile()).unwrap();
        value[laboratory] = serde_json::json!({});
        let error = serde_json::from_value::<aegis_core::carrier_runtime::PrivacySettings>(value)
            .unwrap_err();
        assert!(
            error.to_string().contains("unknown field"),
            "{laboratory}: {error}"
        );
    }
    for (name, profile) in inventory::profiles() {
        profile.validate().unwrap();
        if profile.net_shaper.is_none()
            && profile.bit_traps.is_none()
            && profile.adaptive_channel.is_none()
            && profile.cover_stream.is_none()
            && profile.liu_channel.is_none()
        {
            assert!(profile.validate_opaque().is_ok(), "{name}");
        } else {
            let error = profile.validate_opaque().unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput, "{name}");
            assert!(
                error.to_string().contains("typed peer agreement"),
                "{name}: {error}"
            );
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn research_revocation_interrupts_unfinished_agreement_and_releases_permit() {
    use secure_channel::registry::{DeviceRecord, DeviceRegistry};
    for (name, profile) in inventory::profiles() {
        let mut f = fixture(true);
        let now = secure_channel::registry::unix_now().unwrap();
        let path = f._dir.path().join("matrix-device.json");
        let mut snapshot = DeviceRegistry::new(now, 900).unwrap();
        snapshot.devices.push(DeviceRecord {
            device_id: "matrix-device".into(),
            certificate_sha256: f.server_settings.allowed_client_sha256[0].clone(),
            not_after_unix_secs: now + 600,
            revoked: false,
        });
        secure_channel::registry::publish_snapshot(&path, &snapshot).unwrap();
        f.server_settings.allowed_client_sha256.clear();
        f.server_settings.device_registry = Some(path.clone());
        f.server_settings.handshake_timeout_ms = 10_000;
        f.server = Server::load(&f.server_settings).unwrap();
        let watcher = f.server.start_registry_watcher().unwrap();
        let limiter = RateLimiter::new(1, 300, true);
        let client = f.client.clone();
        let mut ctx = context(&f, &limiter, "192.0.2.10:443");
        ctx.transport.authenticated_shaping = Some(profile);
        let error = exchange(ctx, None, |carrier| async move {
            let mut inner = client.connect(carrier).await.unwrap();
            // TLS really authenticated. Revoke while production server awaits
            // agreement; no Open/target or worker can be admitted afterwards.
            crate::devices::revoke(&path, "matrix-device").unwrap();
            assert!(
                tokio::time::timeout(Duration::from_secs(3), inner.read_u8())
                    .await
                    .unwrap()
                    .is_err()
            );
        })
        .await
        .unwrap_err();
        let cleanup = watcher
            .stop_and_join_until(tokio::time::Instant::now() + Duration::from_secs(2))
            .await;
        cleanup.unwrap();
        assert!(
            matches!(
                error
                    .downcast_ref::<std::io::Error>()
                    .and_then(secure_channel::AuthenticationFailure::from_io),
                Some(secure_channel::AuthenticationFailure::DeviceNotAllowed)
            ),
            "{name}: {error:#}"
        );
        assert!(f.server.try_acquire().is_ok(), "{name}: leaked permit");
        assert!(
            !limiter.is_banned("192.0.2.10".parse().unwrap()).await,
            "{name}"
        );
    }
}

#[tokio::test]
async fn research_cover_terminal_records_never_dial_target_or_publish_plaintext() {
    for (name, profile) in inventory::profiles()
        .into_iter()
        .filter(|(_, p)| p.cover_stream.is_some())
    {
        for fault in [
            "invalid-token",
            "truncation",
            "unresolved-posterior",
            "allowance",
        ] {
            let mut profile = profile.clone();
            if fault == "allowance" {
                let cover = profile.cover_stream.as_mut().unwrap();
                cover.max_records = 2;
                if cover.epoch_stream.is_some() {
                    // Exhaust the entire new plan before Open is complete;
                    // unlike the legacy case, one boundary is now allowed.
                    cover.capacity = 9;
                }
            }
            if fault == "unresolved-posterior" {
                profile.cover_stream.as_mut().unwrap().horizon = 1;
            }
            let f = research_fixture(&profile);
            let limiter = RateLimiter::new(1, 300, true);
            let client = f.client.clone();
            let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = target.local_addr().unwrap().port();
            let mut ctx = context(&f, &limiter, "192.0.2.80:443");
            ctx.target_policy.profile = crate::config::TargetPolicyProfile::FullVpnEgress;
            ctx.target_policy.allow_local_network = true;
            ctx.transport.authenticated_shaping = Some(profile.clone());
            let result = exchange(ctx, None, |carrier| async move {
                let mut inner = client.connect(carrier).await.unwrap();
                if fault == "allowance" {
                    let mut stream = secure_channel::relay_shaping::client(
                        inner,
                        Some(&profile),
                        tokio::time::Instant::now() + Duration::from_secs(3),
                    )
                    .await
                    .unwrap();
                    // Neither two legacy 32-byte records nor four planned
                    // 8-byte records can carry Open. No dial or clean EOF.
                    let _ = secure_channel::write_open(
                        &mut stream,
                        &secure_channel::OpenRequest {
                            version: 1,
                            transport: secure_channel::Transport::Tcp,
                            host: "127.0.0.1".into(),
                            port,
                        },
                    )
                    .await;
                    assert!(stream.read_u8().await.is_err());
                } else {
                    // Honest complete typed agreement and fresh contribution,
                    // then a malicious authenticated peer's cover transcript.
                    let hello = serde_json::to_vec(&serde_json::json!({
                        "version": 1, "operation": "relay_shaping", "profile": profile,
                    }))
                    .unwrap();
                    inner.write_u16(hello.len() as u16).await.unwrap();
                    inner.write_all(&hello).await.unwrap();
                    inner.flush().await.unwrap();
                    let size = inner.read_u16().await.unwrap();
                    let mut ack = vec![0; usize::from(size)];
                    inner.read_exact(&mut ack).await.unwrap();
                    assert_eq!(
                        serde_json::from_slice::<serde_json::Value>(&ack).unwrap(),
                        serde_json::json!({
                            "version": 1, "operation": "relay_shaping_ack", "profile": profile,
                        })
                    );
                    let mut contribution = [0; 32];
                    rand::RngCore::try_fill_bytes(&mut rand::rngs::OsRng, &mut contribution)
                        .unwrap();
                    inner.write_all(&contribution).await.unwrap();
                    inner.flush().await.unwrap();
                    inner.read_exact(&mut contribution).await.unwrap();
                    let bytes = match fault {
                        "invalid-token" => {
                            vec![b'z'; profile.cover_stream.as_ref().unwrap().wire_bytes().unwrap()]
                        }
                        "truncation" => vec![b'A'],
                        "unresolved-posterior" => {
                            vec![b'A'; profile.cover_stream.as_ref().unwrap().wire_bytes().unwrap()]
                        }
                        _ => unreachable!(),
                    };
                    let _ = inner.write_all(&bytes).await;
                    let _ = inner.shutdown().await;
                    assert!(
                        inner.read_u8().await.is_err(),
                        "{name}/{fault}: unverified plaintext or clean EOF"
                    );
                }
            })
            .await;
            assert!(result.is_err(), "{name}/{fault}: terminal record accepted");
            assert!(
                tokio::time::timeout(Duration::from_millis(50), target.accept())
                    .await
                    .is_err(),
                "{name}/{fault}: target dial"
            );
            assert!(
                f.server.try_acquire().is_ok(),
                "{name}/{fault}: leaked permit"
            );
            assert!(
                !limiter.is_banned("192.0.2.80".parse().unwrap()).await,
                "{name}/{fault}"
            );
        }
    }
}
