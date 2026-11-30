//! One public plan of authenticated epochs for an already agreed carrier.
//! The epoch count is part of the profile both peers compare before any target
//! dial. It is never increased because a queue is nonempty, and the caller's
//! deadline is not replaced between epochs.
use hkdf::Hkdf;
use sha2::Sha256;
use std::{
    io,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    task::{Context, Poll},
    time::Duration,
};
use zeroize::Zeroizing;

pub const VERSION: u8 = 2;
const MAX_EPOCHS: u32 = 32;

/// Explicit multi-epoch contract. Absence of this value keeps the single finite
/// epoch, including its wire bytes. Both peers must carry the same plan.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicEpochPlan {
    pub version: u8,
    pub epochs: u32,
}

pub(crate) fn admit_plan(
    plan: &PublicEpochPlan,
    horizon: Duration,
    io_timeout: Duration,
) -> io::Result<()> {
    if plan.version != VERSION || !(2..=MAX_EPOCHS).contains(&plan.epochs) {
        return Err(invalid());
    }
    let total = horizon.checked_mul(plan.epochs).ok_or_else(invalid)?;
    if total > Duration::from_secs(60) {
        return Err(invalid());
    }
    let _span = total.checked_add(io_timeout).ok_or_else(invalid)?;
    Ok(())
}

pub(crate) fn plan_span(
    horizon: Duration,
    epochs: u32,
    io_timeout: Duration,
) -> io::Result<Duration> {
    horizon
        .checked_mul(epochs)
        .and_then(|total| total.checked_add(io_timeout))
        .ok_or_else(invalid)
}

pub(crate) fn derive_seed(
    master: &[u8],
    descriptor: &[u8],
    epoch: u32,
) -> io::Result<Zeroizing<[u8; 32]>> {
    let derived = derive_bytes(master, descriptor, epoch, 32)?;
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&derived[..32]);
    Ok(seed)
}

pub(crate) fn derive_bytes(
    master: &[u8],
    descriptor: &[u8],
    epoch: u32,
    len: usize,
) -> io::Result<Zeroizing<Vec<u8>>> {
    let hk = Hkdf::<Sha256>::new(Some(descriptor), master);
    let mut out = Zeroizing::new(vec![0u8; len]);
    let mut info = b"aegis.epoch-stream.v2/epoch/".to_vec();
    info.extend_from_slice(&epoch.to_be_bytes());
    hk.expand(&info, out.as_mut()).map_err(|_| invalid())?;
    Ok(out)
}

pub(crate) fn peer_closed(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
    )
}

/// Wakes the application once the authenticated directional EOF is on the wire.
pub(crate) struct EofSignal {
    committed: AtomicBool,
    waker: std::sync::Mutex<Option<std::task::Waker>>,
}

impl EofSignal {
    pub(crate) fn arm() -> Arc<Self> {
        Arc::new(Self {
            committed: AtomicBool::new(false),
            waker: std::sync::Mutex::new(None),
        })
    }

    pub(crate) fn commit(&self) {
        self.committed.store(true, Ordering::Release);
        if let Some(waker) = self
            .waker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            waker.wake();
        }
    }

    pub(crate) fn poll(&self, cx: &mut Context<'_>) -> Poll<()> {
        if self.committed.load(Ordering::Acquire) {
            return Poll::Ready(());
        }
        *self
            .waker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(cx.waker().clone());
        if self.committed.load(Ordering::Acquire) {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid public epoch-stream plan",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traffic_privacy::{
        bittraps::{BitTrapsConfig, BitTrapsMaterial, BitTrapsSettings},
        netshaper::{NetShaperConfig, NetShaperMaterial, NetShaperProfile},
        privacy_budget::GaussianBudget,
        worker_owner::ShapingCleanupOwner,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use zeroize::Zeroizing;

    fn bit_plan(epochs: u32) -> BitTrapsConfig {
        BitTrapsConfig::try_from(BitTrapsSettings {
            slots: 2,
            cadence_ms: 10,
            io_timeout_ms: 10,
            queue_cap: 4096,
            service: vec![(32, 1)],
            epoch_stream: Some(PublicEpochPlan {
                version: VERSION,
                epochs,
            }),
        })
        .unwrap()
    }

    fn seed(byte: u8) -> BitTrapsMaterial {
        BitTrapsMaterial::from_preprovisioned(Zeroizing::new([byte; 32]))
    }

    #[test]
    fn legacy_settings_keep_the_single_epoch_descriptor() {
        let legacy = BitTrapsConfig::try_from(BitTrapsSettings {
            slots: 4,
            cadence_ms: 10,
            io_timeout_ms: 10,
            queue_cap: 64,
            service: vec![(16, 1)],
            epoch_stream: None,
        })
        .unwrap();
        let built = BitTrapsConfig::new(
            4,
            Duration::from_millis(10),
            Duration::from_millis(10),
            64,
            vec![(16, 1)],
        )
        .unwrap();
        assert_eq!(legacy.descriptor_sha256(), built.descriptor_sha256());
        assert_eq!(legacy.worst_wire_bytes(), built.worst_wire_bytes());
        let planned = bit_plan(2);
        assert_ne!(planned.descriptor_sha256(), built.descriptor_sha256());
        assert!(BitTrapsConfig::try_from(BitTrapsSettings {
            slots: 2,
            cadence_ms: 10,
            io_timeout_ms: 10,
            queue_cap: 64,
            service: vec![(32, 1)],
            epoch_stream: Some(PublicEpochPlan {
                version: 1,
                epochs: 2,
            }),
        })
        .is_err());
        assert!(BitTrapsConfig::try_from(BitTrapsSettings {
            slots: 2,
            cadence_ms: 10,
            io_timeout_ms: 10,
            queue_cap: 64,
            service: vec![(32, 1)],
            epoch_stream: Some(PublicEpochPlan {
                version: VERSION,
                epochs: 1,
            }),
        })
        .is_err());
    }

    #[test]
    fn epoch_material_is_fresh_per_epoch() {
        let profile = bit_plan(2);
        let master = [9u8; 32];
        let first = derive_seed(&master, &profile.descriptor_sha256(), 0).unwrap();
        let second = derive_seed(&master, &profile.descriptor_sha256(), 1).unwrap();
        assert_ne!(first.as_ref(), second.as_ref());
    }

    #[tokio::test(start_paused = true)]
    async fn request_fin_then_reply_crosses_epoch_boundary() {
        let profile = bit_plan(3);
        let (left, right) = tokio::io::duplex(4096);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let mut client = crate::traffic_privacy::bittraps::attach_authenticated(
            left,
            profile.clone(),
            seed(1),
            seed(2),
            deadline,
        )
        .unwrap();
        let mut target = crate::traffic_privacy::bittraps::attach_authenticated(
            right,
            profile,
            seed(2),
            seed(1),
            deadline,
        )
        .unwrap();
        let request = vec![7u8; 32];
        let reply = vec![9u8; 96];
        let started = tokio::time::Instant::now();
        let client_request = request.clone();
        let target_reply = reply.clone();
        let (client_got, target_got) = tokio::join!(
            async {
                client.write_all(&client_request).await.unwrap();
                client.shutdown().await.unwrap();
                let mut got = Vec::new();
                client.read_to_end(&mut got).await.unwrap();
                got
            },
            async {
                let mut got = Vec::new();
                target.read_to_end(&mut got).await.unwrap();
                target.write_all(&target_reply).await.unwrap();
                target.shutdown().await.unwrap();
                got
            }
        );
        assert_eq!(target_got, request);
        assert_eq!(client_got, reply);
        let (client_receipt, target_receipt) = tokio::join!(client.finish(), target.finish());
        let client_receipt = client_receipt.unwrap();
        let target_receipt = target_receipt.unwrap();
        let full_plan = 3 * 2 * (32 + 25);
        assert_eq!(client_receipt.wire_bytes, full_plan);
        assert_eq!(target_receipt.wire_bytes, full_plan);
        assert!(reply.len() > 2 * 32);
        let elapsed = tokio::time::Instant::now() - started;
        assert!(elapsed >= Duration::from_millis(60));
        assert!(elapsed < Duration::from_millis(80));
    }

    #[tokio::test(start_paused = true)]
    async fn long_stream_crosses_several_epochs() {
        let profile = bit_plan(3);
        let (left, right) = tokio::io::duplex(4096);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let mut client = crate::traffic_privacy::bittraps::attach_authenticated(
            left,
            profile.clone(),
            seed(3),
            seed(4),
            deadline,
        )
        .unwrap();
        let mut peer = crate::traffic_privacy::bittraps::attach_authenticated(
            right,
            profile,
            seed(4),
            seed(3),
            deadline,
        )
        .unwrap();
        let payload: Vec<u8> = (0..192).map(|n| n as u8).collect();
        let other: Vec<u8> = (0..192).map(|n| 255 - n as u8).collect();
        let payload_copy = payload.clone();
        let other_copy = other.clone();
        let (got_other, got_payload) = tokio::join!(
            async {
                client.write_all(&payload_copy).await.unwrap();
                client.shutdown().await.unwrap();
                let mut got = Vec::new();
                client.read_to_end(&mut got).await.unwrap();
                got
            },
            async {
                peer.write_all(&other_copy).await.unwrap();
                peer.shutdown().await.unwrap();
                let mut got = Vec::new();
                peer.read_to_end(&mut got).await.unwrap();
                got
            }
        );
        assert_eq!(got_payload, payload);
        assert_eq!(got_other, other);
        let (left_receipt, right_receipt) = tokio::join!(client.finish(), peer.finish());
        assert_eq!(left_receipt.unwrap().wire_bytes, 3 * 2 * (32 + 25));
        assert_eq!(right_receipt.unwrap().wire_bytes, 3 * 2 * (32 + 25));
    }

    #[tokio::test(start_paused = true)]
    async fn public_plan_does_not_grow_when_the_source_stays_open() {
        let profile = bit_plan(3);
        let (left, right) = tokio::io::duplex(4096);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let mut client = crate::traffic_privacy::bittraps::attach_authenticated(
            left,
            profile.clone(),
            seed(5),
            seed(6),
            deadline,
        )
        .unwrap();
        let mut peer = crate::traffic_privacy::bittraps::attach_authenticated(
            right,
            profile,
            seed(6),
            seed(5),
            deadline,
        )
        .unwrap();
        let started = tokio::time::Instant::now();
        let (client_end, peer_end) = tokio::join!(
            async {
                client.write_all(&[1u8; 192]).await.unwrap();
                let mut ignored = Vec::new();
                client.read_to_end(&mut ignored).await.unwrap_err().kind()
            },
            async {
                let mut got = Vec::new();
                peer.read_to_end(&mut got).await.unwrap_err().kind()
            }
        );
        assert_eq!(client_end, io::ErrorKind::UnexpectedEof);
        assert_eq!(peer_end, io::ErrorKind::UnexpectedEof);
        let elapsed = tokio::time::Instant::now() - started;
        assert!(elapsed >= Duration::from_millis(60));
        assert!(elapsed < Duration::from_millis(80));
    }

    fn net_plan(epochs: u32, rho_n: u128, rho_d: u128) -> NetShaperProfile {
        NetShaperProfile::try_from(NetShaperConfig {
            slots: 1,
            cadence_ms: 10,
            window_ms: 1000,
            io_timeout_ms: 10,
            queue_cap: 1,
            release_cap: 1,
            sigma_bytes: 1,
            rho_limit_n: rho_n.to_string(),
            rho_limit_d: rho_d.to_string(),
            privacy_budget: None,
            epoch_stream: Some(PublicEpochPlan {
                version: VERSION,
                epochs,
            }),
        })
        .unwrap()
    }

    fn net_material(byte: u8) -> NetShaperMaterial {
        NetShaperMaterial::from_preprovisioned(Zeroizing::new([byte; 32]), [byte; 8])
    }

    #[tokio::test]
    async fn narrow_privacy_scope_refuses_the_plan_without_a_shorter_fallback() {
        let profile = net_plan(2, 1, 1);
        let budget = GaussianBudget::new(1, 1).unwrap();
        let before = budget.receipt();
        let owner = ShapingCleanupOwner::with_privacy_budget(budget.clone());
        let (local, mut remote) = tokio::io::duplex(64);
        let error = crate::traffic_privacy::netshaper::attach_authenticated_owned(
            local,
            profile.clone(),
            net_material(1),
            net_material(2),
            tokio::time::Instant::now() + Duration::from_secs(2),
            Some(&owner),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(budget.receipt().reserved_releases, 0);
        assert_eq!(budget.receipt().scope_id, before.scope_id);
        let mut wire = Vec::new();
        remote.read_to_end(&mut wire).await.unwrap();
        assert!(wire.is_empty());
        assert!(budget.reserve(&profile, 2, 2).is_err());
        assert_eq!(budget.receipt().reserved_releases, 0);
    }

    #[tokio::test]
    async fn admitted_plan_reserves_every_public_epoch_and_direction() {
        let profile = net_plan(2, 4, 1);
        let budget = GaussianBudget::new(2, 1).unwrap();
        let owner = ShapingCleanupOwner::with_privacy_budget(budget.clone());
        let (local, _remote) = tokio::io::duplex(64);
        let stream = crate::traffic_privacy::netshaper::attach_authenticated_owned(
            local,
            profile.clone(),
            net_material(3),
            net_material(4),
            tokio::time::Instant::now() + Duration::from_secs(2),
            Some(&owner),
        )
        .unwrap();
        assert_eq!(budget.receipt().reserved_releases, 4);
        drop(stream);
        assert!(budget.reserve(&profile, 2, 2).is_err());
        assert_eq!(budget.receipt().reserved_releases, 4);
    }

    #[tokio::test(start_paused = true)]
    async fn netshaper_plan_keeps_one_fifo_across_epochs() {
        let profile = NetShaperProfile::try_from(NetShaperConfig {
            slots: 8,
            cadence_ms: 10,
            window_ms: 1000,
            io_timeout_ms: 10,
            queue_cap: 64,
            release_cap: 32,
            sigma_bytes: 1,
            rho_limit_n: "1000000".into(),
            rho_limit_d: "1".into(),
            privacy_budget: None,
            epoch_stream: Some(PublicEpochPlan {
                version: VERSION,
                epochs: 2,
            }),
        })
        .unwrap();
        let (left, right) = tokio::io::duplex(4096);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let mut client = crate::traffic_privacy::netshaper::attach_authenticated(
            left,
            profile.clone(),
            net_material(7),
            net_material(8),
            deadline,
        )
        .unwrap();
        let mut peer = crate::traffic_privacy::netshaper::attach_authenticated(
            right,
            profile,
            net_material(8),
            net_material(7),
            deadline,
        )
        .unwrap();
        let (client_got, peer_got) = tokio::join!(
            async {
                client.write_all(b"abc").await.unwrap();
                client.shutdown().await.unwrap();
                let mut got = Vec::new();
                client.read_to_end(&mut got).await.unwrap();
                got
            },
            async {
                let mut got = Vec::new();
                peer.read_to_end(&mut got).await.unwrap();
                peer.write_all(b"xyz").await.unwrap();
                peer.shutdown().await.unwrap();
                got
            }
        );
        assert_eq!(peer_got, b"abc");
        assert_eq!(client_got, b"xyz");
        let (client_receipt, peer_receipt) = tokio::join!(client.finish(), peer.finish());
        assert_eq!(client_receipt.unwrap().accounting.releases, 16);
        assert_eq!(peer_receipt.unwrap().accounting.releases, 16);
    }
}
