//! Post-authentication record stream for one held provider channel.
//!
//! `InnerCarrier` stays the raw device TLS stream. A profile this build
//! actually owns is agreed after that TLS and before Open or PolicyAck:
//! the constant FIFO, cover, BIT-TRAPS, NetShaper, Poisson frame pacing, the
//! constant FIFO under an arrival envelope, an adaptive channel, or Liu.
//! Liu's class and kernel are already prepared. The default path keeps the
//! raw stream and spawns no worker. Drop destroys forwarding first;
//! `cancel_and_join_until` is a
//! separate step, and the session gate joins any worker still registered
//! before it reports drained.

use crate::carrier_io::InnerCarrier;
use aegis_core::carrier_runtime::{OwnedCarrier, PrivacySettings, ShapingCleanupOwner};
use aegis_core::secure_channel::relay_shaping::{self, LiuAdmission};
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Workers whose forwarding stream has been dropped and that `stop_async`
/// must join before the gate reports drained.
pub(crate) struct ShapingSet {
    owners: Mutex<Vec<Arc<ShapingCleanupOwner>>>,
}

impl ShapingSet {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            owners: Mutex::new(Vec::new()),
        })
    }

    fn track(&self, owner: Arc<ShapingCleanupOwner>) {
        self.owners
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push(owner);
    }

    pub(crate) async fn join_until(&self, cutoff: tokio::time::Instant) -> io::Result<()> {
        let owners = std::mem::take(
            &mut *self
                .owners
                .lock()
                .unwrap_or_else(|error| error.into_inner()),
        );
        for owner in owners {
            owner.cancel_and_join_until(cutoff).await?;
        }
        Ok(())
    }
}

/// True when `profile` is one finite schedule this extension implements:
/// the constant FIFO, cover, BIT-TRAPS, NetShaper, Poisson frame pacing, the
/// constant FIFO with an arrival envelope, an adaptive channel, or Liu.
/// Mixed owners stay refused. Frame pacing is not the Poisson codebook and
/// does not take a preparation-budget permit.
pub(crate) fn admitted_shaping(profile: &PrivacySettings) -> bool {
    profile.validate().is_ok() && single_schedule_owner(profile)
}

/// SFU follows the CLI opaque carrier. Typed research channels stay refused
/// before dial. Constant cadence, Poisson frame pacing and an arrival
/// envelope are attached after device TLS, with no typed peer hello.
/// Only the SFU media owner and the pool tests call it.
#[cfg_attr(
    not(all(target_os = "macos", feature = "sfu-media-vp8")),
    allow(dead_code)
)]
pub(crate) fn sfu_opaque_shaping(profile: &PrivacySettings) -> bool {
    profile.validate_opaque().is_ok()
}

fn single_schedule_owner(profile: &PrivacySettings) -> bool {
    [
        profile.cover_stream.is_some(),
        profile.bit_traps.is_some(),
        profile.net_shaper.is_some(),
        profile.poisson_pacing.is_some(),
        profile.arrival_envelope.is_some(),
        profile.adaptive_channel.is_some(),
        profile.liu_channel.is_some(),
    ]
    .into_iter()
    .filter(|enabled| *enabled)
    .count()
        <= 1
}

/// `true` when the relay asks for shaping this build will not own.
pub(crate) fn unsupported_shaping(relay: &aegis_core::RelaySettings) -> bool {
    relay
        .authenticated_shaping
        .as_ref()
        .is_some_and(|profile| !admitted_shaping(profile))
}

#[derive(Debug)]
struct ShapingRefused;

impl std::fmt::Display for ShapingRefused {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("prepared crypto refused")
    }
}

impl std::error::Error for ShapingRefused {}

pub(crate) fn shaping_refused() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, ShapingRefused)
}

// One per held channel, moved once into its copy or split; the raw TLS
// stream stays inline so the default, unshaped path takes no allocation.
#[allow(clippy::large_enum_variant)]
enum StreamIo {
    Raw(InnerCarrier),
    Shaped(OwnedCarrier),
}

/// The byte stream after device TLS. Fields drop in order: forwarding first,
/// then this stream's handle on the cleanup owner.
pub(crate) struct AuthorizedRecordStream {
    io: Option<StreamIo>,
    cleanup: Option<Arc<ShapingCleanupOwner>>,
}

impl AuthorizedRecordStream {
    #[cfg(feature = "enrolled-quic")]
    pub(crate) fn datagrams(io: OwnedCarrier) -> Self {
        Self {
            io: Some(StreamIo::Shaped(io)),
            cleanup: None,
        }
    }

    pub(crate) fn raw(inner: InnerCarrier) -> Self {
        Self {
            io: Some(StreamIo::Raw(inner)),
            cleanup: None,
        }
    }

    /// Opaque SFU schedule after device TLS and before Open. Typed channels
    /// are refused here as well, so a caller cannot write an unshaped Open.
    /// Only the SFU media owner uses it, so it is built with that owner.
    #[cfg(all(target_os = "macos", feature = "sfu-media-vp8"))]
    pub(crate) fn opaque(
        inner: InnerCarrier,
        profile: &PrivacySettings,
        shaping: &ShapingSet,
    ) -> io::Result<Self> {
        if !sfu_opaque_shaping(profile) {
            return Err(shaping_refused());
        }
        let owner = Arc::new(ShapingCleanupOwner::new());
        let shaped = aegis_core::carrier_runtime::shape_authenticated_owned(
            inner,
            Some(profile),
            Some(&owner),
        )
        .map_err(|_| shaping_refused())?;
        shaping.track(Arc::clone(&owner));
        Ok(Self {
            io: Some(StreamIo::Shaped(shaped)),
            cleanup: Some(owner),
        })
    }

    /// Agree `settings` on `inner`. A refusal is terminal: the caller must
    /// not write Open or PolicyAck on the raw stream and must not treat it
    /// as a carrier outage.
    pub(crate) async fn agree(
        inner: InnerCarrier,
        settings: &PrivacySettings,
        deadline: tokio::time::Instant,
        admission: Option<LiuAdmission>,
        shaping: Option<Arc<ShapingSet>>,
    ) -> io::Result<Self> {
        let owner = Arc::new(ShapingCleanupOwner::new());
        let shaped = relay_shaping::client_admitted_owned(
            inner,
            Some(settings),
            deadline,
            admission,
            Some(&owner),
        )
        .await
        .map_err(|_| shaping_refused())?;
        if let Some(set) = &shaping {
            set.track(Arc::clone(&owner));
        }
        Ok(Self {
            io: Some(StreamIo::Shaped(shaped)),
            cleanup: Some(owner),
        })
    }

    /// Clone of the cleanup owner, taken before the stream is moved into a
    /// copy or a split. Joining it after those halves drop is the join that
    /// follows destroyed forwarding.
    pub(crate) fn cleanup_handle(&self) -> Option<Arc<ShapingCleanupOwner>> {
        self.cleanup.as_ref().map(Arc::clone)
    }
}

/// Join `owner` after its forwarding stream has been dropped.
pub(crate) async fn join_cleanup(owner: Option<Arc<ShapingCleanupOwner>>) -> io::Result<()> {
    let Some(owner) = owner else {
        return Ok(());
    };
    let cutoff = tokio::time::Instant::now() + std::time::Duration::from_secs(1);
    owner.cancel_and_join_until(cutoff).await.map(|_| ())
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "prepared crypto refused")
}

impl AsyncRead for AuthorizedRecordStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut().io.as_mut() {
            Some(StreamIo::Raw(inner)) => Pin::new(inner).poll_read(cx, buf),
            Some(StreamIo::Shaped(inner)) => Pin::new(inner).poll_read(cx, buf),
            None => Poll::Ready(Err(closed())),
        }
    }
}

impl AsyncWrite for AuthorizedRecordStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut().io.as_mut() {
            Some(StreamIo::Raw(inner)) => Pin::new(inner).poll_write(cx, buf),
            Some(StreamIo::Shaped(inner)) => Pin::new(inner).poll_write(cx, buf),
            None => Poll::Ready(Err(closed())),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut().io.as_mut() {
            Some(StreamIo::Raw(inner)) => Pin::new(inner).poll_flush(cx),
            Some(StreamIo::Shaped(inner)) => Pin::new(inner).poll_flush(cx),
            None => Poll::Ready(Err(closed())),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut().io.as_mut() {
            Some(StreamIo::Raw(inner)) => Pin::new(inner).poll_shutdown(cx),
            Some(StreamIo::Shaped(inner)) => Pin::new(inner).poll_shutdown(cx),
            None => Poll::Ready(Ok(())),
        }
    }
}
