//! Observe real, authenticated QUIC dials to admitted relay tuples. No public
//! test service, DNS query or extra UDP payload is sent. Failures are scoped
//! to one peer, expire after 30s and never turn a trust failure into failover.
use serde::Serialize;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Serialize)]
pub struct Observation {
    pub peer: SocketAddr,
    pub path_mtu: Option<usize>,
    /// A timeout is not proof of universal UDP blocking.
    pub outer_udp: &'static str,
    #[serde(skip)]
    pub observed: Option<Instant>,
}

#[derive(Default)]
pub struct Observations(BTreeMap<SocketAddr, Observation>);

impl Observations {
    pub fn record(
        &mut self,
        peer: SocketAddr,
        mtu: Option<usize>,
        status: &'static str,
        now: Instant,
    ) {
        // Bounded even when a configuration rotates numeric relay addresses.
        if self.0.len() >= 128 && !self.0.contains_key(&peer) {
            if let Some(oldest) = self
                .0
                .values()
                .min_by_key(|row| row.observed)
                .map(|row| row.peer)
            {
                self.0.remove(&oldest);
            }
        }
        let row = self.0.entry(peer).or_insert(Observation {
            peer,
            path_mtu: None,
            outer_udp: "unknown",
            observed: None,
        });
        if mtu.is_some() {
            row.path_mtu = mtu;
        }
        if !status.starts_with("not_probed") {
            row.outer_udp = status;
            row.observed = Some(now);
        }
    }

    pub fn cooling_down(&self, peer: SocketAddr, now: Instant) -> bool {
        self.0.get(&peer).is_some_and(|row| {
            row.outer_udp == "handshake_timeout"
                && row.observed.is_some_and(|seen| {
                    now.saturating_duration_since(seen) < Duration::from_secs(30)
                })
        })
    }
}

fn state() -> &'static Mutex<Observations> {
    static STATE: OnceLock<Mutex<Observations>> = OnceLock::new();
    STATE.get_or_init(Mutex::default)
}

pub fn snapshot() -> Vec<Observation> {
    state()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .0
        .values()
        .cloned()
        .collect()
}

pub fn reset() {
    *state().lock().unwrap_or_else(|e| e.into_inner()) = Observations::default();
}

/// Read the kernel's current route PMTU on a connected socket. TCP remains
/// responsible for segmentation; the inner IPv6 MTU must stay >=1280.
#[cfg(target_os = "linux")]
pub fn path_mtu(fd: std::os::fd::RawFd, ipv6: bool) -> Option<usize> {
    let mut mtu: libc::c_int = 0;
    let mut len = std::mem::size_of_val(&mtu) as libc::socklen_t;
    let (level, option) = if ipv6 {
        (libc::IPPROTO_IPV6, libc::IPV6_MTU)
    } else {
        (libc::IPPROTO_IP, libc::IP_MTU)
    };
    // SAFETY: fd is borrowed, mtu and len are live initialized output buffers.
    let result = unsafe {
        libc::getsockopt(
            fd,
            level,
            option,
            (&mut mtu as *mut libc::c_int).cast(),
            &mut len,
        )
    };
    (result == 0 && len as usize == std::mem::size_of_val(&mtu) && mtu > 0).then_some(mtu as usize)
}

pub fn observe_tcp(stream: &tokio::net::TcpStream) {
    #[cfg(target_os = "linux")]
    if let Ok(peer) = stream.peer_addr() {
        use std::os::fd::AsRawFd;
        let mtu = path_mtu(stream.as_raw_fd(), peer.is_ipv6());
        if super::assessment().hypervisor.is_some() {
            tracing::debug!(event = "vm_guest_path_mtu", %peer, ?mtu, "guest relay kernel route MTU");
        }
        state().lock().unwrap_or_else(|e| e.into_inner()).record(
            peer,
            mtu,
            "not_probed_tcp_path",
            Instant::now(),
        );
    }
    #[cfg(not(target_os = "linux"))]
    let _ = stream;
}

/// A connect-only UDP socket obtains route facts without sending a datagram.
/// The peer must already have passed the caller's configured-relay admission.
pub fn prepare(peer: SocketAddr) -> anyhow::Result<()> {
    if super::assessment().hypervisor.is_none() {
        return Ok(());
    }
    if state()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .cooling_down(peer, Instant::now())
    {
        anyhow::bail!("VM UDP relay handshake cooling down; try an admitted TCP carrier");
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let bind = if peer.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        if let Ok(socket) = std::net::UdpSocket::bind(bind) {
            if socket.connect(peer).is_ok() {
                let mtu = path_mtu(socket.as_raw_fd(), peer.is_ipv6());
                state().lock().unwrap_or_else(|e| e.into_inner()).record(
                    peer,
                    mtu,
                    "not_probed",
                    Instant::now(),
                );
                if mtu.is_some_and(|mtu| mtu < 1280) {
                    anyhow::bail!("VM relay path MTU below 1280; use an admitted TCP carrier");
                }
            }
        }
    }
    Ok(())
}

pub fn record_handshake(peer: SocketAddr, status: &'static str) {
    if super::assessment().hypervisor.is_some() {
        tracing::info!(event = "vm_guest_udp_observation", %peer, outer_udp = status, "guest relay UDP observation");
    }
    state()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .record(peer, None, status, Instant::now());
}

pub async fn handshake(
    peer: SocketAddr,
    deadline: tokio::time::Instant,
    connecting: quinn::Connecting,
) -> anyhow::Result<quinn::Connection> {
    let outcome = tokio::time::timeout_at(deadline, connecting).await;
    let status = match &outcome {
        Ok(Ok(_)) => "authenticated_quic_handshake",
        Err(_) => "handshake_timeout",
        // Certificates, protocol failures and refusals do NOT prove UDP blocked.
        Ok(Err(_)) => "handshake_failed_udp_unknown",
    };
    record_handshake(peer, status);
    match outcome {
        Ok(result) => result.map_err(anyhow::Error::new),
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "QUIC handshake timed out before deadline",
        )
        .into()),
    }
}
