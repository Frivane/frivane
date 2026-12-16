//! Per-second pace of the relay side of a tunnelled TCP flow and of the
//! carrier TCP sockets, for the opt-in Windows path record.
//!
//! x64-live-19 (x86_64): during an upload the packet engine left a flow
//! with bytes its relay bridge refused in about half of its passes, while
//! no read wake was late. The bridge is a loopback TCP pair; the relay task
//! reads it and writes into the carrier stream. These lines tell where that
//! side waits: for the bridge's data, for room in the carrier (flow control
//! or the carrier socket's send buffer), or inside the carrier write itself,
//! and show the carrier TCP's round trip, window and bytes in flight at that
//! moment. Nothing is measured or written without the record.
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const SECOND: Duration = Duration::from_secs(1);

/// One relayed flow's pace, shared by its bridge end and its carrier stream.
#[derive(Clone)]
pub(crate) struct FlowPace(Option<Arc<Mutex<Counts>>>);

struct Counts {
    flow: u64,
    since: Instant,
    /// Bytes read from the bridge (the app's upload).
    up: u64,
    /// Time the bridge read waited for data.
    bridge_wait: Duration,
    /// Time a carrier write waited for room.
    carrier_wait: Duration,
    /// Carrier writes that found no room.
    carrier_pending: u64,
    /// Time inside carrier write and flush calls.
    carrier_call: Duration,
    /// Bytes read from the carrier (the download).
    down: u64,
    /// Time a bridge write waited for room (the engine slow to take data).
    bridge_full: Duration,
}

impl FlowPace {
    /// A pace for the running flow, or an inert one without the record.
    pub(crate) fn new() -> Self {
        Self::with(crate::windows_path_events::recording())
    }

    fn with(enabled: bool) -> Self {
        Self(enabled.then(|| {
            Arc::new(Mutex::new(Counts {
                flow: crate::windows_path_events::current_flow(),
                since: Instant::now(),
                up: 0,
                bridge_wait: Duration::ZERO,
                carrier_wait: Duration::ZERO,
                carrier_pending: 0,
                carrier_call: Duration::ZERO,
                down: 0,
                bridge_full: Duration::ZERO,
            }))
        }))
    }

    /// The flow's end of its relay bridge.
    pub(crate) fn bridge<T>(&self, inner: T) -> Paced<T> {
        Paced::new(inner, self.clone(), Role::Bridge)
    }

    /// The flow's carrier stream.
    pub(crate) fn carrier<T>(&self, inner: T) -> Paced<T> {
        Paced::new(inner, self.clone(), Role::Carrier)
    }

    fn note(&self, change: impl FnOnce(&mut Counts)) {
        let Some(counts) = &self.0 else { return };
        let Ok(mut counts) = counts.lock() else {
            return;
        };
        change(&mut counts);
        if counts.since.elapsed() >= SECOND {
            if let Some(line) = counts.line() {
                crate::windows_path_events::note_global(format_args!("{line}"));
            }
            *counts = Counts {
                flow: counts.flow,
                since: Instant::now(),
                up: 0,
                bridge_wait: Duration::ZERO,
                carrier_wait: Duration::ZERO,
                carrier_pending: 0,
                carrier_call: Duration::ZERO,
                down: 0,
                bridge_full: Duration::ZERO,
            };
        }
    }
}

impl Counts {
    fn line(&self) -> Option<String> {
        (self.up + self.down > 0).then(|| {
            format!(
                "pace relay flow={} up={} bridge_wait_ms={} carrier_wait_ms={} carrier_pending={} carrier_call_ms={} down={} bridge_full_ms={}",
                self.flow,
                self.up,
                self.bridge_wait.as_millis(),
                self.carrier_wait.as_millis(),
                self.carrier_pending,
                self.carrier_call.as_millis(),
                self.down,
                self.bridge_full.as_millis()
            )
        })
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Role {
    Bridge,
    Carrier,
}

/// A stream whose reads and writes count into a [`FlowPace`].
pub(crate) struct Paced<T> {
    inner: T,
    pace: FlowPace,
    role: Role,
    /// When a read returned Pending.
    read_waiting: Option<Instant>,
    /// When a write returned Pending.
    write_waiting: Option<Instant>,
}

impl<T> Paced<T> {
    fn new(inner: T, pace: FlowPace, role: Role) -> Self {
        Self {
            inner,
            pace,
            role,
            read_waiting: None,
            write_waiting: None,
        }
    }

    fn enabled(&self) -> bool {
        self.pace.0.is_some()
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Paced<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.enabled() {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }
        let waited = this.read_waiting.take().map(|at| at.elapsed());
        let before = buf.filled().len();
        let result = Pin::new(&mut this.inner).poll_read(cx, buf);
        let read = (buf.filled().len() - before) as u64;
        if result.is_pending() {
            this.read_waiting = Some(Instant::now());
        }
        let role = this.role;
        this.pace.note(|counts| match role {
            Role::Bridge => {
                counts.up += read;
                counts.bridge_wait += waited.unwrap_or_default();
            }
            Role::Carrier => counts.down += read,
        });
        result
    }
}

impl<T: AsyncWrite + Unpin> Paced<T> {
    fn timed<R>(
        &mut self,
        call: impl FnOnce(Pin<&mut T>) -> Poll<io::Result<R>>,
    ) -> Poll<io::Result<R>> {
        if !self.enabled() {
            return call(Pin::new(&mut self.inner));
        }
        let waited = self.write_waiting.take().map(|at| at.elapsed());
        let started = Instant::now();
        let result = call(Pin::new(&mut self.inner));
        let spent = started.elapsed();
        let pending = result.is_pending();
        if pending {
            self.write_waiting = Some(Instant::now());
        }
        let role = self.role;
        self.pace.note(|counts| match role {
            Role::Carrier => {
                counts.carrier_wait += waited.unwrap_or_default();
                counts.carrier_call += spent;
                counts.carrier_pending += u64::from(pending);
            }
            Role::Bridge => counts.bridge_full += waited.unwrap_or_default(),
        });
        result
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Paced<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().timed(|inner| inner.poll_write(cx, buf))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().timed(|inner| inner.poll_flush(cx))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// The relay end of a bridge's socket buffers, once per process: a Windows
/// loopback pair keeps the system's defaults (x64-live-19 asks whether
/// x86_64 and ARM64 differ there).
pub(crate) fn note_bridge_buffers(socket: &tokio::net::TcpStream) {
    static ONCE: std::sync::Once = std::sync::Once::new();
    if !crate::windows_path_events::recording() {
        return;
    }
    ONCE.call_once(|| {
        let socket = socket2::SockRef::from(socket);
        crate::windows_path_events::note_global(format_args!(
            "bridge buffers sndbuf={} rcvbuf={} nodelay={}",
            show(socket.send_buffer_size()),
            show(socket.recv_buffer_size()),
            show(socket.tcp_nodelay())
        ));
    });
}

fn show<T: std::fmt::Display>(value: io::Result<T>) -> String {
    value.map_or_else(
        |error| format!("?{}", error.raw_os_error().unwrap_or(0)),
        |v| v.to_string(),
    )
}

#[cfg(windows)]
pub(crate) use carriers::{carrier_lines, register_carrier};

/// Live carrier TCP sockets and their kernel TCP state (SIO_TCP_INFO).
#[cfg(windows)]
mod carriers {
    use std::os::windows::io::RawSocket;
    use std::sync::Mutex;
    use windows_sys::Win32::Networking::WinSock::{TCP_INFO_v0, WSAIoctl, SIO_TCP_INFO};

    /// At most this many sockets are followed; the oldest goes first.
    const FOLLOWED: usize = 256;

    struct Carrier {
        socket: RawSocket,
        port: u16,
        connected_ms: u64,
        out: u64,
        input: u64,
    }

    static LIVE: Mutex<Vec<Carrier>> = Mutex::new(Vec::new());

    /// Follow a connected carrier socket while the record is on.
    pub(crate) fn register_carrier(socket: RawSocket, port: u16) {
        if !crate::windows_path_events::recording() {
            return;
        }
        let Some(info) = tcp_info(socket) else { return };
        if let Ok(mut live) = LIVE.lock() {
            if live.len() >= FOLLOWED {
                live.remove(0);
            }
            live.push(Carrier {
                socket,
                port,
                connected_ms: info.ConnectionTimeMs,
                out: info.BytesOut,
                input: info.BytesIn,
            });
        }
    }

    /// One line per carrier socket that moved bytes since the last call;
    /// sockets that closed (or whose handle now names another connection)
    /// are dropped.
    pub(crate) fn carrier_lines() {
        let Ok(mut live) = LIVE.lock() else { return };
        live.retain_mut(|carrier| {
            let Some(info) = tcp_info(carrier.socket) else {
                return false;
            };
            if info.ConnectionTimeMs < carrier.connected_ms
                || info.BytesOut < carrier.out
                || info.BytesIn < carrier.input
            {
                return false;
            }
            let out = info.BytesOut - carrier.out;
            let input = info.BytesIn - carrier.input;
            carrier.connected_ms = info.ConnectionTimeMs;
            carrier.out = info.BytesOut;
            carrier.input = info.BytesIn;
            if out + input > 0 {
                crate::windows_path_events::note_global(format_args!(
                    "pace carrier port={} rtt_us={} min_rtt_us={} inflight={} cwnd={} snd_wnd={} rcv_wnd={} rcv_buf={} out={} in={} retrans={} timeouts={}",
                    carrier.port,
                    info.RttUs,
                    info.MinRttUs,
                    info.BytesInFlight,
                    info.Cwnd,
                    info.SndWnd,
                    info.RcvWnd,
                    info.RcvBuf,
                    out,
                    input,
                    info.BytesRetrans,
                    info.TimeoutEpisodes
                ));
            }
            true
        });
    }

    fn tcp_info(socket: RawSocket) -> Option<TCP_INFO_v0> {
        let version: u32 = 0;
        let mut info = TCP_INFO_v0::default();
        let mut returned = 0u32;
        // SAFETY: a socket handle and correctly sized in/out buffers; an
        // invalid or closed handle makes the call fail, never write.
        let result = unsafe {
            WSAIoctl(
                socket as usize,
                SIO_TCP_INFO,
                (&version as *const u32).cast(),
                std::mem::size_of::<u32>() as u32,
                (&mut info as *mut TCP_INFO_v0).cast(),
                std::mem::size_of::<TCP_INFO_v0>() as u32,
                &mut returned,
                std::ptr::null_mut(),
                None,
            )
        };
        (result == 0 && returned as usize >= std::mem::size_of::<TCP_INFO_v0>()).then_some(info)
    }
}

#[cfg(test)]
#[path = "windows_relay_pace_tests.rs"]
mod tests;
