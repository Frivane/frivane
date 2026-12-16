//! The exact existing shared engine packet contract and statistics.
//! Implementations must obey their separately admitted OS/identity lifetime.
use std::{io, time::Duration};

pub trait PacketIo {
    fn receive(&mut self) -> io::Result<Option<Vec<u8>>>;
    fn send(&mut self, packet: &[u8]) -> io::Result<()>;

    /// How long the engine may wait between passes once the tunnel has been
    /// quiet for a while. `None` keeps the fixed 1 ms pass. Only a device
    /// whose `wait` returns as soon as a packet is readable may return
    /// `Some`: a quiet engine must not delay the next outgoing packet.
    fn idle_wait(&self) -> Option<Duration> {
        None
    }

    /// Wait until the device has a packet to read, one of `bridges` (the
    /// relay side of an open TCP flow) is readable, or `timeout` passes.
    fn wait(&mut self, timeout: Duration, _bridges: &[&std::net::TcpStream]) {
        std::thread::sleep(timeout);
    }

    /// Called once per idle engine iteration instead of a fixed sleep. A
    /// device with a readiness event returns as soon as a packet is queued;
    /// the default keeps the fixed sleep. Never called per packet.
    fn wait_readable(&mut self, timeout: Duration) -> io::Result<()> {
        std::thread::sleep(timeout);
        Ok(())
    }

    /// As `wait_readable`, and also ends when `also` (the relay bridges'
    /// event) is signalled; returns whether it was. The default ignores it.
    #[cfg(windows)]
    fn wait_readable_or(
        &mut self,
        timeout: Duration,
        _also: Option<windows_sys::Win32::Foundation::HANDLE>,
    ) -> io::Result<bool> {
        self.wait_readable(timeout).map(|()| false)
    }

    /// The pass now ending moved TCP bytes between a flow and its relay
    /// bridge. Called at most once per pass. The default does nothing, so
    /// the engine's passes and waits stay as they are; the Windows device
    /// counts it as work and skips the next wait.
    fn bridge_moved(&mut self) {}

    /// The pass now ending left a flow holding bytes that its relay bridge
    /// refused: only the relay making room moves them. Called at most once
    /// per pass. The default does nothing; the Windows device then keeps
    /// the bridges' event in its next wait.
    fn bridge_full(&mut self) {}
}
#[cfg(windows)]
impl PacketIo for aegis_core::windows_tunnel::aegis_tun::AegisTun {
    fn receive(&mut self) -> io::Result<Option<Vec<u8>>> {
        self.receive()
    }
    fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        self.send(packet)
    }
    fn wait_readable(&mut self, timeout: Duration) -> io::Result<()> {
        self.wait_readable(timeout)
    }
    fn wait_readable_or(
        &mut self,
        timeout: Duration,
        also: Option<windows_sys::Win32::Foundation::HANDLE>,
    ) -> io::Result<bool> {
        self.wait_readable_or(timeout, also)
    }
}
#[cfg(windows)]
impl PacketIo for aegis_core::windows_tunnel::device::TunDevice {
    fn receive(&mut self) -> io::Result<Option<Vec<u8>>> {
        self.receive()
    }
    fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        self.send(packet)
    }
    fn wait_readable(&mut self, timeout: Duration) -> io::Result<()> {
        self.wait_readable_or(timeout, None).map(drop)
    }
    fn wait_readable_or(
        &mut self,
        timeout: Duration,
        also: Option<windows_sys::Win32::Foundation::HANDLE>,
    ) -> io::Result<bool> {
        self.wait_readable_or(timeout, also)
    }
}
#[derive(Default, Debug, serde::Serialize)]
pub struct TunnelStats {
    pub tcp_flows_opened: u64,
    pub udp_sessions_opened: u64,
    pub tcp_egress_bytes: u64,
    pub udp_egress_bytes: u64,
    pub packets_received: u64,
    pub packets_sent: u64,
    pub packets_dropped: u64,
}
