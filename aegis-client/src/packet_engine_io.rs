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
