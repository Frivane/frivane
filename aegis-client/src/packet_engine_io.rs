//! The exact existing shared engine packet contract and statistics.
//! Implementations must obey their separately admitted OS/identity lifetime.
use std::{io, time::Duration};

pub trait PacketIo {
    fn receive(&mut self) -> io::Result<Option<Vec<u8>>>;
    fn send(&mut self, packet: &[u8]) -> io::Result<()>;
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
