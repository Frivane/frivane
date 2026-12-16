//! The tunnel device a Windows kit brings: Wintun (default, loads with Secure
//! Boot on) or the kit's own aegis-tun driver (opt-in, Windows test mode).
//! Settings name the adapter; there is no fallback from one to the other.
use super::{aegis_tun::AegisTun, wintun::Wintun};
use crate::tunnel_policy::{TunnelAdapter, WindowsTunnelSettings};
use std::{io, path::Path, time::Duration};
use windows_sys::Win32::Foundation::HANDLE;

pub enum TunDevice {
    Wintun(Wintun),
    AegisTun(AegisTun),
}

impl TunDevice {
    /// Opens the adapter `tunnel` names. Wintun loads only the pinned
    /// `wintun.dll` in `exe_dir`, the directory of aegis-client.exe.
    pub fn open(tunnel: &WindowsTunnelSettings, exe_dir: &Path) -> io::Result<Self> {
        let adapter = tunnel
            .adapter()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        Ok(match adapter {
            TunnelAdapter::Wintun => Self::Wintun(Wintun::open(
                &exe_dir.join(crate::tunnel_policy::WINTUN_DRIVER),
                &tunnel.adapter_name,
            )?),
            TunnelAdapter::AegisTun => {
                Self::AegisTun(AegisTun::open(&tunnel.adapter_name, tunnel.mtu)?)
            }
        })
    }

    /// The name in receipts and status lines.
    pub fn backend(&self) -> &'static str {
        match self {
            Self::Wintun(_) => "wintun",
            Self::AegisTun(_) => "aegis_tun",
        }
    }

    pub fn luid(&self) -> u64 {
        match self {
            Self::Wintun(device) => device.luid,
            Self::AegisTun(device) => device.luid,
        }
    }

    pub fn receive(&mut self) -> io::Result<Option<Vec<u8>>> {
        match self {
            Self::Wintun(device) => device.receive(),
            Self::AegisTun(device) => device.receive(),
        }
    }

    pub fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        match self {
            Self::Wintun(device) => device.send(packet),
            Self::AegisTun(device) => device.send(packet),
        }
    }

    pub fn wait_readable_or(
        &mut self,
        timeout: Duration,
        also: Option<HANDLE>,
    ) -> io::Result<bool> {
        match self {
            Self::Wintun(device) => device.wait_readable_or(timeout, also),
            Self::AegisTun(device) => device.wait_readable_or(timeout, also),
        }
    }
}
