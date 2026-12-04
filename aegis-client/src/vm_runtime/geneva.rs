//! Guest path limits apply after the signed recipe and before any batch emits.
//! An incompatible recipe fails closed; it is never rewritten or bypassed.
use aegis_core::relay_geneva::stream::RelayPathPolicy;
use aegis_vm_detect::Assessment;
use std::{io, sync::Arc};

pub fn policy_for(vm: &Assessment) -> Option<Arc<dyn RelayPathPolicy>> {
    vm.hypervisor
        .is_some()
        .then(|| Arc::new(GuestPath) as Arc<dyn RelayPathPolicy>)
}

struct GuestPath;
impl RelayPathPolicy for GuestPath {
    fn prepare_socket(&self, socket: &tokio::net::TcpSocket) -> io::Result<()> {
        super::tcp::configure(socket, true)
    }

    fn validate_batch(&self, frames: &[Vec<u8>], outbound: bool) -> io::Result<()> {
        validate(frames, outbound)
    }
}

fn validate(frames: &[Vec<u8>], outbound: bool) -> io::Result<()> {
    if frames.iter().all(|frame| valid(frame, outbound)) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "selected Geneva recipe exceeds guest path limits",
        ))
    }
}

fn valid(frame: &[u8], outbound: bool) -> bool {
    if frame.len() < 34 || frame.len() - 14 > aegis_vm_detect::VM_MTU {
        return false;
    }
    let ihl = usize::from(frame[14] & 15) * 4;
    if ihl < 20 || 14 + ihl > frame.len() {
        return false;
    }
    // Noninitial fragments have no TCP header; the existing tuple validator
    // already proved their custody. The complete generated batch is bounded.
    if u16::from_be_bytes([frame[20], frame[21]]) & 0x1fff != 0 {
        return true;
    }
    let Some(tcp) = frame.get(14 + ihl..) else {
        return false;
    };
    if tcp.len() < 20 {
        return false;
    }
    if !outbound || tcp[13] & 2 == 0 {
        return true;
    }
    let header = usize::from(tcp[12] >> 4) * 4;
    let Some(mut options) = tcp.get(20..header) else {
        return false;
    };
    while let Some(&kind) = options.first() {
        match kind {
            0 => break,
            1 => options = &options[1..],
            _ => {
                let Some(&length) = options.get(1) else {
                    return false;
                };
                let length = usize::from(length);
                if length < 2 || length > options.len() {
                    return false;
                }
                if kind == 2
                    && (length != 4
                        || u16::from_be_bytes([options[2], options[3]])
                            > super::tcp::GUEST_MSS as u16)
                {
                    return false;
                }
                options = &options[length..];
            }
        }
    }
    true
}

#[cfg(test)]
#[path = "geneva_tests.rs"]
mod tests;
