//! Worker-side completion of one owner reply, independent of the kernel.
//!
//! The order is fixed: payload framing, refusal, descriptor count,
//! generation, interface and required relay pins, owner liveness, descriptor
//! verification and owner liveness again. Any failure drops (closes) every
//! received descriptor.

use crate::fdpass::Received;
use crate::policy::{admit_grant, PolicyError};
use crate::wire::{Grant, IfName, Reply};
use std::net::{Ipv6Addr, SocketAddrV4};
use std::os::fd::OwnedFd;

pub fn finish_grant(
    received: Received,
    generation: u64,
    ifname: &IfName,
    required: &[Ipv6Addr],
    helper_alive: impl Fn() -> bool,
    verify: impl FnOnce(&OwnedFd, &Grant) -> Result<(), PolicyError>,
) -> Result<(OwnedFd, Grant), PolicyError> {
    let Received {
        payload,
        mut descriptors,
        truncated,
    } = received;
    if truncated {
        return Err(PolicyError::Malformed);
    }
    let grant = match Reply::decode(&payload).map_err(|_| PolicyError::Malformed)? {
        Reply::Grant(grant) => grant,
        Reply::Refused(_) if !descriptors.is_empty() => return Err(PolicyError::DescriptorCount),
        Reply::Refused(refusal) => return Err(PolicyError::Refused(refusal)),
        Reply::Origin(_) => return Err(PolicyError::Malformed),
    };
    admit_grant(&grant, generation, ifname, required, descriptors.len())?;
    if !helper_alive() {
        return Err(PolicyError::HelperExited);
    }
    let descriptor = descriptors.pop().ok_or(PolicyError::DescriptorCount)?;
    verify(&descriptor, &grant)?;
    if !helper_alive() {
        return Err(PolicyError::HelperExited);
    }
    Ok((descriptor, grant))
}

pub fn finish_origin(
    received: Received,
    helper_alive: impl Fn() -> bool,
) -> Result<Option<SocketAddrV4>, PolicyError> {
    if received.truncated {
        return Err(PolicyError::Malformed);
    }
    let reply = Reply::decode(&received.payload).map_err(|_| PolicyError::Malformed)?;
    if !received.descriptors.is_empty() {
        return Err(PolicyError::DescriptorCount);
    }
    match reply {
        Reply::Origin(found) if helper_alive() => Ok(found),
        Reply::Origin(_) => Err(PolicyError::HelperExited),
        Reply::Refused(refusal) => Err(PolicyError::Refused(refusal)),
        Reply::Grant(_) => Err(PolicyError::Malformed),
    }
}
