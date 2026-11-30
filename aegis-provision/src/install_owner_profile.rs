//! Profile material selection, moved without changing P0/fresh/reuse behavior.
use super::*;

pub(super) fn device_id(request: &InstallRequest) -> Result<String, ProvisionError> {
    let device_id = if request.device_id.is_empty() {
        profile::generate_device_id()?
    } else {
        request.device_id.clone()
    };
    Ok(device_id)
}

pub(super) fn prepare(
    request: &InstallRequest,
    advertise: Ipv4Addr,
    decision: &str,
    facts: Facts,
    preserved_profile: Option<package_guard::PreservedProfile>,
    ca_for_profile: Vec<u8>,
) -> Result<(Vec<u8>, String), ProvisionError> {
    let profile = if decision == "reuse" {
        Vec::new()
    } else if let Some(saved) = preserved_profile {
        if saved.ca != ca_for_profile {
            return Err(ProvisionError::new(
                ErrorCode::RemoteFailed,
                "CA changed after owner snapshot; explicit recovery required",
                request.lang,
            ));
        }
        saved.profile
    } else {
        profile::profile_bytes(
            request.product_mode,
            advertise,
            request.relay_port,
            request.enroll_port,
            request.port,
            resolve_offer(request.carriers, decision, &facts),
            request.lang,
        )?
    };
    let digest = if decision == "reuse" {
        String::new()
    } else {
        profile::profile_digest(&profile, &ca_for_profile)
    };
    Ok((profile, digest))
}
