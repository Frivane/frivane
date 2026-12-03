//! Production planning uses the real guest adapter. Unit-test loopback relays
//! exercise their declared carrier/failover topology independently of whether
//! the build machine is a guest. Explicit guest ordering is covered by the
//! public VM adapter fixtures; there is no runtime switch or environment flag.
use aegis_core::{carrier_program::CarrierChannel, TunnelTransportFamily};

pub(crate) fn order_families(families: &mut [TunnelTransportFamily]) {
    #[cfg(not(test))]
    aegis_client::vm_runtime::order_for(aegis_client::vm_runtime::assessment(), families);
    #[cfg(test)]
    let _ = families;
}

pub(crate) fn order_attempts<T>(
    attempts: &mut [T],
    channel: impl Fn(&T) -> (Option<CarrierChannel>, bool),
) {
    #[cfg(not(test))]
    aegis_client::vm_runtime::order_attempts_for(
        aegis_client::vm_runtime::assessment(),
        attempts,
        channel,
    );
    #[cfg(test)]
    let _ = (attempts, channel);
}
