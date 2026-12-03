//! Guest adaptation uses only admitted carriers. No trust, firewall or replay
//! rule is relaxed and an offline NAT signature is never called a UDP failure.
use aegis_core::TunnelTransportFamily;
use aegis_vm_detect::Assessment;
use std::sync::OnceLock;

pub mod connectivity;
pub mod dns;
#[cfg(target_os = "linux")]
pub mod geneva;
pub mod lifecycle;
pub mod tcp;

pub fn assessment() -> &'static Assessment {
    static FACTS: OnceLock<Assessment> = OnceLock::new();
    FACTS.get_or_init(aegis_vm_detect::detect)
}

/// Put outer UDP last before applying the finite attempt budget. Preserve
/// admitted TCP order and its configured per-session rotation.
pub fn order_for(vm: &Assessment, families: &mut [TunnelTransportFamily]) {
    if vm.hypervisor.is_some() {
        families.sort_by_key(|family| *family == TunnelTransportFamily::MasqueDerived);
    }
}

/// Preserve ticket/index identity and the admitted order inside each group.
pub fn order_attempts_for<T>(
    vm: &Assessment,
    attempts: &mut [T],
    channel: impl Fn(&T) -> (Option<aegis_core::carrier_program::CarrierChannel>, bool),
) {
    use aegis_core::carrier_program::CarrierChannel::{MasqueQuic, SfuMedia};
    if vm.hypervisor.is_none() {
        return;
    }
    attempts.sort_by_key(|attempt| {
        let (channel, udp_family) = channel(attempt);
        udp_family || matches!(channel, Some(MasqueQuic | SfuMedia))
    });
}

pub fn notice() {
    if let Some(message) = assessment().notice() {
        eprintln!("{message}");
    }
}
