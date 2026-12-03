//! Guest TUN MTU integration shared with the privilege-separated owner's plan.
pub(super) fn configure(ifname: &str, privilege_separated: bool) -> Result<usize, String> {
    if !privilege_separated {
        let mtu = aegis_client::vm_runtime::assessment().tunnel_mtu;
        super::require_ip(&["link", "set", ifname, "mtu", &mtu.to_string()])?;
        return Ok(mtu);
    }
    let mtu: usize = std::fs::read_to_string(format!("/sys/class/net/{ifname}/mtu"))
        .map_err(|_| "BLOCKED_BY_CAPTURE_MTU: cannot read owner MTU")?
        .trim()
        .parse()
        .map_err(|_| "BLOCKED_BY_CAPTURE_MTU: invalid owner MTU")?;
    if !(aegis_vm_detect::VM_MTU..=aegis_vm_detect::DEFAULT_MTU).contains(&mtu) {
        return Err("BLOCKED_BY_CAPTURE_MTU: owner MTU outside supported range".into());
    }
    Ok(mtu)
}
