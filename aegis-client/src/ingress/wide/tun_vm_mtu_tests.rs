use super::*;

#[test]
fn vm_tun_mtu_reaches_the_userspace_stack() {
    let phy = PeekTunPhy {
        fd: -1, // capabilities never accesses a descriptor
        mtu: aegis_vm_detect::VM_MTU,
        inject: VecDeque::new(),
    };
    assert_eq!(phy.capabilities().max_transmission_unit, 1280);
}
