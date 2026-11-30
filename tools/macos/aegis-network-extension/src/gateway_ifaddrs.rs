//! B-06 macOS LAN gateway: the interface facts both gateway owners read
//! (`getifaddrs`), and the provider's own utun (`UTUN_OPT_IFNAME` on its
//! utun control socket, the method WireGuard's NE uses).
//!
//! Read-only: nothing here changes an interface.
use crate::gateway_pf::TunnelIdentity;
use crate::gateway_scope::utun_name;
use std::{
    ffi::CStr,
    io,
    mem::{size_of, zeroed},
    net::Ipv4Addr,
    sync::Mutex,
};

/// One interface as `getifaddrs` reports it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Iface {
    pub name: String,
    pub index: u32,
    pub flags: u32,
    pub mtu: u32,
    pub ipv4: Vec<(Ipv4Addr, u8)>,
}

impl Iface {
    pub fn up(&self) -> bool {
        self.flags & libc::IFF_UP as u32 != 0
    }
    pub fn point_to_point(&self) -> bool {
        self.flags & libc::IFF_POINTOPOINT as u32 != 0
    }
}

fn prefix_of(mask: u32) -> Option<u8> {
    let prefix = mask.leading_ones();
    (mask.checked_shl(prefix).unwrap_or(0) == 0).then_some(prefix as u8)
}

/// Every interface, its index, flags, MTU and IPv4 addresses.
pub fn interfaces() -> io::Result<Vec<Iface>> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut out: Vec<Iface> = Vec::new();
    let mut at = head;
    while !at.is_null() {
        let entry = unsafe { &*at };
        at = entry.ifa_next;
        if entry.ifa_name.is_null() {
            continue;
        }
        let name = unsafe { CStr::from_ptr(entry.ifa_name) }
            .to_string_lossy()
            .into_owned();
        let index = match out.iter().position(|i| i.name == name) {
            Some(index) => index,
            None => {
                out.push(Iface {
                    name: name.clone(),
                    flags: entry.ifa_flags,
                    ..Iface::default()
                });
                out.len() - 1
            }
        };
        let iface = &mut out[index];
        iface.flags = entry.ifa_flags;
        if entry.ifa_addr.is_null() {
            continue;
        }
        match i32::from(unsafe { (*entry.ifa_addr).sa_family }) {
            libc::AF_LINK => {
                let link = unsafe { &*(entry.ifa_addr as *const libc::sockaddr_dl) };
                iface.index = u32::from(link.sdl_index);
                if !entry.ifa_data.is_null() {
                    let data = unsafe { &*(entry.ifa_data as *const libc::if_data) };
                    iface.mtu = data.ifi_mtu;
                }
            }
            libc::AF_INET => {
                let address = unsafe { &*(entry.ifa_addr as *const libc::sockaddr_in) };
                let address = Ipv4Addr::from(u32::from_be(address.sin_addr.s_addr));
                let prefix = if entry.ifa_netmask.is_null() {
                    Some(32)
                } else {
                    let mask = unsafe { &*(entry.ifa_netmask as *const libc::sockaddr_in) };
                    prefix_of(u32::from_be(mask.sin_addr.s_addr))
                };
                if let Some(prefix) = prefix {
                    iface.ipv4.push((address, prefix));
                }
            }
            _ => {}
        }
    }
    unsafe { libc::freeifaddrs(head) };
    Ok(out)
}

/// The kernel control id of the utun control (`com.apple.net.utun_control`).
fn utun_control_id() -> Option<u32> {
    let fd = unsafe { libc::socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL) };
    if fd < 0 {
        return None;
    }
    let mut info: libc::ctl_info = unsafe { zeroed() };
    let name = b"com.apple.net.utun_control";
    for (slot, byte) in info.ctl_name.iter_mut().zip(name) {
        *slot = *byte as libc::c_char;
    }
    let status = unsafe { libc::ioctl(fd, libc::CTLIOCGINFO, &mut info) };
    unsafe { libc::close(fd) };
    (status == 0).then_some(info.ctl_id)
}

/// The utun name behind `fd`, when it is a utun control socket.
fn utun_of(fd: libc::c_int, control: u32) -> Option<String> {
    let mut address: libc::sockaddr_ctl = unsafe { zeroed() };
    let mut length = size_of::<libc::sockaddr_ctl>() as libc::socklen_t;
    let status = unsafe {
        libc::getpeername(
            fd,
            (&mut address as *mut libc::sockaddr_ctl).cast(),
            &mut length,
        )
    };
    if status != 0
        || i32::from(address.sc_family) != libc::AF_SYSTEM
        || i32::from(address.ss_sysaddr) != libc::AF_SYS_CONTROL
        || address.sc_id != control
    {
        return None;
    }
    let mut name = [0u8; libc::IFNAMSIZ];
    let mut length = name.len() as libc::socklen_t;
    let status = unsafe {
        libc::getsockopt(
            fd,
            libc::SYSPROTO_CONTROL,
            libc::UTUN_OPT_IFNAME,
            name.as_mut_ptr().cast(),
            &mut length,
        )
    };
    if status != 0 {
        return None;
    }
    let name = CStr::from_bytes_until_nul(&name).ok()?.to_str().ok()?;
    utun_name(name).then(|| name.to_owned())
}

/// The descriptor of this process's utun control socket, cached.
static UTUN_FD: Mutex<Option<libc::c_int>> = Mutex::new(None);

/// This process's own utun (the provider's), with its index and MTU, or
/// `None` when it has none. The descriptor found is re-checked before each
/// use; a closed or reused descriptor triggers a new scan.
pub fn own_utun() -> Option<TunnelIdentity> {
    let control = utun_control_id()?;
    let mut cached = UTUN_FD
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let name = cached.and_then(|fd| utun_of(fd, control)).or_else(|| {
        *cached = None;
        (0..1024).find_map(|fd| {
            let name = utun_of(fd, control)?;
            *cached = Some(fd);
            Some(name)
        })
    })?;
    drop(cached);
    let iface = interfaces().ok()?.into_iter().find(|i| i.name == name)?;
    let tunnel = TunnelIdentity {
        name,
        index: iface.index,
        mtu: u16::try_from(iface.mtu).ok()?,
    };
    tunnel.admitted().ok()?;
    Some(tunnel)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateway_ifaddrs_reads_loopback_and_prefixes() {
        assert_eq!(prefix_of(0xffff_ff00), Some(24));
        assert_eq!(prefix_of(0xffff_ffff), Some(32));
        assert_eq!(prefix_of(0), Some(0));
        assert_eq!(prefix_of(0xff00_ff00), None);
        let all = interfaces().unwrap();
        let lo0 = all.iter().find(|i| i.name == "lo0").expect("lo0");
        assert!(lo0.up());
        assert!(lo0.index > 0);
        assert!(lo0.mtu >= 1280);
        assert!(lo0.ipv4.contains(&(Ipv4Addr::LOCALHOST, 8)));
    }

    #[test]
    fn gateway_own_utun_is_none_without_a_utun_socket() {
        // A test process owns no utun control socket.
        assert_eq!(own_utun(), None);
        assert!(utun_control_id().is_some());
    }
}
