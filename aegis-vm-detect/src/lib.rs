//! Offline Linux guest facts and conservative tunnel advice. No network probes,
//! configuration changes, credentials, or privileged operations.

use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Read;
use std::net::Ipv4Addr;
use std::path::Path;

pub const VM_MTU: usize = 1280;
pub const DEFAULT_MTU: usize = 1500;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Adapter {
    pub name: String,
    pub default_route: bool,
    pub driver: Option<String>,
    pub pci_vendor: Option<String>,
    pub pci_device: Option<String>,
    pub mtu: Option<usize>,
    pub ipv4: Vec<Ipv4Addr>,
    pub gateway: Option<Ipv4Addr>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Facts {
    pub systemd_vm: Option<String>,
    pub sys_vendor: Option<String>,
    pub product_name: Option<String>,
    /// Actual VMBus devices, useful on ARM guests without DMI. A loaded
    /// integration module alone is not evidence that the kernel is a guest.
    #[serde(default)]
    pub vmbus_devices: bool,
    #[serde(default)]
    pub device_tree_hypervisor: Option<String>,
    pub adapters: Vec<Adapter>,
    /// Observed loaded modules or installed tools; not a claim of guest health.
    pub guest_additions: Vec<String>,
    #[serde(default)]
    pub shared_filesystems: Vec<String>,
    pub unavailable: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Assessment {
    pub schema: String,
    pub hypervisor: Option<String>,
    pub facts: Facts,
    pub nat_risk: String,
    /// Offline evidence cannot establish the host's NAT or UDP reachability.
    pub double_nat: String,
    pub outer_udp: String,
    pub prefer_tcp: bool,
    pub tunnel_mtu: usize,
}

fn identify(value: &str) -> Option<&'static str> {
    let s = value.to_ascii_lowercase();
    if s.contains("virtualbox") || s == "oracle" || s.contains("innotek") {
        Some("VirtualBox")
    } else if s.contains("vmware") {
        Some("VMware")
    } else if s.contains("parallels") || s == "parallels software international inc." {
        Some("Parallels")
    } else if s.contains("utm") {
        Some("UTM")
    } else if s == "microsoft" || s.contains("hyper-v") {
        Some("Hyper-V")
    } else if s.contains("qemu") || s.contains("kvm") {
        Some("QEMU/KVM")
    } else {
        None
    }
}

pub fn assess(facts: Facts) -> Assessment {
    // A named DMI product (e.g. UTM) refines systemd's generic "qemu".
    // Microsoft physical hardware must never be classified from vendor alone.
    let dmi = facts
        .product_name
        .as_deref()
        .and_then(identify)
        .or_else(|| match facts.sys_vendor.as_deref() {
            Some(v) if v.to_ascii_lowercase().contains("microsoft") => facts
                .product_name
                .as_deref()
                .filter(|p| p.eq_ignore_ascii_case("Virtual Machine"))
                .map(|_| "Hyper-V"),
            Some(v) => identify(v),
            None => None,
        });
    let systemd = facts.systemd_vm.as_deref().filter(|s| {
        !matches!(
            s.trim(),
            "" | "none" | "unknown" | "docker" | "podman" | "lxc"
        )
    });
    let hypervisor = dmi
        .or_else(|| systemd.and_then(identify))
        .or(facts.vmbus_devices.then_some("Hyper-V"))
        .or(facts.device_tree_hypervisor.as_deref())
        .or(systemd.map(|_| "Virtual machine (unknown hypervisor)"))
        .map(str::to_string);
    let uplinks: Vec<_> = facts.adapters.iter().filter(|a| a.default_route).collect();
    let vbox_nat = hypervisor.as_deref() == Some("VirtualBox")
        && uplinks.iter().any(|a| {
            a.ipv4.iter().any(|ip| {
                let [a, b, c, d] = ip.octets();
                [a, b, c] == [10, 0, 2] && (3..255).contains(&d)
            })
        });
    let private_uplink = hypervisor.is_some()
        && uplinks
            .iter()
            .any(|a| a.ipv4.iter().any(Ipv4Addr::is_private));
    let uplink_mtu = uplinks.iter().filter_map(|a| a.mtu).min();
    let tunnel_mtu = if hypervisor.is_some() {
        VM_MTU
    } else {
        uplink_mtu.unwrap_or(DEFAULT_MTU).clamp(VM_MTU, DEFAULT_MTU)
    };
    Assessment {
        schema: "aegis_vm_assessment_v1".into(),
        prefer_tcp: hypervisor.is_some(),
        hypervisor,
        facts,
        nat_risk: if vbox_nat {
            "virtualbox_nat_signature"
        } else if private_uplink {
            "private_guest_uplink"
        } else {
            "unknown"
        }
        .into(),
        double_nat: "unverified_offline".into(),
        outer_udp: "unverified_offline".into(),
        tunnel_mtu,
    }
}

impl Assessment {
    pub fn scope_notice(&self) -> Option<String> {
        let vm = self.hypervisor.as_deref()?;
        Some(format!(
            "You are in a virtual machine ({vm}); full-wide protects only this VM's traffic, not the host PC. To protect the PC, install the client on the host operating system.\n\
             Вы в виртуальной машине {vm}; full-wide защищает только трафик этой ВМ, а не основного ПК; для ПК ставьте клиент на основную систему."
        ))
    }

    pub fn notice(&self) -> Option<String> {
        let mut text = self.scope_notice()?;
        text.push_str(&format!(
            "\nTunnel MTU / MTU туннеля: {}. Double NAT and UDP reachability are unverified offline. / Двойной NAT и доступность UDP офлайн не проверены.",
            self.tunnel_mtu
        ));
        if self.prefer_tcp {
            text.push_str("\nGuest network: try admitted TCP carriers (H2/WS) in configured order before outer UDP; application UDP uses an admitted TCP datagram carrier when available. / Сеть ВМ: сначала разрешённые TCP (H2/WS) в настроенном порядке, затем внешний UDP; для UDP приложений используется разрешённый перевозчик датаграмм поверх TCP, если он доступен.");
        }
        if self
            .facts
            .adapters
            .iter()
            .any(|a| a.default_route && a.mtu.is_some_and(|m| m < VM_MTU))
        {
            text.push_str("\nUplink MTU below 1280: IPv6 requires 1280; outer TCP must segment. / MTU внешнего интерфейса ниже 1280: IPv6 требует 1280; внешний TCP должен сегментировать пакеты.");
        }
        Some(text)
    }
}

fn read_small(path: &Path) -> Option<String> {
    let mut s = String::new();
    File::open(path)
        .ok()?
        .take(65537)
        .read_to_string(&mut s)
        .ok()?;
    (s.len() <= 65536).then(|| s.trim().to_string())
}

fn device_tree_hypervisor(root: &Path) -> Option<String> {
    let tree = ["sys/firmware/devicetree/base", "proc/device-tree"]
        .into_iter()
        .map(|path| root.join(path))
        .find(|path| path.is_dir())?;
    let compatible = read_small(&tree.join("compatible")).unwrap_or_default();
    let has = |value: &str| compatible.split('\0').any(|entry| entry == value);
    let fw_cfg = fs::read_dir(&tree).ok().is_some_and(|entries| {
        entries.take(256).flatten().any(|entry| {
            read_small(&entry.path().join("compatible"))
                .is_some_and(|value| value.split('\0').any(|entry| entry == "qemu,fw-cfg-mmio"))
        })
    });
    if fw_cfg || has("qemu,pseries") {
        Some("QEMU/KVM".into())
    } else if has("linux,dummy-virt") {
        // This binding is generic; do not claim a specific hypervisor from it.
        Some("Virtual machine (unknown hypervisor)".into())
    } else {
        None
    }
}

fn default_v4(text: &str) -> Vec<(String, Ipv4Addr)> {
    let mut routes = Vec::new();
    for row in text.lines().skip(1) {
        let p: Vec<_> = row.split_whitespace().collect();
        if p.len() < 8 || p[1] != "00000000" || p[7] != "00000000" {
            continue;
        }
        let (Ok(flags), Ok(gateway), Ok(metric)) = (
            u32::from_str_radix(p[3], 16),
            u32::from_str_radix(p[2], 16),
            p[6].parse::<u32>(),
        ) else {
            continue;
        };
        if flags & 1 != 0 && flags & 0x200 == 0 {
            routes.push((
                p[0].to_string(),
                Ipv4Addr::from(gateway.to_le_bytes()),
                metric,
            ));
        }
    }
    let min = routes.iter().map(|r| r.2).min();
    routes
        .into_iter()
        .filter(|r| Some(r.2) == min)
        .map(|(n, g, _)| (n, g))
        .collect()
}

/// Injectable filesystem and address facts for fixture tests. No commands run.
pub fn collect(root: &Path, systemd_vm: Option<String>, addresses: &[(String, Ipv4Addr)]) -> Facts {
    let mut facts = Facts {
        systemd_vm,
        ..Facts::default()
    };
    facts.sys_vendor = read_small(&root.join("sys/class/dmi/id/sys_vendor"));
    facts.product_name = read_small(&root.join("sys/class/dmi/id/product_name"));
    facts.device_tree_hypervisor = device_tree_hypervisor(root);
    facts.vmbus_devices = fs::read_dir(root.join("sys/bus/vmbus/devices"))
        .ok()
        .is_some_and(|entries| {
            entries.take(128).flatten().any(|entry| {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                name.len() == 36
                    && name.bytes().enumerate().all(|(i, b)| {
                        if [8, 13, 18, 23].contains(&i) {
                            b == b'-'
                        } else {
                            b.is_ascii_hexdigit()
                        }
                    })
            })
        });
    if facts.sys_vendor.is_none() && facts.product_name.is_none() {
        facts.unavailable.push("dmi".into());
    }
    let v4 = read_small(&root.join("proc/net/route"));
    let routes = default_v4(v4.as_deref().unwrap_or(""));
    let v6 = read_small(&root.join("proc/net/ipv6_route"));
    if v4.is_none() && v6.is_none() {
        facts.unavailable.push("default_routes".into());
    }
    let mut v6_uplinks = Vec::new();
    for line in v6.as_deref().unwrap_or("").lines() {
        let p: Vec<_> = line.split_whitespace().collect();
        if p.len() == 10
            && p[0] == "00000000000000000000000000000000"
            && p[1] == "00"
            && p[9] != "lo"
            && u32::from_str_radix(p[8], 16).is_ok_and(|f| f & 1 != 0 && f & 0x200 == 0)
        {
            v6_uplinks.push(p[9].to_string());
        }
    }
    if let Ok(entries) = fs::read_dir(root.join("sys/class/net")) {
        for entry in entries.take(128).flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name == "lo" {
                continue;
            }
            let p = entry.path();
            let gateway = routes.iter().find(|r| r.0 == name).map(|r| r.1);
            let driver = fs::read_link(p.join("device/driver"))
                .ok()
                .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string()));
            facts.adapters.push(Adapter {
                default_route: gateway.is_some() || v6_uplinks.contains(&name),
                driver,
                pci_vendor: read_small(&p.join("device/vendor")),
                pci_device: read_small(&p.join("device/device")),
                mtu: read_small(&p.join("mtu"))
                    .and_then(|s| s.parse().ok())
                    .filter(|m| *m > 0),
                ipv4: addresses
                    .iter()
                    .filter(|(n, _)| *n == name)
                    .map(|(_, a)| *a)
                    .collect(),
                name,
                gateway,
            });
        }
        facts.adapters.sort_by(|a, b| a.name.cmp(&b.name));
    } else {
        facts.unavailable.push("network_adapters".into());
    }
    for module in [
        "vboxguest",
        "vboxsf",
        "vmhgfs",
        "virtiofs",
        "9pnet_virtio",
        "vmw_balloon",
        "vmw_vmci",
        "virtio_balloon",
        "hv_vmbus",
        "hv_utils",
        "hv_netvsc",
        "hv_storvsc",
        "prl_tg",
        "prl_fs",
    ] {
        if root.join("sys/module").join(module).is_dir() {
            facts.guest_additions.push(format!("module:{module}"));
        }
    }
    for tool in [
        "usr/sbin/VBoxService",
        "usr/bin/VBoxService",
        "usr/bin/vmtoolsd",
        "usr/sbin/qemu-ga",
        "usr/bin/prltoolsd",
    ] {
        if root.join(tool).is_file() {
            facts.guest_additions.push(format!("installed:{tool}"));
        }
    }
    if let Some(mounts) = read_small(&root.join("proc/self/mountinfo")) {
        for row in mounts.lines() {
            let Some((_, filesystem)) = row.split_once(" - ") else {
                continue;
            };
            if let Some(
                kind @ ("vboxsf" | "vmhgfs" | "fuse.vmhgfs-fuse" | "prl_fs" | "virtiofs" | "9p"),
            ) = filesystem.split_whitespace().next()
            {
                if !facts.shared_filesystems.iter().any(|known| known == kind) {
                    facts.shared_filesystems.push(kind.into());
                }
            }
        }
        facts.shared_filesystems.sort();
    }
    facts
}

#[cfg(target_os = "linux")]
fn systemd_vm() -> Option<String> {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};
    let executable = ["/usr/bin/systemd-detect-virt", "/bin/systemd-detect-virt"]
        .into_iter()
        .find(|p| Path::new(p).is_file())?;
    let mut child = Command::new(executable)
        // A systemd utility must not publish EXIT_STATUS or watchdog/socket
        // activation messages on the client service's inherited channels.
        .env_remove("NOTIFY_SOCKET")
        .env_remove("WATCHDOG_PID")
        .env_remove("WATCHDOG_USEC")
        .env_remove("LISTEN_PID")
        .env_remove("LISTEN_FDS")
        .env_remove("LISTEN_FDNAMES")
        .arg("--vm")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    let mut text = String::new();
    child
        .stdout
        .take()?
        .take(257)
        .read_to_string(&mut text)
        .ok()?;
    (text.len() <= 256).then(|| text.trim().to_string())
}

#[cfg(target_os = "linux")]
fn addresses() -> Option<Vec<(String, Ipv4Addr)>> {
    use std::ffi::CStr;
    let mut head = std::ptr::null_mut();
    // SAFETY: getifaddrs initializes head on success; freeifaddrs releases it.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return None;
    }
    let mut cursor = head;
    let mut result = Vec::new();
    while !cursor.is_null() && result.len() < 512 {
        // SAFETY: cursor walks the linked list owned by head; family guards cast.
        unsafe {
            let item = &*cursor;
            if !item.ifa_addr.is_null()
                && !item.ifa_name.is_null()
                && (*item.ifa_addr).sa_family as i32 == libc::AF_INET
            {
                let addr = &*item.ifa_addr.cast::<libc::sockaddr_in>();
                result.push((
                    CStr::from_ptr(item.ifa_name).to_string_lossy().to_string(),
                    Ipv4Addr::from(addr.sin_addr.s_addr.to_ne_bytes()),
                ));
            }
            cursor = item.ifa_next;
        }
    }
    unsafe {
        libc::freeifaddrs(head);
    }
    Some(result)
}

/// Fresh guest IPv4 addresses for the network-change watcher; no subprocess.
pub fn live_addresses() -> Vec<(String, Ipv4Addr)> {
    #[cfg(target_os = "linux")]
    {
        addresses().unwrap_or_default()
    }
    #[cfg(not(target_os = "linux"))]
    {
        Vec::new()
    }
}

pub fn detect() -> Assessment {
    #[cfg(target_os = "linux")]
    {
        let systemd = systemd_vm();
        let addresses = addresses();
        let mut facts = collect(Path::new("/"), systemd, addresses.as_deref().unwrap_or(&[]));
        if facts.systemd_vm.is_none() {
            facts.unavailable.push("systemd-detect-virt".into());
        }
        if addresses.is_none() {
            facts.unavailable.push("ipv4_addresses".into());
        }
        assess(facts)
    }
    #[cfg(not(target_os = "linux"))]
    {
        assess(Facts {
            unavailable: vec!["linux_guest_facts_unsupported_platform".into()],
            ..Facts::default()
        })
    }
}
