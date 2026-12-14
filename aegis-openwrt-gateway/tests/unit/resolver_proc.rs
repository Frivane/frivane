use super::*;
use std::os::unix::fs::symlink;
use std::path::PathBuf;

struct Fixture(PathBuf);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Настоящие таблицы сокетов двух выпусков: слушающие сокеты создал root.
#[test]
fn live_listeners_opened_before_privilege_drop_are_accepted() {
    for (release, tables) in [
        (
            "25.12.6",
            [
                include_str!("../fixtures/openwrt-25.12.6/sockets/tcp.txt"),
                include_str!("../fixtures/openwrt-25.12.6/sockets/tcp6.txt"),
                include_str!("../fixtures/openwrt-25.12.6/sockets/udp.txt"),
                include_str!("../fixtures/openwrt-25.12.6/sockets/udp6.txt"),
            ],
        ),
        (
            "25.12.0",
            [
                include_str!("../fixtures/openwrt-25.12.0/sockets/tcp.txt"),
                include_str!("../fixtures/openwrt-25.12.0/sockets/tcp6.txt"),
                include_str!("../fixtures/openwrt-25.12.0/sockets/udp.txt"),
                include_str!("../fixtures/openwrt-25.12.0/sockets/udp6.txt"),
            ],
        ),
    ] {
        let root =
            std::env::temp_dir().join(format!("aegis-live-{release}-{}", std::process::id()));
        fs::create_dir_all(root.join("net")).unwrap();
        let _fixture = Fixture(root.clone());
        for (name, raw) in ["tcp", "tcp6", "udp", "udp6"].iter().zip(tables) {
            fs::write(root.join("net").join(name), raw).unwrap();
        }
        let owners = owners(&root).unwrap();
        let service: Vec<_> = owners.values().filter(|o| o.listener).collect();
        assert!(service.len() > 10, "{release}");
        assert!(service.iter().any(|o| o.uid == 0), "{release}");
        // SSH и веб-интерфейс тоже слушают от root, но портов резолвера не занимают.
        assert!(owners.values().any(|o| o.uid == 0 && !o.listener));
        assert!(owners.values().filter(|o| o.uid == 453).count() >= 2);
    }
}

#[test]
fn root_socket_that_can_query_upstream_is_not_a_listener() {
    // Подключённый TCP, подключённый UDP и UDP на постороннем порту.
    for (family, local, state) in [
        ("tcp", "020012C6:0035", "01"),
        ("tcp6", "020012C6:C001", "0A"),
        ("udp", "020012C6:0035", "01"),
        ("udp", "00000000:C2FE", "07"),
        ("udp6", "broken", "07"),
    ] {
        assert!(!listener(family, local, state), "{family} {local} {state}");
    }
    let services = json!({"dnsmasq":{"instances":{"cfg":{"running":true,"pid":9}}}});
    let row = |listeners: u64, sockets: Value| json!([{"pid":9,"parents":[],"uids":[453,453,453,453],"listeners":listeners,"socket_uids":sockets}]);
    for (listeners, sockets, good) in [
        (4, json!([]), true),
        (4, json!([453]), true),
        (4, json!([453, 0]), false),
        (0, json!([]), false),
    ] {
        let result = verify(&row(listeners, sockets), &services, 453);
        assert_eq!(result.is_ok(), good, "{listeners}");
    }
}

#[test]
fn child_of_one_tcp_query_does_not_change_the_resolver_set() {
    let main = json!({"pid":9,"parents":[5]});
    let child = json!({"pid":12,"parents":[9, 5]});
    let other = json!({"pid":13,"parents":[6]});
    let quiet = processes(&json!([main]));
    assert_eq!(quiet, processes(&json!([main, child])));
    assert_ne!(quiet, processes(&json!([main, other])));
    assert_ne!(quiet, processes(&json!([other])));
}

#[test]
fn executable_identity_distinguishes_ujail_and_script_from_dnsmasq() {
    let root = std::env::temp_dir().join(format!("aegis-resolver-proc-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let _fixture = Fixture(root.clone());
    fs::write(root.join("dnsmasq"), "resolver").unwrap();
    fs::write(root.join("wrapper"), "wrapper").unwrap();
    fs::create_dir_all(root.join("net")).unwrap();
    fs::create_dir_all(root.join("self/ns")).unwrap();
    symlink("net:[1]", root.join("self/ns/net")).unwrap();
    for family in [
        "tcp", "tcp6", "udp", "udp6", "unix", "netlink", "packet", "raw", "raw6",
    ] {
        fs::write(root.join(format!("net/{family}")), "header\n").unwrap();
    }
    fs::write(root.join("net/tcp"), "header\n0: 0 0 0 0 0 0 453 0 1000\n").unwrap();
    fs::write(root.join("net/unix"), "header\n0: 0 0 0 0 0 900\n").unwrap();
    for (pid, parent, uid, binary) in [
        (100, 50, 453, "dnsmasq"),
        (50, 1, 0, "wrapper"),
        (60, 1, 0, "wrapper"),
    ] {
        let process = root.join(pid.to_string());
        fs::create_dir_all(process.join("fd")).unwrap();
        fs::create_dir_all(process.join("ns")).unwrap();
        fs::write(process.join("comm"), "dnsmasq\n").unwrap();
        fs::write(
            process.join("status"),
            format!("PPid:\t{parent}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
        )
        .unwrap();
        symlink(root.join(binary), process.join("exe")).unwrap();
        symlink("net:[1]", process.join("ns/net")).unwrap();
    }
    symlink("socket:[1000]", root.join("100/fd/3")).unwrap();
    symlink("socket:[900]", root.join("50/fd/6")).unwrap();
    let services = json!({"dnsmasq":{"instances":{"cfg":{"running":true,"pid":50}}}});
    let snapshot = snapshot_at(&root, &root.join("dnsmasq")).unwrap();
    assert_eq!(snapshot.as_array().unwrap().len(), 1);
    verify(&snapshot, &services, 453).unwrap();
    fs::write(root.join("100/comm"), "changed-name\n").unwrap();
    assert_eq!(snapshot_at(&root, &root.join("dnsmasq")).unwrap(), snapshot);
    // Проверка адреса DHCP через ICMP допустима, raw-сокет UDP — нет.
    symlink("socket:[1001]", root.join("100/fd/4")).unwrap();
    for (protocol, good) in [("0001", true), ("0011", false)] {
        let row = format!("header\n1: 00000000:{protocol} 0 07 0 0 0 0 0 1001\n");
        fs::write(root.join("net/raw"), row).unwrap();
        let taken = snapshot_at(&root, &root.join("dnsmasq"));
        assert_eq!(taken.is_ok(), good, "{protocol}");
    }
    fs::remove_file(root.join("100/fd/4")).unwrap();
    // У оболочки может быть служебный UNIX-сокет, но не неподтверждённый INET.
    symlink("socket:[1000]", root.join("50/fd/7")).unwrap();
    assert!(snapshot_at(&root, &root.join("dnsmasq")).is_err());
}
