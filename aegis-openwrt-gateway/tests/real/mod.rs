use crate::common::Fake;
use serde_json::{json, Value};

pub const LINKS: &str = "ip -j -d link show";
pub const DUMP: &str = "ubus call network.interface dump";
pub const IDS: &str = include_str!("../fixtures/openwrt-25.12.0/out-03/ids.txt");

pub fn uci(name: &str) -> String {
    format!("ubus call uci get {}", json!({"config":name}))
}

macro_rules! snapshot {
    ($case:literal) => {{
        let mut sys = Fake::default();
        for (command, raw) in [
            (
                LINKS,
                include_str!(concat!("../fixtures/openwrt-25.12.0/", $case, "/links.txt")),
            ),
            (
                DUMP,
                include_str!(concat!(
                    "../fixtures/openwrt-25.12.0/",
                    $case,
                    "/netifd.txt"
                )),
            ),
            (
                "ip -j -d address show",
                include_str!(concat!(
                    "../fixtures/openwrt-25.12.0/",
                    $case,
                    "/addresses.txt"
                )),
            ),
            (
                "ip -j -4 route show table all",
                include_str!(concat!(
                    "../fixtures/openwrt-25.12.0/",
                    $case,
                    "/route4.txt"
                )),
            ),
            (
                "ip -j -4 rule show",
                include_str!(concat!("../fixtures/openwrt-25.12.0/", $case, "/rule4.txt")),
            ),
            (
                "ip -j -6 rule show",
                include_str!(concat!("../fixtures/openwrt-25.12.0/", $case, "/rule6.txt")),
            ),
            (
                "nft -j list ruleset",
                include_str!(concat!(
                    "../fixtures/openwrt-25.12.0/",
                    $case,
                    "/ruleset.txt"
                )),
            ),
            (
                "nft --version",
                include_str!(concat!(
                    "../fixtures/openwrt-25.12.0/",
                    $case,
                    "/nft-version.txt"
                )),
            ),
            (
                "ubus call rc list {\"skip_running_check\":true}",
                include_str!(concat!(
                    "../fixtures/openwrt-25.12.0/",
                    $case,
                    "/rc-list.txt"
                )),
            ),
        ] {
            sys.responses.insert(command.into(), raw.into());
        }
        for (name, raw) in [
            (
                "network",
                include_str!(concat!(
                    "../fixtures/openwrt-25.12.0/",
                    $case,
                    "/uci-network.txt"
                )),
            ),
            (
                "firewall",
                include_str!(concat!(
                    "../fixtures/openwrt-25.12.0/",
                    $case,
                    "/uci-firewall.txt"
                )),
            ),
            (
                "dhcp",
                include_str!(concat!(
                    "../fixtures/openwrt-25.12.0/",
                    $case,
                    "/uci-dhcp.txt"
                )),
            ),
        ] {
            sys.responses.insert(uci(name), raw.into());
        }
        package(
            &mut sys,
            include_str!(concat!("../fixtures/openwrt-25.12.0/", $case, "/ids.txt")),
        );
        sys
    }};
}

pub fn captured() -> Fake {
    snapshot!("out-03")
}

pub fn captured_peer() -> Fake {
    snapshot!("out-02")
}

fn package(sys: &mut Fake, ids: &str) {
    // Только необходимые настройки установленного пакета, которых нет в образе.
    sys.responses.insert(
        uci("aegis"),
        json!({"values":{"main":{
            ".type":"gateway", "enabled":"1", "lan_network":["lan"],
            "wan_network":"wan", "ipv6":"block"
        }}})
        .to_string(),
    );
    sys.files.insert(
        "/etc/os-release".into(),
        "ID=openwrt\nVERSION_ID=\"25.12.0\"\n".into(),
    );
    sys.files
        .insert("/proc/sys/kernel/osrelease".into(), "6.12.71\n".into());
    sys.files.insert(
        "/etc/passwd".into(),
        format!("{ids}aegis-gateway:x:454:454::/:/bin/false\n"),
    );
}

pub fn change(sys: &mut Fake, command: &str, edit: impl FnOnce(&mut Value)) {
    let mut value = serde_json::from_str(&sys.responses[command]).unwrap();
    edit(&mut value);
    sys.responses.insert(command.into(), value.to_string());
}

pub fn device<'a>(links: &'a mut Value, name: &str) -> &'a mut Value {
    links
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|v| v["ifname"] == name)
        .unwrap()
}
