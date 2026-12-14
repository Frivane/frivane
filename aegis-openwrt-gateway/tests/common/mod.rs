use aegis_openwrt_gateway::{
    config::{Config, Plan},
    inspect,
    system::System,
    Error, Result,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// Выбор маршрута проверяет только r7_routing; остальным нужны сами команды ip.
#[allow(dead_code)]
pub mod kernel;
use kernel::Kernel;

pub const CLIENT: &str = r#"
mode = "relay"
[ingress]
primary = "wide"
allow_fallback = false
[ingress.wide]
enabled = true
platform_backend = "linux_tproxy"
rollout_profile = "transparent_privileged"
default_mark = 41749
listen = "0.0.0.0:15080"
capture_dns = true
dns_capture_policy = "required"
udp_capture_contract = "generic_capture_unstable"
[relay]
server = "192.0.2.10:443"
masque_server = "192.0.2.10:443"
"#;

pub fn configuration() -> Value {
    json!({"values":{"main":{".type":"gateway","enabled":"1","lan_network":["lan","guest"],"wan_network":"wan","ipv6":"block"}}})
}
pub fn network() -> Value {
    json!({"interface":[
        {"interface":"lan","up":true,"proto":"static","l3_device":"br-lan","ipv4-address":[{"address":"192.168.10.1","mask":24}],"ipv6-address":[{"address":"fd00:1::1","mask":64}]},
        {"interface":"guest","up":true,"proto":"static","l3_device":"br-guest","ipv4-address":[{"address":"192.168.20.1","mask":24}],"ipv6-address":[]},
        {"interface":"wan","up":true,"proto":"dhcp","l3_device":"eth1","ipv4-address":[{"address":"198.51.100.10","mask":24}],"ipv6-address":[{"address":"2001:db8:2::1","mask":64}]}
    ]})
}
pub fn firewall() -> Value {
    json!({"values":{"defaults":{".type":"defaults","flow_offloading":"0","flow_offloading_hw":"0"},"lan_zone":{".type":"zone","network":["lan","guest"],"input":"ACCEPT"}}})
}
pub fn pins() -> String {
    json!([{"address":"192.0.2.10","port":443,"protocol":"tcp"},{"address":"192.0.2.10","port":443,"protocol":"udp"}]).to_string()
}
pub fn plan() -> Plan {
    let (mut lans, _) =
        inspect::topology(&Config::parse(&configuration()).unwrap(), &network()).unwrap();
    lans[0].ifindex = 3;
    lans[1].ifindex = 4;
    Plan {
        lans,
        uid: 453,
        dns_uid: 4530,
        port: 15080,
        pins: aegis_openwrt_gateway::config::pins(&pins()).unwrap(),
    }
}

pub struct Fake {
    pub files: BTreeMap<String, String>,
    pub responses: BTreeMap<String, String>,
    pub table: Vec<Value>,
    pub calls: Vec<String>,
    pub fail_at: Option<usize>,
    pub net: Kernel,
    pub client_ready: bool,
    pub closed_once: bool,
    pub opened_after_close: bool,
    pub modules: bool,
}
impl Default for Fake {
    fn default() -> Self {
        let mut files = BTreeMap::new();
        for (path, data) in [
            (
                "/etc/os-release",
                "ID=openwrt\nVERSION_ID=\"25.12.6\"\n".into(),
            ),
            ("/proc/sys/kernel/osrelease", "6.12.112".into()),
            ("/proc/meminfo", "MemAvailable: 100000 kB\n".into()),
            ("/etc/aegis/client.toml", CLIENT.into()),
            ("/etc/aegis/gateway-egress.json", pins()),
            (
                "/etc/passwd",
                "root:x:0:0::/:/bin/ash\naegis-gateway:x:453:453::/:/bin/false\ndnsmasq:x:4530:4530::/:/bin/false\n".into(),
            ),
        ] {
            files.insert(path.into(), data);
        }
        let mut responses = BTreeMap::new();
        for (cfg, data) in [
            ("aegis", configuration()),
            ("firewall", firewall()),
            ("dhcp", json!({"values":{"dns":{".type":"dnsmasq"}}})),
        ] {
            responses.insert(
                format!("ubus call uci get {}", json!({"config":cfg})),
                data.to_string(),
            );
        }
        responses.insert(
            "ubus call network.interface dump".into(),
            network().to_string(),
        );
        responses.insert("ip -j -d link show".into(),json!([{"ifname":"br-lan","ifindex":3,"linkinfo":{"info_kind":"bridge"}},{"ifname":"br-guest","ifindex":4,"linkinfo":{"info_kind":"bridge"}},{"ifname":"eth0","link_type":"ether","ifindex":5,"master":"br-lan"},{"ifname":"eth1","link_type":"ether","ifindex":6}]).to_string());
        Self {
            files,
            responses,
            table: vec![],
            calls: vec![],
            fail_at: None,
            net: Kernel::default(),
            client_ready: true,
            closed_once: false,
            opened_after_close: false,
            modules: true,
        }
    }
}
impl Fake {
    fn step(&mut self, call: String) -> Result<()> {
        self.calls.push(call);
        if self.fail_at == Some(self.calls.len()) {
            Err(Error("Контролируемый обрыв"))
        } else {
            Ok(())
        }
    }
}
impl System for Fake {
    fn resolvers(&mut self) -> Result<Value> {
        self.step("resolvers".into())?;
        if let Some(raw) = self.responses.get("resolver snapshot") {
            return serde_json::from_str(raw).map_err(|_| Error("Нет снимка"));
        }
        let uid = aegis_openwrt_gateway::dns::account(&self.files["/etc/passwd"])?;
        Ok(json!([{"pid":100, "uids":[uid,uid,uid,uid], "socket_uids":[uid]}]))
    }
    fn read(&mut self, path: &str) -> Result<String> {
        self.step(format!("read {path}"))?;
        if path.contains("rp_filter") && !self.files.contains_key(path) {
            return Ok("0".into());
        }
        self.files
            .get(path)
            .cloned()
            .ok_or(Error("Нет тестового файла"))
    }
    fn private_read(&mut self, path: &str) -> Result<String> {
        self.read(path)
    }
    fn exists(&self, path: &str) -> bool {
        self.files.contains_key(path)
            || self.modules
                && [
                    "/sys/module/nft_tproxy",
                    "/sys/module/nft_socket",
                    "/sys/module/tun",
                ]
                .contains(&path)
    }
    fn run(&mut self, program: &str, args: &[&str], input: Option<&str>) -> Result<String> {
        let key = format!("{program} {}", args.join(" "));
        self.step(key.clone())?;
        if let Some(response) = self.responses.get(&key) {
            return Ok(response.clone());
        }
        match key.as_str() {
            "nft --version" | "fw4 check" => Ok(String::new()),
            "ubus call service list {\"name\":\"dnsmasq\"}" => {
                Ok(json!({"dnsmasq":{"instances":{"cfg":{"running":true,"pid":100}}}}).to_string())
            }
            "ubus call rc list {\"skip_running_check\":true}" => Ok("{}".into()),
            "nft -j list ruleset" => {
                let mut objects = vec![json!({"table":{"family":"inet","name":"fw4"}})];
                objects.extend(self.table.clone());
                Ok(json!({"nftables":objects}).to_string())
            }
            "nft -j list table inet aegis_gateway" => {
                Ok(json!({"nftables":self.table}).to_string())
            }
            "nft -j -f -" => {
                let batch: Value = serde_json::from_str(input.unwrap()).unwrap();
                for command in batch["nftables"].as_array().unwrap() {
                    if command["delete"]["table"]["name"] == "aegis_gateway" {
                        self.table.clear();
                    }
                    if let Some(add) = command.get("add") {
                        self.table.push(add.clone());
                    }
                    if command["delete"].get("flowtable").is_some() {
                        if let Some(raw) = self.responses.get_mut("nft -j list ruleset") {
                            let mut value: Value = serde_json::from_str(raw).unwrap();
                            value["nftables"]
                                .as_array_mut()
                                .unwrap()
                                .retain(|o| o.get("flowtable").is_none());
                            *raw = value.to_string();
                        }
                    }
                }
                let closed = self.table.iter().any(|o| {
                    o["rule"]["chain"] == "forward" && o["rule"]["expr"] == json!([{"drop":null}])
                });
                if self.closed_once && !closed {
                    self.opened_after_close = true;
                }
                self.closed_once |= closed;
                Ok(String::new())
            }
            "nft delete table inet aegis_gateway" => {
                self.table.clear();
                Ok(String::new())
            }
            _ if program == "ip" => self.net.run(args, input),
            _ => panic!("Неожиданный системный вызов: {key}"),
        }
    }
    fn write_atomic(&mut self, path: &str, data: &str) -> Result<()> {
        self.step(format!("write {path}"))?;
        self.files.insert(path.into(), data.into());
        Ok(())
    }
    fn remove_file(&mut self, path: &str) -> Result<()> {
        self.step(format!("remove {path}"))?;
        self.files.remove(path);
        Ok(())
    }
    fn ready(&mut self, _: &Plan) -> Result<()> {
        self.step("ready".into())?;
        if self.client_ready {
            Ok(())
        } else {
            Err(Error("Клиент не готов"))
        }
    }
}
