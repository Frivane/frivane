//! Модель policy routing: разбор команд ip, JSON в форме iproute2 и выбор маршрута.
use aegis_openwrt_gateway::{config::Network, Error, Result};
use serde_json::{json, Value};
use std::net::IpAddr;

pub struct Family {
    pub rules: Vec<Value>,
    pub routes: Vec<Value>,
}

pub struct Kernel {
    pub v4: Family,
    pub v6: Family,
}

impl Default for Kernel {
    fn default() -> Self {
        let rules = json!([
            {"priority":0,"src":"all","table":"local"},
            {"priority":32766,"src":"all","table":"main"}
        ]);
        let mut v4 = Family {
            rules: rules.as_array().unwrap().clone(),
            routes: vec![
                json!({"dst":"default","gateway":"198.51.100.1","dev":"eth1","protocol":"static","flags":[]}),
                json!({"dst":"192.168.10.0/24","dev":"br-lan","protocol":"kernel","scope":"link","flags":[]}),
                json!({"dst":"192.168.20.0/24","dev":"br-guest","protocol":"kernel","scope":"link","flags":[]}),
                json!({"dst":"198.51.100.0/24","dev":"eth1","protocol":"kernel","scope":"link","flags":[]}),
            ],
        };
        v4.rules
            .push(json!({"priority":32767,"src":"all","table":"default"}));
        Self {
            v4,
            v6: Family {
                rules: rules.as_array().unwrap().clone(),
                routes: vec![
                    json!({"dst":"default","gateway":"2001:db8:2::2","dev":"eth1","protocol":"static","metric":1024,"flags":[]}),
                    json!({"dst":"fd00:1::/64","dev":"br-lan","protocol":"static","metric":1024,"flags":[]}),
                    json!({"dst":"2001:db8:2::/64","dev":"eth1","protocol":"kernel","metric":256,"flags":[]}),
                    json!({"dst":"fe80::/64","dev":"br-lan","protocol":"kernel","metric":256,"flags":[]}),
                    json!({"dst":"fe80::/64","dev":"br-guest","protocol":"kernel","metric":256,"flags":[]}),
                    json!({"dst":"fe80::/64","dev":"eth1","protocol":"kernel","metric":256,"flags":[]}),
                ],
            },
        }
    }
}

/// Пакет перед выбором маршрута: `iif` равен `lo` для собственных процессов роутера.
pub struct Flow<'a> {
    pub iif: &'a str,
    pub uid: u32,
    pub protocol: &'a str,
    pub dport: u16,
    pub mark: u32,
}

fn rule(words: &[&str]) -> Value {
    let mut row = json!({"src":"all"});
    let mut words = words.iter();
    while let Some(word) = words.next() {
        let mut next = || *words.next().unwrap();
        match *word {
            "priority" => row["priority"] = json!(next().parse::<u64>().unwrap()),
            "iif" => row["iif"] = json!(next()),
            "ipproto" => row["ipproto"] = json!(next()),
            "dport" => row["dport"] = json!(next().parse::<u16>().unwrap()),
            "fwmark" => row["fwmark"] = json!(next().split('/').next().unwrap()),
            "lookup" => row["table"] = json!(next()),
            "uidrange" => {
                let (start, end) = next().split_once('-').unwrap();
                row["uid_start"] = json!(start.parse::<u32>().unwrap());
                row["uid_end"] = json!(end.parse::<u32>().unwrap());
            }
            "not" => row["not"] = Value::Null,
            "blackhole" => row["action"] = json!("blackhole"),
            other => panic!("Неизвестное слово правила: {other}"),
        }
    }
    row
}

fn route(words: &[&str], v6: bool) -> Value {
    let mut row = json!({"flags":[]});
    let mut words = words.iter();
    while let Some(word) = words.next() {
        let mut next = || *words.next().unwrap();
        match *word {
            "local" => {
                row["type"] = json!("local");
                row["scope"] = json!("host");
            }
            "0.0.0.0/0" => row["dst"] = json!("default"),
            "via" => row["gateway"] = json!(next()),
            "dev" => row["dev"] = json!(next()),
            "table" => row["table"] = json!(next()),
            "proto" => row["protocol"] = json!(next()),
            "metric" => {
                let metric: u64 = next().parse().unwrap();
                if v6 || metric > 0 {
                    row["metric"] = json!(metric);
                }
            }
            dst => row["dst"] = json!(dst),
        }
    }
    row
}

impl Family {
    fn change(&mut self, words: &[&str], v6: bool) -> Result<()> {
        let is_rule = words[0] == "rule";
        let row = if is_rule {
            rule(&words[2..])
        } else {
            route(&words[2..], v6)
        };
        let list = if is_rule {
            &mut self.rules
        } else {
            &mut self.routes
        };
        let found = list.iter().position(|old| *old == row);
        match (words[1], found) {
            ("add", None) => list.push(row),
            ("del", Some(index)) => {
                list.remove(index);
            }
            _ => return Err(Error("Ядро отказало в изменении маршрутизации")),
        }
        list.sort_by_key(|row| row["priority"].as_u64());
        Ok(())
    }

    fn matches(rule: &Value, flow: &Flow<'_>) -> bool {
        let check = |key: &str, actual: Value| rule[key].is_null() || rule[key] == actual;
        let uid = rule["uid_start"]
            .as_u64()
            .is_none_or(|uid| uid == u64::from(flow.uid));
        let all = check("iif", json!(flow.iif))
            && check("ipproto", json!(flow.protocol))
            && check("dport", json!(flow.dport))
            && check("fwmark", json!(format!("{:#x}", flow.mark)))
            && uid;
        all != rule.get("not").is_some()
    }

    /// Устройство выхода; None означает, что ядро отбросило пакет.
    pub fn lookup(&self, flow: &Flow<'_>, address: &str) -> Option<String> {
        let address: IpAddr = address.parse().unwrap();
        for rule in self.rules.iter().filter(|rule| Self::matches(rule, flow)) {
            if rule["action"] == "blackhole" {
                return None;
            }
            let best = self
                .routes
                .iter()
                .filter(|row| {
                    let table = row["table"].as_str().unwrap_or("main");
                    rule["table"] == table
                })
                .filter_map(|row| {
                    let dst = row["dst"].as_str().unwrap();
                    if dst == "default" {
                        return Some((0, row));
                    }
                    let (net, prefix) = dst
                        .split_once('/')
                        .map(|(net, prefix)| (net, prefix.parse().unwrap()))
                        .unwrap_or((dst, if address.is_ipv4() { 32 } else { 128 }));
                    Network::new(net, prefix)
                        .unwrap()
                        .contains(address)
                        .then_some((prefix, row))
                })
                .max_by_key(|(prefix, _)| *prefix);
            if let Some((_, row)) = best {
                return Some(row["dev"].as_str().unwrap().into());
            }
        }
        None
    }
}

impl Kernel {
    pub fn family(&self, v6: bool) -> &Family {
        if v6 {
            &self.v6
        } else {
            &self.v4
        }
    }

    pub fn run(&mut self, args: &[&str], input: Option<&str>) -> Result<String> {
        let v6 = args.contains(&"-6");
        assert!(v6 != args.contains(&"-4"), "Семья адресов указывается явно");
        let family = if v6 { &mut self.v6 } else { &mut self.v4 };
        match args {
            ["-j", _, "rule", "show"] => Ok(json!(family.rules).to_string()),
            ["-j", _, "route", "show", "table", "all"] => Ok(json!(family.routes).to_string()),
            ["-j", _, "route", "show", "table", id] => {
                let rows: Vec<_> = family
                    .routes
                    .iter()
                    .filter(|row| row["table"] == *id)
                    .collect();
                Ok(json!(rows).to_string())
            }
            [_, "-batch", "-"] => {
                for line in input.unwrap().lines() {
                    family.change(&line.split(' ').collect::<Vec<_>>(), v6)?;
                }
                Ok(String::new())
            }
            [_, words @ ..] => family.change(words, v6).map(|_| String::new()),
            _ => panic!("Неизвестная команда ip: {args:?}"),
        }
    }
}
