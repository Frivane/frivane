//! Второй запрет прямого выхода: правила маршрутизации ядра.
//!
//! Первый запрет живёт в nftables. Штатная команда `/etc/init.d/firewall stop`
//! стирает все таблицы nft, включая чужие. Правила маршрутизации она не трогает,
//! поэтому без nft пересылаемый пакет не находит маршрута наружу.
//! Слой ничего не разрешает: при живом nft решение по-прежнему принимает nft.
use crate::config::{name, Lan, Network, Plan};
use crate::system::System;
use crate::{json, need, Error, Result};
use serde_json::Value;

/// Маршруты только внутрь выбранных домашних сетей.
pub const LAN_TABLE: u32 = 45016;
/// Маршрут-сток для DNS роутера. Пакет остаётся на lo: живой nft успевает
/// поставить метку и отдать его клиенту, без nft ядро его отбрасывает.
pub const SINK_TABLE: u32 = 45017;
const FIRST: u64 = 14516;
const LAN_FIRST: u64 = 14530;
const BARRIER: u64 = 14599;
const LAN_LIMIT: u64 = 16;
const METRIC: u64 = 1024;
const OCCUPIED: &str = "The gateway route table is occupied by foreign objects\nТаблица маршрутов шлюза занята чужими объектами";

#[derive(Clone, Debug, PartialEq, Eq)]
enum Target {
    Table(u32),
    Blackhole,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Selector {
    /// Процессы самого резолвера, каким бы портом они ни пользовались.
    Uid(u32),
    /// DNS любого процесса роутера.
    Dns(&'static str),
    Lan(String),
    /// Всё, что пришло с любого интерфейса, то есть вся пересылка.
    Forwarded,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Rule {
    priority: u64,
    selector: Selector,
    target: Target,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Route {
    dst: String,
    via: Option<String>,
    device: String,
    metric: u64,
}

pub fn owns(priority: u64) -> bool {
    (FIRST..=BARRIER).contains(&priority)
}

fn targets(v6: bool) -> Vec<(u64, Target)> {
    let mut list = vec![(0, Target::Table(LAN_TABLE))];
    if !v6 {
        list.push((1, Target::Table(SINK_TABLE)));
    }
    list.push((2, Target::Blackhole));
    list
}

/// Запреты, не зависящие от настройки: их можно ставить до запуска сети.
fn barrier(uid: Option<u32>, v6: bool) -> Vec<Rule> {
    let mut rules = vec![Rule {
        priority: BARRIER,
        selector: Selector::Forwarded,
        target: Target::Blackhole,
    }];
    let resolver = uid.map(|uid| (FIRST, Selector::Uid(uid)));
    let ports = [(3, "udp"), (6, "tcp")].map(|(n, p)| (FIRST + n, Selector::Dns(p)));
    for (base, selector) in resolver.into_iter().chain(ports) {
        // Сначала запрет, затем более ранние по приоритету исключения.
        for (offset, target) in targets(v6).into_iter().rev() {
            rules.push(Rule {
                priority: base + offset,
                selector: selector.clone(),
                target,
            });
        }
    }
    rules
}

fn desired(uid: u32, lans: &[Lan], v6: bool) -> Vec<Rule> {
    let mut rules = barrier(Some(uid), v6);
    rules.extend((LAN_FIRST..).zip(lans).map(|(priority, lan)| Rule {
        priority,
        selector: Selector::Lan(lan.device.clone()),
        target: Target::Table(LAN_TABLE),
    }));
    rules
}

impl Rule {
    fn arguments(&self) -> String {
        let selector = match &self.selector {
            Selector::Uid(uid) => format!("iif lo uidrange {uid}-{uid}"),
            Selector::Dns(protocol) => format!("iif lo ipproto {protocol} dport 53"),
            Selector::Lan(device) => format!("iif {device}"),
            Selector::Forwarded => "not iif lo".into(),
        };
        let target = match self.target {
            Target::Table(table) => format!("lookup {table}"),
            Target::Blackhole => "blackhole".into(),
        };
        format!("priority {} {selector} {target}", self.priority)
    }

    /// Принимает только точные формы, которые пишет этот модуль.
    fn parse(row: &Value, v6: bool) -> Result<Self> {
        const FOREIGN: Error = Error("The gateway policy routing priority is occupied by a foreign rule\nПриоритет policy routing шлюза занят чужим правилом");
        let keys = row.as_object().ok_or(FOREIGN)?;
        let priority = row["priority"].as_u64().ok_or(FOREIGN)?;
        need(
            row["src"] == "all" && row["protocol"].as_str().is_none_or(|p| p == "boot"),
            FOREIGN.0,
        )?;
        let has = |key: &str| keys.contains_key(key);
        let selector = match priority {
            BARRIER if has("not") && row["iif"] == "lo" => Selector::Forwarded,
            p if (LAN_FIRST..LAN_FIRST + LAN_LIMIT).contains(&p) && !has("not") => {
                Selector::Lan(name(row["iif"].as_str().ok_or(FOREIGN)?)?)
            }
            p if row["iif"] == "lo" && !has("not") => match (p - FIRST) / 3 {
                0 => {
                    let uid = row["uid_start"].as_u64().ok_or(FOREIGN)?;
                    need(row["uid_end"] == uid, FOREIGN.0)?;
                    Selector::Uid(u32::try_from(uid).map_err(|_| FOREIGN)?)
                }
                index @ 1..=2 => {
                    let protocol = ["udp", "tcp"][index as usize - 1];
                    need(row["ipproto"] == protocol && row["dport"] == 53, FOREIGN.0)?;
                    Selector::Dns(protocol)
                }
                _ => return Err(FOREIGN),
            },
            _ => return Err(FOREIGN),
        };
        let target = if row["action"] == "blackhole" && !has("table") {
            Target::Blackhole
        } else {
            need(!has("action"), FOREIGN.0)?;
            Target::Table(number(&row["table"]).ok_or(FOREIGN)?)
        };
        let expected = match selector {
            Selector::Forwarded => Some(Target::Blackhole),
            Selector::Lan(_) => Some(Target::Table(LAN_TABLE)),
            _ => targets(v6)
                .into_iter()
                .find(|(offset, _)| *offset == (priority - FIRST) % 3)
                .map(|(_, target)| target),
        };
        let allowed: &[&str] = match selector {
            Selector::Forwarded => &["not"],
            Selector::Lan(_) => &["iif_detached"],
            Selector::Uid(_) => &["uid_start", "uid_end"],
            Selector::Dns(_) => &["ipproto", "dport"],
        };
        let common = ["priority", "src", "iif", "table", "action", "protocol"];
        need(
            expected.as_ref() == Some(&target)
                && keys
                    .keys()
                    .all(|k| common.contains(&k.as_str()) || allowed.contains(&k.as_str())),
            FOREIGN.0,
        )?;
        Ok(Self {
            priority,
            selector,
            target,
        })
    }
}

fn number(value: &Value) -> Option<u32> {
    value
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .or_else(|| value.as_str()?.parse().ok())
}

/// Проверка собственного правила для общего осмотра policy routing.
pub fn recognize(row: &Value, v6: bool) -> Result<()> {
    Rule::parse(row, v6).map(|_| ())
}

impl Route {
    fn arguments(&self, table: u32) -> String {
        let via = self
            .via
            .as_ref()
            .map(|via| format!(" via {via}"))
            .unwrap_or_default();
        format!(
            "{}{via} dev {} table {table} proto static metric {}",
            self.dst, self.device, self.metric
        )
    }

    fn parse(row: &Value, metric: u64) -> Result<Self> {
        const UNKNOWN: Error =
            Error("Unknown home network route\nНеизвестный маршрут домашней сети");
        let text = |key: &str| row[key].as_str();
        let dst = text("dst").ok_or(UNKNOWN)?;
        let (address, prefix) = dst.split_once('/').unwrap_or((dst, "0"));
        Network::new(address, prefix.parse().map_err(|_| UNKNOWN)?)?;
        let via = match text("gateway") {
            Some(gateway) => {
                Network::new(gateway, 0)?;
                Some(gateway.to_owned())
            }
            None => None,
        };
        Ok(Self {
            dst: dst.into(),
            via,
            device: name(text("dev").ok_or(UNKNOWN)?)?,
            metric,
        })
    }
}

fn family(v6: bool) -> &'static str {
    if v6 {
        "-6"
    } else {
        "-4"
    }
}

fn rows(sys: &mut impl System, v6: bool, object: &[&str]) -> Result<Vec<Value>> {
    let args: Vec<_> = ["-j", family(v6)].iter().chain(object).copied().collect();
    let value = json(&sys.run("ip", &args, None)?)?;
    value.as_array().cloned().ok_or(Error(
        "Routing policy was not read\nНе прочитана политика маршрутизации",
    ))
}

fn batch(sys: &mut impl System, v6: bool, lines: &[String]) -> Result<()> {
    if lines.is_empty() {
        return Ok(());
    }
    let text = lines.join("\n") + "\n";
    sys.run("ip", &[family(v6), "-batch", "-"], Some(&text))
        .map(|_| ())
}

/// Один снимок правил и всех таблиц маршрутов одной семьи адресов.
struct Snapshot {
    rules: Vec<Rule>,
    routes: Vec<Value>,
}

impl Snapshot {
    fn take(sys: &mut impl System, v6: bool) -> Result<Self> {
        let rules = rows(sys, v6, &["rule", "show"])?
            .iter()
            .filter(|row| row["priority"].as_u64().is_some_and(owns))
            .map(|row| Rule::parse(row, v6))
            .collect::<Result<_>>()?;
        Ok(Self {
            rules,
            routes: rows(sys, v6, &["route", "show", "table", "all"])?,
        })
    }

    fn table(&self, id: u32) -> impl Iterator<Item = &Value> {
        self.routes
            .iter()
            .filter(move |row| number(&row["table"]) == Some(id))
    }

    /// Собственные маршруты внутрь домашних сетей.
    fn owned(&self) -> Result<Vec<Route>> {
        self.table(LAN_TABLE)
            .map(|row| {
                need(row["protocol"] == "static" && unicast(row), OCCUPIED)?;
                Route::parse(row, row["metric"].as_u64().unwrap_or(0))
            })
            .collect()
    }

    /// Маршруты main, которые ведут внутрь выбранных сетей. Маршруты по умолчанию
    /// и точные подсети остальных интерфейсов, включая WAN, сюда не попадают.
    fn inside(&self, lans: &[Lan]) -> Result<Vec<Route>> {
        let mut routes: Vec<Route> = Vec::new();
        for row in &self.routes {
            // Общий вывод ip не подписывает таблицу main.
            let main = row["table"].is_null() || row["table"] == "main";
            let Some(index) = lans.iter().position(|lan| row["dev"] == lan.device) else {
                continue;
            };
            if !main || row["dst"] == "default" || !unicast(row) || row.get("nexthops").is_some() {
                continue;
            }
            let route = Route::parse(row, METRIC + index as u64)?;
            if !routes
                .iter()
                .any(|r| r.dst == route.dst && r.metric == route.metric)
            {
                routes.push(route);
            }
        }
        // Сначала подсети, затем пути через домашние маршрутизаторы внутри них.
        routes.sort_by_key(|route| route.via.is_some());
        Ok(routes)
    }

    fn sink(&self) -> Result<bool> {
        let rows: Vec<_> = self.table(SINK_TABLE).collect();
        let own = |row: &&Value| {
            row["dst"] == "default"
                && row["dev"] == "lo"
                && row["protocol"] == "static"
                && unicast(row)
                && row["gateway"].is_null()
        };
        need(rows.len() <= 1 && rows.iter().all(own), OCCUPIED)?;
        Ok(!rows.is_empty())
    }
}

fn unicast(row: &Value) -> bool {
    row["type"].as_str().is_none_or(|kind| kind == "unicast")
}

fn sink() -> Route {
    Route {
        dst: "default".into(),
        via: None,
        device: "lo".into(),
        metric: 0,
    }
}

/// Новые правила встают раньше удаления прежних: промежутка без запрета нет.
fn changes(current: &[Rule], wanted: &[Rule], exact: bool) -> Vec<String> {
    let mut lines: Vec<_> = wanted
        .iter()
        .filter(|rule| !current.contains(rule))
        .map(|rule| format!("rule add {}", rule.arguments()))
        .collect();
    if exact {
        for rule in current.iter().filter(|rule| !wanted.contains(rule)) {
            lines.push(format!("rule del {}", rule.arguments()));
        }
    }
    lines
}

/// Общий запрет до чтения настроек и запуска netifd. Неизвестный UID резолвера
/// не отменяет остальные запреты, но остаётся ошибкой.
pub fn bootstrap(sys: &mut impl System) -> Result<()> {
    let uid = sys
        .read("/etc/passwd")
        .and_then(|raw| crate::dns::account(&raw));
    for v6 in [false, true] {
        let current = Snapshot::take(sys, v6)?;
        let wanted = barrier(uid.ok(), v6);
        batch(sys, v6, &changes(&current.rules, &wanted, false))?;
    }
    uid.map(|_| ())
}

/// Полный слой для текущих домашних сетей.
pub fn install(sys: &mut impl System, uid: u32, lans: &[Lan]) -> Result<()> {
    need(
        lans.len() as u64 <= LAN_LIMIT,
        "Too many home networks\nСлишком много домашних сетей",
    )?;
    for v6 in [false, true] {
        let snapshot = Snapshot::take(sys, v6)?;
        let (current, wanted) = (snapshot.owned()?, snapshot.inside(lans)?);
        let stale = current.iter().filter(|route| !wanted.contains(route));
        let fresh = wanted.iter().filter(|route| !current.contains(route));
        let mut lines: Vec<_> = stale
            .map(|route| format!("route del {}", route.arguments(LAN_TABLE)))
            .chain(fresh.map(|route| format!("route add {}", route.arguments(LAN_TABLE))))
            .collect();
        lines.extend(changes(&snapshot.rules, &desired(uid, lans, v6), true));
        if !v6 && !snapshot.sink()? {
            lines.push(format!("route add {}", sink().arguments(SINK_TABLE)));
        }
        batch(sys, v6, &lines)?;
    }
    need(
        complete(sys, uid, lans)?,
        "Fallback routing block is not confirmed\nЗапасной запрет маршрутизации не подтверждён",
    )
}

fn complete(sys: &mut impl System, uid: u32, lans: &[Lan]) -> Result<bool> {
    for v6 in [false, true] {
        let snapshot = Snapshot::take(sys, v6)?;
        let wanted = desired(uid, lans, v6);
        let (routes, expected) = (snapshot.owned()?, snapshot.inside(lans)?);
        if snapshot.rules.len() != wanted.len()
            || !wanted.iter().all(|rule| snapshot.rules.contains(rule))
            || routes.len() != expected.len()
            || !expected.iter().all(|route| routes.contains(route))
            || !v6 && !snapshot.sink()?
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Есть ли в ядре хоть что-то от слоя. Не требует чтения настроек.
pub fn present(sys: &mut impl System) -> Result<bool> {
    for v6 in [false, true] {
        let snapshot = Snapshot::take(sys, v6)?;
        if !snapshot.rules.is_empty() || !snapshot.owned()?.is_empty() || snapshot.sink()? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Запреты, которые действуют при любых домашних сетях.
pub fn barrier_holds(sys: &mut impl System) -> Result<bool> {
    let uid = crate::dns::account(&sys.read("/etc/passwd")?)?;
    for v6 in [false, true] {
        let current = Snapshot::take(sys, v6)?.rules;
        let wanted = barrier(Some(uid), v6);
        if !wanted.iter().all(|rule| current.contains(rule)) {
            return Ok(false);
        }
    }
    Ok(true)
}

pub fn verify(sys: &mut impl System, plan: &Plan) -> Result<()> {
    need(
        complete(sys, plan.dns_uid, &plan.lans)?,
        "Fallback routing block is damaged; apply is required\nЗапасной запрет маршрутизации повреждён; нужен apply",
    )
}

/// Полное снятие по явной команде. Общий запрет пересылки снимается последним.
pub fn remove(sys: &mut impl System) -> Result<()> {
    for v6 in [false, true] {
        let mut snapshot = Snapshot::take(sys, v6)?;
        snapshot.rules.sort_by_key(|rule| rule.priority);
        let mut lines: Vec<_> = snapshot
            .owned()?
            .iter()
            .map(|route| format!("route del {}", route.arguments(LAN_TABLE)))
            .collect();
        if snapshot.sink()? {
            lines.push(format!("route del {}", sink().arguments(SINK_TABLE)));
        }
        lines.extend(
            snapshot
                .rules
                .iter()
                .map(|rule| format!("rule del {}", rule.arguments())),
        );
        batch(sys, v6, &lines)?;
    }
    need(
        !present(sys)?,
        "Removal of the fallback routing block is not confirmed\nУдаление запасного запрета маршрутизации не подтверждено",
    )
}
