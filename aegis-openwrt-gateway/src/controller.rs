use crate::config::Plan;
use crate::inspect;
use crate::policy::{self, Policy, INCLUDE};
use crate::routing;
use crate::system::System;
use crate::{json, need, Error, Result};
use serde::Serialize;
use serde_json::Value;

const STATE: &str = "/var/run/aegis/gateway-plan.json";
/// План последней успешной активации захвата; close его не трогает.
const APPLIED: &str = "/var/run/aegis/gateway-applied.json";

#[derive(Debug, Serialize)]
pub struct Report {
    pub status: &'static str,
    pub reason: &'static str,
}

fn rules(sys: &mut impl System) -> Result<Value> {
    json(&sys.run("nft", &["-j", "list", "ruleset"], None)?)
}
fn readback(sys: &mut impl System) -> Result<Value> {
    json(&sys.run("nft", &["-j", "list", "table", "inet", policy::TABLE], None)?)
}
fn install(sys: &mut impl System, policy: &Policy) -> Result<()> {
    let exists = policy::owned(&rules(sys)?)?;
    sys.run("nft", &["-j", "-f", "-"], Some(&policy.transaction(exists)))?;
    policy.verify(&readback(sys)?)
}
fn persist(sys: &mut impl System, policy: &Policy) -> Result<()> {
    if sys.exists(INCLUDE) {
        need(
            sys.read(INCLUDE)?
                .starts_with(&format!("# {}\n", policy::OWNER)),
            "fw4 include path is occupied by a foreign file\nПуть включения fw4 занят чужим файлом",
        )?;
    }
    sys.write_atomic(INCLUDE, &policy.persistent())
}

/// Независимое закрытие после прерванного восстановления: не читает UCI, ubus и dnsmasq.
/// Ok только при установленном минимальном запрете и без защёлкнутой ошибки ускорения.
pub fn seal(sys: &mut impl System) -> Result<()> {
    let minimal = policy::bootstrap();
    install(sys, &minimal)?;
    persist(sys, &minimal)?;
    let fallback = routing::bootstrap(sys);
    retire_flowtable(sys)?;
    need(
        !sys.exists(crate::containment::FAULT),
        crate::containment::REBOOT,
    )?;
    fallback
}

/// Без UCI нельзя решить, было ли ускорение: flowtable удаляется, но ошибка
/// ускорения не защёлкивается; это делает close при доступной конфигурации.
fn retire_flowtable(sys: &mut impl System) -> Result<()> {
    if let Some(batch) = crate::containment::retirement(&rules(sys)?)? {
        sys.run("nft", &["-j", "-f", "-"], Some(&batch))?;
        need(
            crate::containment::retirement(&rules(sys)?)?.is_none(),
            crate::containment::REBOOT,
        )?;
    }
    Ok(())
}

/// Начальный запрет в S19, до netifd: не читает UCI, ubus и dnsmasq.
/// Существующий запрет не заменяется. Ok только при подтверждённой таблице шлюза,
/// сохранённом включении fw4 и барьере маршрутизации; уточнение LAN выполнит close сторожа.
pub fn early(sys: &mut impl System) -> Result<()> {
    inspect::version(&sys.read("/etc/os-release")?)?;
    if !policy::owned(&rules(sys)?)? {
        let minimal = policy::bootstrap();
        install(sys, &minimal)?;
        persist(sys, &minimal)?;
    }
    need(
        sys.exists(INCLUDE)
            && sys
                .read(INCLUDE)?
                .starts_with(&format!("# {}\n", policy::OWNER)),
        "Initial block is not saved in the fw4 include\nНачальный запрет не сохранён во включении fw4",
    )?;
    let fallback = routing::bootstrap(sys);
    retire_flowtable(sys)?;
    need(
        policy::owned(&rules(sys)?)?,
        "Initial block is not confirmed\nНачальный запрет не подтверждён",
    )?;
    fallback
}

/// close не зависит от готовности клиента, WAN и модулей захвата.
/// При неисправной конфигурации остаётся строгий временный запрет пересылки.
pub fn close(sys: &mut impl System) -> Result<Plan> {
    close_checked(sys).map(|(plan, _)| plan)
}

/// То же, что close; вторым значением — конфигурация firewall, прошедшая `fw4 check`.
fn close_checked(sys: &mut impl System) -> Result<(Plan, Value)> {
    inspect::version(&sys.read("/etc/os-release")?)?;
    // Существующий запрет не ослабляется до успешного уточнения LAN.
    if !policy::owned(&rules(sys)?)? {
        let minimal = policy::bootstrap();
        install(sys, &minimal)?;
        persist(sys, &minimal)?;
    }
    // Второй запрет не зависит от nft: `firewall stop` стирает все его таблицы.
    let fallback = routing::bootstrap(sys);
    let current_rules = rules(sys)?;
    let checked = crate::fastpath::check(sys, &current_rules);
    // Ошибка ускорения не ослабляет уже установленную политику LAN/DNS.
    // Удаление fastpath выполняется при действующем запрете пересылки.
    crate::containment::enforce_checked(sys, &current_rules, checked)?;
    fallback?;
    let (dns_uid, lans) = crate::dns::scope(sys)?;
    let emergency = policy::emergency(dns_uid, &lans);
    install(sys, &emergency)?;
    persist(sys, &emergency)?;
    routing::install(sys, dns_uid, &lans)?;
    let (plan, firewall) = inspect::inspect_with(sys, None)?;
    let closed = policy::build(&plan, false);
    // Включение fw4 всегда содержит закрытое состояние, никогда capture.
    persist(sys, &closed)?;
    install(sys, &closed)?;
    sys.write_atomic(
        STATE,
        &serde_json::to_string(&plan)
            .map_err(|_| Error("Plan was not serialized\nНе сериализован план"))?,
    )?;
    let current_rules = rules(sys)?;
    crate::containment::enforce(sys, &current_rules)?;
    Ok((plan, firewall))
}

pub fn apply(sys: &mut impl System) -> Result<()> {
    apply_checked(sys).map(|_| ())
}

/// Возвращает конфигурацию firewall, прошедшую `fw4 check` в close этого apply.
fn apply_checked(sys: &mut impl System) -> Result<Value> {
    let (plan, firewall) = close_checked(sys)?;
    let result = activate(sys, &plan);
    if result.is_err() {
        // Ошибка этого шага тоже не снимает безусловный FORWARD запрет,
        // присутствующий в обеих генерациях. Никакого remove в rollback.
        let _ = install(sys, &policy::build(&plan, false));
    }
    result?;
    // Сбой записи поколения — отказ apply, как и сбой любого другого шага: fw4-recover
    // тогда выполнит seal, сторож повторит apply. Защиту это не ослабляет.
    sys.write_atomic(
        APPLIED,
        &serde_json::to_string(&plan)
            .map_err(|_| Error("Plan was not serialized\nНе сериализован план"))?,
    )?;
    Ok(firewall)
}

/// Итог apply под замком: защита подтверждена без изменений или apply выполнен.
pub enum Ensured {
    Kept(Report),
    Applied(Report),
}

/// apply сторожа и команды apply. Пропуск только по фактам, не по флагу: поколение
/// последней активации совпадает с сохранённым планом, свои правила захвата стоят в nft,
/// и полный status подтверждает protected (текущая конфигурация UCI, netifd и клиента
/// совпадает с планом, маршруты и готовность клиента). Иначе — полный apply.
pub fn ensure(sys: &mut impl System) -> Result<Ensured> {
    if generation_holds(sys) {
        if let Ok(report) = status(sys) {
            if report.status == "protected" {
                return Ok(Ensured::Kept(report));
            }
        }
    }
    let firewall = apply_checked(sys)?;
    // Один `fw4 check` на apply: проверка в close этого же apply покрывает ту же
    // конфигурацию firewall; при её изменении status проверит снова.
    Ok(Ensured::Applied(status_with(sys, Some(&firewall))?))
}

/// Быстрая проверка перед полным status: два чтения файлов и один снимок таблицы шлюза.
fn generation_holds(sys: &mut impl System) -> bool {
    let (Ok(saved), Ok(applied)) = (sys.private_read(STATE), sys.private_read(APPLIED)) else {
        return false;
    };
    let Ok(plan) = serde_json::from_str::<Plan>(&saved) else {
        return false;
    };
    saved == applied
        && readback(sys).is_ok_and(|actual| policy::build(&plan, true).verify(&actual).is_ok())
}
fn activate(sys: &mut impl System, plan: &Plan) -> Result<()> {
    routes(sys, false)?;
    // Домашняя сеть могла подняться уже после снимка в close.
    routing::install(sys, plan.dns_uid, &plan.lans)?;
    sys.ready(plan)?;
    install(sys, &policy::build(plan, true))?;
    sys.ready(plan)?;
    let current = rules(sys)?;
    crate::containment::enforce(sys, &current)?;
    // Повторный снимок ловит конкурирующий fw4 reload после транзакции.
    policy::build(plan, true).verify(&readback(sys)?)
}

fn owned_route(row: &Value) -> bool {
    row["type"] == "local"
        && row["dev"] == "lo"
        && row["dst"] == "default"
        && row["protocol"] == "static"
        && row["scope"] == "host"
        && row.as_object().is_some_and(|o| {
            o.keys().all(|k| {
                ["type", "dev", "dst", "protocol", "scope", "table", "flags"].contains(&k.as_str())
            })
        })
        && row["flags"].as_array().is_none_or(Vec::is_empty)
}

pub fn routes(sys: &mut impl System, remove: bool) -> Result<()> {
    let current = json(&sys.run("ip", &["-j", "-4", "route", "show", "table", "all"], None)?)?;
    let own: Vec<_> = current
        .as_array()
        .ok_or(Error("No route tables\nНет таблиц маршрутов"))?
        .iter()
        .filter(|r| r["table"] == 45015 || r["table"] == "45015")
        .collect();
    need(
        own.len() <= 1 && own.iter().all(|r| owned_route(r)),
        "Gateway route table is occupied by foreign objects\nТаблица маршрутов шлюза занята чужими объектами",
    )?;
    let rules = json(&sys.run("ip", &["-j", "-4", "rule", "show"], None)?)?;
    inspect::policy_rules(&rules, false)?;
    let has_rule = rules
        .as_array()
        .is_some_and(|a| a.iter().any(|r| r["priority"] == 14515));
    if remove {
        if has_rule {
            sys.run(
                "ip",
                &[
                    "-4",
                    "rule",
                    "del",
                    "priority",
                    "14515",
                    "fwmark",
                    "0xa315/0xffffffff",
                    "lookup",
                    "45015",
                ],
                None,
            )?;
        }
        if !own.is_empty() {
            sys.run(
                "ip",
                &[
                    "-4",
                    "route",
                    "del",
                    "local",
                    "0.0.0.0/0",
                    "dev",
                    "lo",
                    "table",
                    "45015",
                    "proto",
                    "static",
                ],
                None,
            )?;
        }
    } else {
        if own.is_empty() {
            sys.run(
                "ip",
                &[
                    "-4",
                    "route",
                    "add",
                    "local",
                    "0.0.0.0/0",
                    "dev",
                    "lo",
                    "table",
                    "45015",
                    "proto",
                    "static",
                ],
                None,
            )?;
        }
        if !has_rule {
            sys.run(
                "ip",
                &[
                    "-4",
                    "rule",
                    "add",
                    "priority",
                    "14515",
                    "fwmark",
                    "0xa315/0xffffffff",
                    "lookup",
                    "45015",
                ],
                None,
            )?;
        }
        verify_routes(sys)?;
    }
    Ok(())
}
fn verify_routes(sys: &mut impl System) -> Result<()> {
    let rows = json(&sys.run("ip", &["-j", "-4", "route", "show", "table", "45015"], None)?)?;
    need(
        rows.as_array()
            .is_some_and(|a| a.len() == 1 && owned_route(&a[0])),
        "TPROXY route is not confirmed\nМаршрут TPROXY не подтверждён",
    )?;
    let rules = json(&sys.run("ip", &["-j", "-4", "rule", "show"], None)?)?;
    inspect::policy_rules(&rules, false)?;
    need(
        rules
            .as_array()
            .is_some_and(|a| a.iter().any(|r| r["priority"] == 14515)),
        "TPROXY policy rule is not confirmed\nPolicy rule TPROXY не подтверждён",
    )
}

fn closed(sys: &mut impl System, reason: &'static str) -> Result<Report> {
    let fallback = routing::barrier_holds(sys)?;
    Ok(Report {
        status: "closed",
        reason: if fallback {
            reason
        } else {
            "nft block is active; fallback routing block is not confirmed, close is needed\nЗапрет nft действует; запасной запрет маршрутизации не подтверждён, нужен close"
        },
    })
}

/// Таблицы nft нет: состояние определяет только слой маршрутизации.
fn without_nft(sys: &mut impl System) -> Result<Report> {
    if !routing::present(sys)? {
        return Ok(Report {
            status: "open",
            reason: "nft and routing blocks are absent\nЗапреты nft и маршрутизации отсутствуют",
        });
    }
    need(
        routing::barrier_holds(sys)?,
        "nft table is absent, fallback routing block is damaged\nТаблица nft отсутствует, запасной запрет маршрутизации повреждён",
    )?;
    Ok(Report {
        status: "closed",
        reason: "nft table is absent; egress is closed by routing. Run firewall start\nТаблица nft отсутствует; выход закрыт маршрутизацией. Запустите firewall start",
    })
}

pub fn status(sys: &mut impl System) -> Result<Report> {
    status_with(sys, None)
}

fn status_with(sys: &mut impl System, checked: Option<&Value>) -> Result<Report> {
    if !policy::owned(&rules(sys)?)? {
        return without_nft(sys);
    }
    let current_rules = rules(sys)?;
    if let Err(error) = crate::fastpath::check(sys, &current_rules) {
        // Сохраняем существующие ограничения LAN, UID и DNS при удалении fastpath.
        crate::containment::enforce_checked(sys, &current_rules, Err(error))?;
        return Err(error);
    }
    need(
        !sys.exists(crate::containment::FAULT),
        crate::containment::REBOOT,
    )?;
    let actual = readback(sys)?;
    if policy::bootstrap().verify(&actual).is_ok() {
        return closed(sys, "Initial block; configuration is not checked yet\nНачальный запрет; конфигурация ещё не проверена");
    }
    let (dns_uid, lans) = crate::dns::scope(sys)?;
    if policy::emergency(dns_uid, &lans).verify(&actual).is_ok() {
        return closed(sys, "Temporary block; configuration check is needed\nВременный запрет; нужна проверка конфигурации");
    }
    let saved: Plan = serde_json::from_str(&sys.private_read(STATE)?)
        .map_err(|_| Error("No saved plan\nНет сохранённого плана"))?;
    saved.validate()?;
    if policy::build(&saved, false).verify(&actual).is_ok() {
        return closed(
            sys,
            "Block is in place; capture is not enabled\nЗапрет установлен; захват не включён",
        );
    }
    need(
        sys.read(INCLUDE)? == policy::build(&saved, false).persistent(),
        "Persistent fw4 include changed\nПостоянное включение fw4 изменилось",
    )?;
    let (current, _) = inspect::inspect_with(sys, checked)?;
    need(
        current == saved,
        "Configuration changed; close and apply are needed\nКонфигурация изменилась; нужен close и apply",
    )?;
    policy::build(&current, true).verify(&actual)?;
    verify_routes(sys)?;
    routing::verify(sys, &current)?;
    sys.ready(&current)?;
    policy::build(&current, true).verify(&readback(sys)?)?;
    Ok(Report {
        status: "protected",
        reason: "Block, capture and local client readiness are confirmed\nЗапрет, захват и локальная готовность клиента подтверждены",
    })
}

/// Отказ голой команды `remove`, пока защита включена: иначе домашняя сеть вышла бы
/// напрямую до следующей проверки сторожа. Текст называет путь инструкции.
pub const REMOVE_REFUSED: &str = "Protection is enabled, the block is not lifted. Turn protection off with: aegis-openwrt-control disable --allow-direct\nЗащита включена, запрет не снят. Выключите защиту командой: aegis-openwrt-control disable --allow-direct";

/// Явная команда `remove`: снимает запрет только после выключения владельцем
/// (то же условие, по которому сторож перестаёт восстанавливать защиту).
pub fn remove_requested(sys: &mut impl System) -> Result<()> {
    need(
        inspect::uci(sys, "aegis")?["values"]["main"]["enabled"] != "1",
        REMOVE_REFUSED,
    )?;
    remove(sys)
}

pub fn remove(sys: &mut impl System) -> Result<()> {
    let present = policy::owned(&rules(sys)?)?;
    // Существующая генерация сохраняет FORWARD drop до удаления таблицы.
    // remove не зависит от уже отключённой UCI-конфигурации или службы DNS.
    routes(sys, true)?;
    if sys.exists(INCLUDE) {
        need(
            sys.read(INCLUDE)?
                .starts_with(&format!("# {}\n", policy::OWNER)),
            "fw4 path is occupied by a foreign file\nПуть fw4 занят чужим файлом",
        )?;
        sys.remove_file(INCLUDE)?;
    }
    sys.remove_file(STATE)?;
    sys.remove_file(APPLIED)?;
    if present {
        sys.run("nft", &["delete", "table", "inet", policy::TABLE], None)?;
        need(
            !policy::owned(&rules(sys)?)?,
            "Table removal is not confirmed\nУдаление таблицы не подтверждено",
        )?;
    }
    // Общий запрет пересылки снимается последним: прерванное удаление остаётся закрытым.
    routing::remove(sys)
}
