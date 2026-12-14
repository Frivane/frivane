#[cfg(unix)]
use aegis_openwrt_gateway::{
    controller::{self, Ensured},
    guard::{self, Check, Guard},
    inspect,
    system::{Lock, Real, System},
    Error, Result,
};

/// Метка события сети: хук пишет её командой wake, сторож следит за временем изменения.
#[cfg(unix)]
const EVENT: &str = "/var/run/aegis/gateway-event";

/// Одна проверка под замком: выключение и remove идут под тем же замком,
/// поэтому после них сторож ничего не закрывает и не включает.
#[cfg(unix)]
fn check(system: &mut Real) -> Check {
    let started = std::time::Instant::now();
    let result = attempt(system).unwrap_or_else(|error| Check::Closed(error.0));
    let label = match result {
        Check::Protected => "check protected",
        Check::Repaired => "check repaired",
        Check::Disabled => "check disabled",
        Check::Closed(_) => "check closed",
    };
    aegis_openwrt_gateway::timing::record(label, started, !matches!(result, Check::Closed(_)));
    result
}
#[cfg(unix)]
fn attempt(system: &mut Real) -> Result<Check> {
    use aegis_openwrt_gateway::timing::record;
    use std::time::Instant;
    let waited = Instant::now();
    let _lock = Lock::acquire()?;
    record("lock", waited, true);
    if inspect::uci(system, "aegis")?["values"]["main"]["enabled"] != "1" {
        return Ok(Check::Disabled);
    }
    let started = Instant::now();
    let ensured = controller::ensure(system);
    record("apply ensure", started, ensured.is_ok());
    Ok(match ensured? {
        Ensured::Kept(_) => Check::Protected,
        Ensured::Applied(report) if report.status == "protected" => Check::Repaired,
        Ensured::Applied(report) => Check::Closed(report.reason),
    })
}

/// Процесс procd: не завершается сам; журнал — только смены состояния.
#[cfg(unix)]
fn watch() -> ! {
    let mut system = Real;
    let started = std::time::Instant::now();
    let stamp = || std::fs::metadata(EVENT).and_then(|m| m.modified()).ok();
    let mut seen = stamp();
    let mut state = Guard::new(started.elapsed());
    loop {
        let now = started.elapsed();
        let current = stamp();
        if current != seen {
            seen = current;
            state.event(now);
        }
        if state.due(now) {
            let result = check(&mut system);
            if let Some(line) = state.record(started.elapsed(), result) {
                eprintln!("{line}");
            }
        }
        std::thread::sleep(guard::TICK);
    }
}

#[cfg(unix)]
fn execute(command: &str) -> Result<controller::Report> {
    let mut system = Real;
    if command == "admit" {
        let rules = aegis_openwrt_gateway::json(&aegis_openwrt_gateway::system::System::run(
            &mut system,
            "nft",
            &["-j", "list", "ruleset"],
            None,
        )?)?;
        aegis_openwrt_gateway::fastpath::check(&mut system, &rules)?;
        aegis_openwrt_gateway::need(
            !aegis_openwrt_gateway::system::System::exists(
                &system,
                aegis_openwrt_gateway::containment::FAULT,
            ),
            aegis_openwrt_gateway::containment::REBOOT,
        )?;
        return Ok(controller::Report { status: "ok", reason: "Acceleration not detected; existing accelerated connections need a reboot before protection is enabled\nУскорение не обнаружено; прежние ускоренные соединения требуют перезагрузки до включения защиты" });
    }
    if command == "check" {
        inspect::inspect(&mut system)?;
        return Ok(controller::Report {
            status: "ok",
            reason: "Configuration checks passed; this is not a traffic check\nПроверки конфигурации пройдены; это не проверка трафика",
        });
    }
    if command == "wake" {
        // Только метка времени; сторож сам берёт замок для apply.
        system.write_atomic(EVENT, "event\n")?;
        return Ok(controller::Report {
            status: "ok",
            reason: "The guard will check protection immediately\nСторож проверит защиту сразу",
        });
    }
    let _lock = Lock::acquire()?;
    if command == "status" {
        return controller::status(&mut system);
    }
    match command {
        "early" => {
            controller::early(&mut system)?;
            Ok(controller::Report {
                status: "closed",
                reason: "Initial block is set; the guard will refine LAN\nНачальный запрет установлен; LAN уточнит сторож",
            })
        }
        "seal" => {
            controller::seal(&mut system)?;
            Ok(controller::Report {
                status: "closed",
                reason: "Initial block restored\nНачальный запрет восстановлен",
            })
        }
        "close" => {
            controller::close(&mut system)?;
            Ok(controller::Report {
                status: "closed",
                reason: "Direct egress is closed\nПрямой выход закрыт",
            })
        }
        "apply" => match controller::ensure(&mut system)? {
            Ensured::Kept(report) | Ensured::Applied(report) => Ok(report),
        },
        "remove" => {
            controller::remove_requested(&mut system)?;
            Ok(controller::Report {
                status: "open",
                reason: "Own objects removed by explicit command\nСобственные объекты удалены по явной команде",
            })
        }
        _ => Err(Error(USAGE)),
    }
}
#[cfg(unix)]
const USAGE: &str =
    "Commands: check [--json], early, close, apply, wake, guard, status [--json], remove\nКоманды: check [--json], early, close, apply, wake, guard, status [--json], remove";
#[cfg(unix)]
fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let command = args.first().map(String::as_str).unwrap_or("");
    let json = args.get(1).is_some_and(|s| s == "--json");
    let valid = [
        "admit", "early", "seal", "check", "close", "apply", "wake", "guard", "status", "remove",
    ]
    .contains(&command)
        && (args.len() == 1 || args.len() == 2 && json && ["check", "status"].contains(&command));
    if valid && command == "guard" {
        watch();
    }
    let result = if valid {
        let started = std::time::Instant::now();
        let result = execute(command);
        aegis_openwrt_gateway::timing::record(&format!("cmd {command}"), started, result.is_ok());
        result
    } else {
        Err(Error(USAGE))
    };
    let (report, code) = match result {
        Ok(report) => (report, 0),
        Err(error) => (
            controller::Report {
                status: "error",
                reason: error.0,
            },
            if valid { 78 } else { 64 },
        ),
    };
    if json {
        println!("{}", serde_json::json!(report));
    } else {
        println!("{}: {}", report.status, report.reason);
    }
    std::process::exit(code);
}

#[cfg(not(unix))]
fn main() {
    if std::env::args().any(|a| a == "--json") {
        println!(
            "{}",
            serde_json::json!({"status":"error","reason":"OpenWrt is required\nТребуется OpenWrt"})
        );
    } else {
        println!("error: OpenWrt is required\nerror: Требуется OpenWrt");
    }
    std::process::exit(78);
}
