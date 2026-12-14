use crate::config::Plan;
use crate::system::{Real, System};
use crate::{need, Error, Result};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::fs;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Marker {
    pub pid: u32,
    pub start_time: u64,
    pub boot_id: String,
}

pub fn marker(raw: &str) -> Result<Marker> {
    let marker: Marker = serde_json::from_str(raw)
        .map_err(|_| Error("Invalid readiness marker\nНекорректный маркер готовности"))?;
    need(
        marker.pid > 1 && marker.pid <= i32::MAX as u32 && marker.start_time > 0,
        "No run identifier for the ready client\nНет идентификатора запуска готового клиента",
    )?;
    Ok(marker)
}

pub fn account(raw: &str) -> Result<u32> {
    let rows: Vec<_> = raw
        .lines()
        .filter(|l| l.split(':').next() == Some("aegis-gateway"))
        .collect();
    need(
        rows.len() == 1,
        "A separate aegis-gateway user is required\nНужен отдельный пользователь aegis-gateway",
    )?;
    let uid = rows[0]
        .split(':')
        .nth(2)
        .and_then(|v| v.parse::<u32>().ok())
        .ok_or(Error("Invalid client UID\nНекорректный UID клиента"))?;
    need(
        uid != 0
            && !raw.lines().any(|l| {
                l.split(':').next() != Some("aegis-gateway")
                    && l.split(':').nth(2).and_then(|v| v.parse::<u32>().ok()) == Some(uid)
            }),
        "Client UID must be non-zero and dedicated\nUID клиента должен быть ненулевым и отдельным",
    )?;
    Ok(uid)
}

pub fn start_time(raw: &str) -> Result<u64> {
    raw.rsplit_once(") ")
        .and_then(|(_, tail)| tail.split_whitespace().nth(19))
        .and_then(|v| v.parse().ok())
        .ok_or(Error(
            "Client start time was not read\nНе прочитано время запуска клиента",
        ))
}

pub fn sockets(raw: &str, uid: u32, port: u16, tcp: bool) -> Result<BTreeSet<String>> {
    let mut result = BTreeSet::new();
    for line in raw.lines().skip(1) {
        let fields: Vec<_> = line.split_whitespace().collect();
        need(
            fields.len() >= 10,
            "Invalid socket list\nНекорректный список сокетов",
        )?;
        if fields[1] == format!("00000000:{port:04X}")
            && fields[3] == if tcp { "0A" } else { "07" }
            && fields[7].parse::<u32>().ok() == Some(uid)
        {
            result.insert(format!("socket:[{}]", fields[9]));
        }
    }
    need(
        result.len() == 1,
        "No single TCP/UDP listener for the client\nНет единственного TCP/UDP listener клиента",
    )?;
    Ok(result)
}

/// Причина, если procd не держит процесс клиента: падения исчерпали respawn или идёт пауза перед
/// перезапуском. Сторож клиента не перезапускает, но status и журнал сторожа называют причину.
pub const CLIENT_DOWN: &str =
    "Client is not running under procd: restarts are exhausted or a restart pause is in progress\nКлиент не запущен procd: перезапуски исчерпаны или идёт пауза перед перезапуском";

/// Экземпляр client службы aegis объявлен, но не работает. Нет сведений — не утверждаем.
pub fn client_down(services: &serde_json::Value) -> bool {
    services["aegis"]["instances"]["client"]
        .get("running")
        .is_some_and(|running| running != true)
}

pub fn ready(plan: &Plan) -> Result<()> {
    local(plan).map_err(|error| {
        let services = Real
            .run(
                "ubus",
                &["call", "service", "list", "{\"name\":\"aegis\"}"],
                None,
            )
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok());
        match services {
            Some(services) if client_down(&services) => Error(CLIENT_DOWN),
            _ => error,
        }
    })
}

fn local(plan: &Plan) -> Result<()> {
    let mut sys = Real;
    let marker = marker(&crate::system::read_marker(
        "/var/run/aegis/client/ready.json",
        plan.uid,
    )?)?;
    let pid = marker.pid;
    let root = format!("/proc/{pid}");
    need(
        marker.start_time == start_time(&sys.read(&format!("{root}/stat"))?)?,
        "Readiness belongs to a different run\nГотовность относится к другому запуску",
    )?;
    need(
        marker.boot_id == sys.read("/proc/sys/kernel/random/boot_id")?.trim(),
        "Readiness belongs to a different boot\nГотовность относится к другой загрузке",
    )?;
    need(
        fs::read_link(format!("{root}/exe")).ok().as_deref()
            == Some(std::path::Path::new("/usr/sbin/aegis-client")),
        "PID does not belong to the installed client\nPID не принадлежит установленному клиенту",
    )?;
    let status = sys.read(&format!("{root}/status"))?;
    let uids: Vec<_> = status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .ok_or(Error("No process UID\nНет UID процесса"))?
        .split_whitespace()
        .map(|v| v.parse::<u32>().ok())
        .collect();
    need(
        uids == vec![Some(plan.uid); 4],
        "Client is running under a different UID\nКлиент запущен под другим UID",
    )?;
    let mut expected = sockets(&sys.read("/proc/net/tcp")?, plan.uid, plan.port, true)?;
    expected.extend(sockets(
        &sys.read("/proc/net/udp")?,
        plan.uid,
        plan.port,
        false,
    )?);
    let fds = fs::read_dir(format!("{root}/fd"))
        .map_err(|_| Error("Client descriptors were not read\nНе прочитаны дескрипторы клиента"))?;
    for entry in fds {
        let entry = entry
            .map_err(|_| Error("Client descriptor was not read\nНе прочитан дескриптор клиента"))?;
        if let Ok(link) = fs::read_link(entry.path()) {
            expected.remove(link.to_string_lossy().as_ref());
        }
    }
    need(
        expected.is_empty(),
        "Listener does not belong to the ready process\nListener не принадлежит готовому процессу",
    )?;
    need(
        marker.start_time == start_time(&sys.read(&format!("{root}/stat"))?)?,
        "Client changed during the check\nКлиент сменился при проверке",
    )
}
