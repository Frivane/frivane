//! Снимок действующих dnsmasq и владельцев их INET-сокетов из procfs.
use crate::{need, Error, Result};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

fn failure<T>(result: std::io::Result<T>) -> Result<T> {
    result.map_err(|_| Error("dnsmasq processes or sockets are not confirmed\nНе подтверждены процессы или сокеты dnsmasq"))
}

#[derive(Clone, Copy)]
struct Owner {
    uid: u32,
    /// Слушающий сокет самой службы, а не исходящий запрос.
    listener: bool,
}

/// dnsmasq открывает порты DNS и DHCP от root и только потом сбрасывает права.
/// Запросы наружу он отправляет с других сокетов, уже от своего UID.
fn listener(family: &str, local: &str, state: &str) -> bool {
    let port = local
        .rsplit_once(':')
        .and_then(|(_, port)| u16::from_str_radix(port, 16).ok());
    if family.starts_with("tcp") {
        state == "0A" && port == Some(53)
    } else {
        // Неподключённый UDP-сокет на порту DNS, DHCPv4 или DHCPv6.
        state == "07" && port.is_some_and(|port| [53, 67, 547].contains(&port))
    }
}

fn owners(proc: &Path) -> Result<BTreeMap<u64, Owner>> {
    let mut owners = BTreeMap::new();
    for family in ["tcp", "tcp6", "udp", "udp6"] {
        let raw = failure(fs::read_to_string(proc.join(format!("net/{family}"))))?;
        for line in raw.lines().skip(1) {
            let cols: Vec<_> = line.split_whitespace().collect();
            let inode = cols
                .get(9)
                .and_then(|v| v.parse::<u64>().ok())
                .ok_or(Error("No socket inode\nНет inode сокета"))?;
            let uid = cols
                .get(7)
                .and_then(|v| v.parse::<u32>().ok())
                .ok_or(Error("Socket UID is unknown\nНеизвестен UID сокета"))?;
            let owner = Owner {
                uid,
                listener: listener(family, cols[1], cols[3]),
            };
            if inode != 0 {
                need(
                    owners.insert(inode, owner).is_none(),
                    "Ambiguous socket owner\nНеоднозначный владелец сокета",
                )?;
            }
        }
    }
    Ok(owners)
}

fn sockets(
    proc: &Path,
    pid: u32,
    owners: &BTreeMap<u64, Owner>,
    non_inet: &BTreeSet<u64>,
) -> Result<Vec<Owner>> {
    let mut found = Vec::new();
    for fd in failure(fs::read_dir(proc.join(format!("{pid}/fd"))))? {
        let target = failure(fs::read_link(failure(fd)?.path()))?;
        let text = target.to_string_lossy();
        if let Some(inode) = text
            .strip_prefix("socket:[")
            .and_then(|s| s.strip_suffix(']'))
        {
            let inode = inode
                .parse::<u64>()
                .map_err(|_| Error("Socket inode is unknown\nНеизвестен inode сокета"))?;
            // AF_UNIX/NETLINK/PACKET не создают собственный внешний TCP/UDP DNS.
            if let Some(owner) = owners.get(&inode) {
                found.push(*owner);
            } else {
                need(
                    non_inet.contains(&inode),
                    "dnsmasq socket family or owner is unknown\nНеизвестны семейство или владелец сокета dnsmasq",
                )?;
            }
        }
    }
    Ok(found)
}

/// Под нагрузкой сокет запроса живёт миллисекунды и может исчезнуть между
/// чтением таблицы и дескрипторов. Повтор требует целого согласованного снимка.
pub fn snapshot() -> Result<Value> {
    let take = || snapshot_at(Path::new("/proc"), Path::new("/usr/sbin/dnsmasq"));
    for _ in 0..9 {
        if let Ok(snapshot) = take() {
            return Ok(snapshot);
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    take()
}

/// Состав резолверов без сокетов отдельных запросов и без потомков, которых
/// dnsmasq создаёт на время одного запроса TCP: они меняются всё время.
pub fn processes(snapshot: &Value) -> Vec<(Value, Value)> {
    let rows = snapshot.as_array().map(Vec::as_slice).unwrap_or_default();
    let resolver = |pid: &Value| rows.iter().any(|row| row["pid"] == *pid);
    rows.iter()
        .filter(|row| {
            let parents = row["parents"].as_array();
            !parents.is_some_and(|parents| parents.iter().any(resolver))
        })
        .map(|row| (row["pid"].clone(), row["parents"].clone()))
        .collect()
}

fn snapshot_at(proc: &Path, binary: &Path) -> Result<Value> {
    let expected = failure(fs::metadata(binary))?;
    let owners = owners(proc)?;
    let non_inet = non_inet_sockets(proc)?;
    let mut instances = Vec::new();
    for entry in failure(fs::read_dir(proc))? {
        let entry = failure(entry)?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        let path = entry.path();
        let Ok(comm) = fs::read_to_string(path.join("comm")) else {
            continue;
        };
        // comm у ujail и скриптов тоже бывает dnsmasq. И наоборот, настоящий
        // процесс резолвера нельзя пропустить только из-за изменения comm.
        let executable = fs::metadata(path.join("exe"));
        let actual = executable
            .as_ref()
            .is_ok_and(|exe| exe.dev() == expected.dev() && exe.ino() == expected.ino());
        if !actual {
            if comm.trim() == "dnsmasq" {
                failure(executable)?;
                need(
                    sockets(proc, pid, &owners, &non_inet)?.is_empty(),
                    "INET socket belongs to an unknown process named dnsmasq\nINET-сокет принадлежит неизвестному процессу с именем dnsmasq",
                )?;
            }
            continue;
        }
        let net = failure(fs::read_link(path.join("ns/net")))?;
        need(
            net == failure(fs::read_link(proc.join("self/ns/net")))?,
            "dnsmasq is in a different netns\ndnsmasq находится в другом netns",
        )?;
        let status = failure(fs::read_to_string(path.join("status")))?;
        let (listeners, others): (Vec<_>, Vec<_>) = sockets(proc, pid, &owners, &non_inet)?
            .into_iter()
            .partition(|socket| socket.uid == 0 && socket.listener);
        instances.push(json!({
            "pid": pid,
            "parents": parents(proc, pid)?,
            "uids": parse_uids(&status)?,
            "listeners": listeners.len(),
            "socket_uids": others.iter().map(|socket| socket.uid).collect::<Vec<_>>(),
        }));
    }
    Ok(json!(instances))
}

pub fn parse_uids(status: &str) -> Result<Vec<u32>> {
    let values = status
        .lines()
        .find_map(|s| s.strip_prefix("Uid:"))
        .ok_or(Error(
            "dnsmasq process UID is unknown\nНеизвестен UID процесса dnsmasq",
        ))?;
    let uids: Vec<u32> = values
        .split_whitespace()
        .map(|s| {
            s.parse::<u32>().map_err(|_| {
                Error("dnsmasq process UID is unknown\nНеизвестен UID процесса dnsmasq")
            })
        })
        .collect::<Result<_>>()?;
    need(
        uids.len() == 4,
        "Incomplete dnsmasq process UID\nНеполный UID процесса dnsmasq",
    )?;
    Ok(uids)
}

pub fn verify(snapshot: &Value, services: &Value, uid: u32) -> Result<()> {
    let processes = snapshot.as_array().ok_or(Error(
        "No dnsmasq process snapshot\nНет снимка процессов dnsmasq",
    ))?;
    need(
        !processes.is_empty(),
        "No running dnsmasq\nНет действующих dnsmasq",
    )?;
    let mut actual = BTreeSet::new();
    for instance in processes {
        let pid = instance["pid"]
            .as_u64()
            .filter(|v| *v > 0)
            .ok_or(Error("No dnsmasq PID\nНет PID dnsmasq"))?;
        need(
            actual.insert(pid),
            "Duplicate dnsmasq PID\nПовторный PID dnsmasq",
        )?;
        for key in ["uids", "socket_uids"] {
            let values = instance[key]
                .as_array()
                .ok_or(Error("Unknown dnsmasq owner\nНеизвестный владелец dnsmasq"))?;
            // Пока запросов нет, у dnsmasq открыты только слушающие сокеты.
            let idle = key == "socket_uids" && instance["listeners"].as_u64() > Some(0);
            need(
                (idle || !values.is_empty())
                    && (key != "uids" || values.len() == 4)
                    && values.iter().all(|v| v.as_u64() == Some(uid.into())),
                "dnsmasq process or INET socket UID differs from the dedicated UID\nUID процесса или INET-сокета dnsmasq отличается от выделенного UID",
            )?;
        }
    }
    let instances = services["dnsmasq"]["instances"].as_object().ok_or(Error(
        "No dnsmasq instances in procd\nНет экземпляров dnsmasq в procd",
    ))?;
    let mut registered = BTreeSet::new();
    for instance in instances.values() {
        need(
            instance["running"] == true,
            "dnsmasq instance is not ready\nЭкземпляр dnsmasq не готов",
        )?;
        let pid = instance["pid"].as_u64().ok_or(Error(
            "dnsmasq PID in procd is unknown\nНеизвестен PID dnsmasq в procd",
        ))?;
        need(
            pid > 1 && registered.insert(pid),
            "Ambiguous dnsmasq PID in procd\nНеоднозначный PID dnsmasq в procd",
        )?;
    }
    registered_processes(processes, &registered)
}

fn registered_processes(processes: &[Value], registered: &BTreeSet<u64>) -> Result<()> {
    let mut matched = BTreeSet::new();
    for process in processes {
        let roots: Vec<_> = registered
            .iter()
            .filter(|pid| {
                process["pid"].as_u64() == Some(**pid)
                    || process["parents"].as_array().is_some_and(|parents| {
                        parents.iter().any(|parent| parent.as_u64() == Some(**pid))
                    })
            })
            .collect();
        need(
            roots.len() == 1,
            "Running dnsmasq is not tied to a single procd instance\nДействующий dnsmasq не связан с единственным экземпляром procd",
        )?;
        matched.insert(*roots[0]);
    }
    need(
        matched == *registered,
        "Not all procd instances are confirmed by dnsmasq processes\nНе все экземпляры procd подтверждены процессами dnsmasq",
    )
}

// procd может хранить PID оболочки ujail. Проверяем настоящую цепочку PPid,
// а UID и INET-сокеты всё равно берём у самого dnsmasq, не у оболочки.
fn parents(proc: &Path, mut pid: u32) -> Result<Vec<u32>> {
    let mut seen = BTreeSet::from([pid]);
    let mut parents = Vec::new();
    for _ in 0..32 {
        let raw = failure(fs::read_to_string(proc.join(format!("{pid}/status"))))?;
        pid = raw
            .lines()
            .find_map(|line| line.strip_prefix("PPid:"))
            .and_then(|value| value.trim().parse::<u32>().ok())
            .ok_or(Error(
                "dnsmasq parent is unknown\nНеизвестен родитель dnsmasq",
            ))?;
        if pid <= 1 {
            return Ok(parents);
        }
        need(
            seen.insert(pid),
            "dnsmasq parent loop\nЦикл родителей dnsmasq",
        )?;
        parents.push(pid);
    }
    Err(Error(
        "dnsmasq parent chain is too long\nСлишком длинная цепочка родителей dnsmasq",
    ))
}

fn non_inet_sockets(proc: &Path) -> Result<BTreeSet<u64>> {
    let mut inodes = BTreeSet::new();
    // В этих семействах нет внешних TCP/UDP запросов. Любое неизвестное
    // семейство или исчезновение строки во время снимка вызывает отказ.
    for (name, column) in [("unix", 6), ("netlink", 9), ("packet", 8)] {
        let raw = failure(fs::read_to_string(proc.join(format!("net/{name}"))))?;
        for line in raw.lines().skip(1) {
            let inode = line
                .split_whitespace()
                .nth(column)
                .and_then(|v| v.parse::<u64>().ok())
                .ok_or(Error(
                    "No inode for the dnsmasq service socket\nНет inode служебного сокета dnsmasq",
                ))?;
            inodes.insert(inode);
        }
    }
    // Перед выдачей адреса DHCP dnsmasq три секунды проверяет его через ICMP.
    // Номер протокола ядро пишет на месте порта. Другие raw-сокеты неизвестны.
    for (name, protocol) in [("raw", ":0001"), ("raw6", ":003A")] {
        let raw = failure(fs::read_to_string(proc.join(format!("net/{name}"))))?;
        for line in raw.lines().skip(1) {
            let cols: Vec<_> = line.split_whitespace().collect();
            if cols.get(1).is_some_and(|local| local.ends_with(protocol)) {
                let inode = cols.get(9).and_then(|v| v.parse::<u64>().ok());
                inodes.insert(inode.ok_or(Error(
                    "No inode for the dnsmasq service socket\nНет inode служебного сокета dnsmasq",
                ))?);
            }
        }
    }
    Ok(inodes)
}

#[cfg(test)]
#[path = "../tests/unit/resolver_proc.rs"]
mod tests;
