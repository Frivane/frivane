use crate::{need, refused};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub(crate) const AUTO_UNITS: &[&str] = &[
    "aegis-auto-gateway-boot-fence.service",
    "aegis-auto-gateway-boot-recover.service",
    "aegis-auto-config.service",
    "aegis-auto-guardian.service",
    "aegis-auto-guardian-watchdog.service",
    "aegis-auto-terminal-observer.service",
    "aegis-auto-terminal-transition.service",
    "aegis-auto-capture-topology.service",
    "aegis-auto-witness-topology.service",
    "aegis-auto-trace-rollback-actor.service",
    "aegis-auto-trace-rollback.timer",
    "aegis-auto-trace-rollback.service",
];
pub(crate) const PREFIXES: &[&str] = &[
    "aegis-auto@",
    "aegis-auto-terminal-a@",
    "aegis-auto-terminal-b@",
];

pub(crate) trait Observer {
    fn run(&mut self, arguments: &[&str]) -> io::Result<String>;
}

pub(crate) struct Systemd {
    until: Instant,
}

impl Systemd {
    pub(crate) fn new() -> Self {
        Self {
            until: Instant::now() + Duration::from_secs(60),
        }
    }
}

impl Observer for Systemd {
    fn run(&mut self, arguments: &[&str]) -> io::Result<String> {
        need(Instant::now() < self.until)?;
        let mut child = Command::new("/usr/bin/systemctl")
            .args(arguments)
            .env_clear()
            .env("LC_ALL", "C")
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let result = (|| {
            let mut output = child.stdout.take().ok_or_else(refused)?;
            let fd = output.as_raw_fd();
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            need(
                flags >= 0
                    && unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } == 0,
            )?;
            let until = self.until.min(Instant::now() + Duration::from_secs(5));
            let mut bytes = Vec::new();
            let mut exited = None;
            loop {
                let mut buffer = [0; 4096];
                match output.read(&mut buffer) {
                    Ok(0) if exited.is_some() => break,
                    Ok(count) => bytes.extend_from_slice(&buffer[..count]),
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    Err(error) => return Err(error),
                }
                need(bytes.len() <= 65536 && Instant::now() < until)?;
                if exited.is_none() {
                    exited = child.try_wait()?;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            need(exited.is_some_and(|status| status.success()))?;
            String::from_utf8(bytes).map_err(|_| refused())
        })();
        if result.is_err() {
            let _ = child.kill();
        }
        let _ = child.wait();
        result
    }
}

pub(crate) fn quiet(unit: &str, raw: &str) -> io::Result<()> {
    need(raw.is_ascii() && raw.len() <= 4096)?;
    let mut properties = BTreeMap::new();
    for line in raw.lines() {
        let (key, value) = line.split_once('=').ok_or_else(refused)?;
        need(properties.insert(key, value).is_none())?;
    }
    let mut expected = BTreeSet::from(["Id", "LoadState", "ActiveState", "SubState"]);
    if !unit.ends_with(".timer") {
        expected.extend([
            "MainPID",
            "ControlPID",
            "ControlGroup",
            "NFileDescriptorStore",
        ]);
        need(
            ["MainPID", "ControlPID", "NFileDescriptorStore"]
                .iter()
                .all(|key| properties.get(key) == Some(&"0"))
                && properties.get("ControlGroup") == Some(&""),
        )?;
    }
    need(properties.keys().copied().collect::<BTreeSet<_>>() == expected)?;
    need(
        properties["Id"] == unit
            && matches!(properties["LoadState"], "loaded" | "not-found")
            && matches!(
                (properties["ActiveState"], properties["SubState"]),
                ("inactive", "dead") | ("failed", "failed")
            ),
    )
}

fn show_properties(service: bool) -> &'static [&'static str] {
    if service {
        &[
            "Id",
            "LoadState",
            "ActiveState",
            "SubState",
            "MainPID",
            "ControlPID",
            "ControlGroup",
            "NFileDescriptorStore",
        ]
    } else {
        &["Id", "LoadState", "ActiveState", "SubState"]
    }
}

fn show_blocks(raw: &str) -> io::Result<Vec<&str>> {
    need(raw.is_ascii() && !raw.is_empty() && raw.len() <= 65536)?;
    let text = raw.trim_end_matches('\n');
    need(!text.is_empty())?;
    let blocks: Vec<&str> = text.split("\n\n").collect();
    need(!blocks.is_empty() && blocks.iter().all(|block| !block.is_empty()))?;
    Ok(blocks)
}

fn block_id(block: &str) -> io::Result<&str> {
    let mut id = None;
    for line in block.lines() {
        if let Some(value) = line.strip_prefix("Id=") {
            need(id.replace(value).is_none())?;
        }
    }
    id.ok_or_else(refused)
}

/// One `systemctl show` for every unit that shares a property set.
/// A process per unit repeated this admission before each inverse mutation.
fn show_group(observer: &mut impl Observer, units: &[&str], service: bool) -> io::Result<()> {
    if units.is_empty() {
        return Ok(());
    }
    need(units.iter().all(|unit| {
        !unit.is_empty() && !unit.starts_with('-') && unit.ends_with(".timer") != service
    }))?;
    let mut args = Vec::with_capacity(2 + units.len() + 16);
    args.push("show");
    args.push("--no-pager");
    args.extend_from_slice(units);
    for property in show_properties(service) {
        args.push("-p");
        args.push(property);
    }
    let raw = observer.run(&args)?;
    let blocks = show_blocks(&raw)?;
    need(blocks.len() == units.len())?;
    let mut found = BTreeSet::new();
    for block in blocks {
        let id = block_id(block)?;
        need(units.contains(&id) && found.insert(id))?;
        quiet(id, block)?;
    }
    need(found.len() == units.len())
}

fn instance(unit: &str) -> bool {
    PREFIXES.iter().any(|prefix| {
        unit.strip_prefix(prefix)
            .and_then(|tail| tail.strip_suffix(".service"))
            .is_some_and(|token| {
                token.len() == 64
                    && token
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
    })
}

/// The explicit role keeps its own client, guard, monitor and DHCP units live,
/// and the DHCP pin timer queues a job every five seconds. Those writers contend
/// for the held locks; only an AUTO actor may not be about to start.
pub(crate) fn jobs(raw: &str) -> io::Result<()> {
    need(raw.is_ascii() && raw.len() <= 65536)?;
    let mut seen = BTreeSet::new();
    for line in raw.lines() {
        let fields = line.split_ascii_whitespace().collect::<Vec<_>>();
        need(fields.len() == 4 && fields[0].parse::<u64>().is_ok() && seen.insert(fields[0]))?;
        let unit = fields[1];
        need(
            !AUTO_UNITS.contains(&unit) && !PREFIXES.iter().any(|prefix| unit.starts_with(prefix)),
        )?;
    }
    Ok(())
}

pub(crate) fn observe(observer: &mut impl Observer) -> io::Result<()> {
    let raw = observer.run(&[
        "list-units",
        "--all",
        "--plain",
        "--no-legend",
        "--no-pager",
        "aegis-auto@*.service",
        "aegis-auto-terminal-a@*.service",
        "aegis-auto-terminal-b@*.service",
    ])?;
    need(raw.is_ascii() && raw.len() <= 65536)?;
    let mut seen = BTreeSet::new();
    let mut services = Vec::new();
    for line in raw.lines() {
        let fields = line.split_ascii_whitespace().collect::<Vec<_>>();
        need(fields.len() >= 4 && instance(fields[0]) && seen.insert(fields[0]))?;
        services.push(fields[0]);
    }
    for unit in AUTO_UNITS
        .iter()
        .copied()
        .filter(|unit| !unit.ends_with(".timer"))
    {
        need(seen.insert(unit))?;
        services.push(unit);
    }
    show_group(observer, &services, true)?;
    let timers: Vec<&str> = AUTO_UNITS
        .iter()
        .copied()
        .filter(|unit| unit.ends_with(".timer"))
        .collect();
    for unit in &timers {
        need(seen.insert(*unit))?;
    }
    show_group(observer, &timers, false)?;
    jobs(&observer.run(&["list-jobs", "--no-legend", "--plain", "--no-pager"])?)
}

#[cfg(test)]
pub(crate) fn show_units<'a>(arguments: &'a [&str]) -> Vec<&'a str> {
    arguments
        .iter()
        .copied()
        .skip(1)
        .take_while(|argument| *argument != "-p")
        .filter(|argument| !argument.starts_with('-'))
        .collect()
}

#[cfg(test)]
pub(crate) fn quiet_show(arguments: &[&str], live: Option<&str>) -> io::Result<String> {
    let units = show_units(arguments);
    need(!units.is_empty())?;
    let mut blocks = Vec::with_capacity(units.len());
    for unit in units {
        let mut body =
            format!("Id={unit}\nLoadState=loaded\nActiveState=inactive\nSubState=dead\n");
        if !unit.ends_with(".timer") {
            body.push_str("MainPID=0\nControlPID=0\nControlGroup=\nNFileDescriptorStore=0\n");
        }
        if live == Some(unit) {
            body = if unit.ends_with(".timer") {
                body.replace("ActiveState=inactive", "ActiveState=active")
                    .replace("SubState=dead", "SubState=waiting")
            } else {
                body.replace("MainPID=0", "MainPID=42")
            };
        }
        blocks.push(body);
    }
    // Each block already ends in a newline, so one extra newline is the blank line
    // systemctl prints between units.
    Ok(blocks.join("\n"))
}

#[cfg(test)]
#[path = "tests/systemd_tests.rs"]
mod tests;
