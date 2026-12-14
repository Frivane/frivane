//! Ответы странице LuCI через модуль rpcd. Приглашение приходит только в stdin:
//! его нет ни в аргументах процесса, ни в ответах, ни в журнале.
use crate::enroll::{self, Setup};
use crate::job::{self, Action};
use crate::{commands, Result, CLIENT};
use aegis_openwrt_gateway::{controller, system};
use serde_json::{json, Value};
use std::ffi::OsStr;
use std::io::Read;
use std::process::Command;
use std::time::Duration;
use zeroize::{Zeroize, Zeroizing};

/// uhttpd принимает через ubus не больше 64 КиБ на запрос.
const INPUT: usize = 64 * 1024;

/// Отказ с кодом, который страница переводит на язык человека.
struct Refusal {
    code: &'static str,
    detail: String,
}

fn refuse(code: &'static str, detail: impl ToString) -> Refusal {
    Refusal {
        code,
        detail: detail.to_string(),
    }
}

type Answer = std::result::Result<Value, Refusal>;

pub fn list() -> Result<()> {
    println!(
        "{}",
        json!({
            "status": {},
            "invite": {"invitation": "String"},
            "resume": {},
            "enable": {},
            "disable": {"allow_direct": true}
        })
    );
    Ok(())
}

pub fn call(method: &OsStr) -> Result<()> {
    let mut raw = Zeroizing::new(Vec::new());
    std::io::stdin()
        .take(INPUT as u64 + 1)
        .read_to_end(&mut raw)?;
    let answer = if raw.len() > INPUT {
        Err(refuse(
            "too_large",
            "The request is too large.\nЗапрос слишком велик.",
        ))
    } else {
        match method.to_str() {
            Some("status") => Ok(status()),
            Some("invite") => invite(&raw),
            Some("resume") => start(Action::Resume),
            Some("enable") => enable(),
            Some("disable") => disable(&raw),
            _ => return Err("Unknown method.\nНеизвестный метод.".into()),
        }
    };
    // Отказ — обычный ответ: код завершения rpcd превратил бы в ошибку без причины.
    println!(
        "{}",
        answer.unwrap_or_else(|refusal| json!({
            "ok": false, "code": refusal.code, "detail": refusal.detail
        }))
    );
    Ok(())
}

fn gateway() -> (&'static str, &'static str) {
    let report = system::Lock::acquire().and_then(|_lock| controller::status(&mut system::Real));
    match report {
        Ok(report) => (report.status, report.reason),
        // Неизвестное состояние никогда не показывается как защита.
        Err(error) => ("error", error.0),
    }
}

fn enabled() -> Option<bool> {
    let mut command = Command::new("/sbin/uci");
    command.args(["-q", "get", "aegis.main.enabled"]);
    match commands::execute(command, Duration::from_secs(5), 16)
        .ok()?
        .trim()
    {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    }
}

fn version() -> Option<String> {
    let mut command = Command::new(CLIENT);
    command.arg("--version");
    let text = commands::execute(command, Duration::from_secs(5), 256).ok()?;
    text.split_whitespace().nth(1).map(str::to_owned)
}

fn status() -> Value {
    let (protection, reason) = gateway();
    let setup = match enroll::setup() {
        Ok(Setup::None) => "none",
        Ok(Setup::Pending) => "pending",
        Ok(Setup::Ready) => "ready",
        Err(_) => "error",
    };
    json!({
        "ok": true,
        "protection": protection,
        "reason": reason,
        "enabled": enabled(),
        "setup": setup,
        "job": job::latest().unwrap_or(json!({"name": "", "state": "unknown", "message": ""})),
        "version": version(),
    })
}

fn start(action: Action) -> Answer {
    match job::start(action) {
        Ok(true) => Ok(json!({"ok": true})),
        Ok(false) => Err(refuse(
            "busy",
            "The previous action has not finished yet.\nПредыдущее действие ещё не закончено.",
        )),
        Err(error) => Err(refuse("failed", error)),
    }
}

/// Достаёт приглашение и стирает остальные копии разобранного запроса.
fn invitation(raw: &[u8]) -> std::result::Result<Zeroizing<Vec<u8>>, Refusal> {
    let mut value: Value = serde_json::from_slice(raw)
        .map_err(|_| refuse("invalid", "Invalid request.\nНекорректный запрос."))?;
    let Some(Value::String(text)) = value.get_mut("invitation") else {
        return Err(refuse(
            "invalid",
            "The request has no invitation.\nВ запросе нет приглашения.",
        ));
    };
    let bytes = Zeroizing::new(text.trim().as_bytes().to_vec());
    text.zeroize();
    if bytes.is_empty() {
        return Err(refuse(
            "invalid",
            "The request has no invitation.\nВ запросе нет приглашения.",
        ));
    }
    Ok(bytes)
}

fn invite(raw: &[u8]) -> Answer {
    let bytes = invitation(raw)?;
    crate::invitation::parse(&bytes).map_err(|error| refuse("invalid", error))?;
    match enroll::setup() {
        Ok(Setup::None) => {}
        Ok(_) => {
            return Err(refuse(
                "already_started",
                "Setup has already started.\nНастройка уже начата.",
            ))
        }
        Err(error) => return Err(refuse("failed", error)),
    }
    enroll::accept(&bytes).map_err(|error| refuse("failed", error))?;
    start(Action::Resume)
}

fn enable() -> Answer {
    match enroll::setup() {
        Ok(Setup::Ready) => start(Action::Enable),
        Ok(_) => Err(refuse(
            "no_invitation",
            "The invitation must be accepted first.\nСначала нужно принять приглашение.",
        )),
        Err(error) => Err(refuse("failed", error)),
    }
}

fn confirmed(raw: &[u8]) -> bool {
    serde_json::from_slice::<Value>(raw).is_ok_and(|value| value["allow_direct"] == true)
}

fn disable(raw: &[u8]) -> Answer {
    if !confirmed(raw) {
        return Err(refuse(
            "confirm",
            "Turning off lets home devices reach the internet directly, bypassing the tunnel.\nВыключение открывает домашним устройствам прямой выход мимо туннеля.",
        ));
    }
    start(Action::Disable)
}

#[cfg(test)]
#[path = "../tests/unit/page.rs"]
mod tests;
