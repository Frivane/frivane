//! Долгие действия страницы LuCI. rpcd ждёт ответ не дольше 30 секунд,
//! поэтому действие продолжается отдельным процессом, а страница читает итог.
use crate::{commands, enroll, protection, Result, SELF};
use serde_json::{json, Value};
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};

const PARENT: &str = "/var/run/aegis";
const LOCK: &str = "/var/run/aegis/job.lock";
const STATE: &str = "/var/run/aegis/job.json";
const LIMIT: u64 = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Resume,
    Enable,
    Disable,
}

impl Action {
    pub fn name(self) -> &'static str {
        match self {
            Self::Resume => "resume",
            Self::Enable => "enable",
            Self::Disable => "disable",
        }
    }

    fn parse(name: &OsStr) -> Option<Self> {
        [Self::Resume, Self::Enable, Self::Disable]
            .into_iter()
            .find(|action| name == action.name())
    }

    fn execute(self) -> Result<()> {
        match self {
            Self::Resume => enroll::run(true),
            Self::Enable => protection::enable(),
            Self::Disable => protection::disable(),
        }
    }
}

fn private(path: &str) -> Result<File> {
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    let info = file.metadata()?;
    if !info.is_file() || info.uid() != 0 || info.nlink() != 1 || info.mode() & 0o077 != 0 {
        return Err("Unsafe action state file.\nНебезопасный файл состояния действия.".into());
    }
    Ok(file)
}

fn parent() -> Result<()> {
    // Тот же каталог, что у шлюза: root, без записи другим пользователям.
    if let Err(error) = fs::create_dir(PARENT) {
        if error.kind() != std::io::ErrorKind::AlreadyExists {
            return Err(error.into());
        }
    } else {
        fs::set_permissions(PARENT, fs::Permissions::from_mode(0o700))?;
    }
    let info = Path::new(PARENT).symlink_metadata()?;
    if !info.is_dir() || info.uid() != 0 || info.mode() & 0o022 != 0 {
        return Err("Unsafe state directory.\nНебезопасный каталог состояния.".into());
    }
    Ok(())
}

fn locked(file: &impl AsFd) -> bool {
    // SAFETY: дескриптор жив в течение вызова; меняется только его flock.
    let code = unsafe { libc::flock(file.as_fd().as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    code == 0
}

fn record(action: Action, state: &str, message: &str) -> Result<()> {
    let next = format!("{STATE}.next");
    // Остаток оборванной записи: каталог доступен на запись только root.
    if let Err(error) = fs::remove_file(&next) {
        if error.kind() != std::io::ErrorKind::NotFound {
            return Err(error.into());
        }
    }
    let mut file = private(&next)?;
    let value = json!({"name": action.name(), "state": state, "message": message});
    file.write_all(value.to_string().as_bytes())?;
    fs::rename(&next, STATE)?;
    Ok(())
}

/// Запускает действие отдельным процессом. false — другое действие ещё идёт.
pub fn start(action: Action) -> Result<bool> {
    parent()?;
    let lock = private(LOCK)?;
    if !locked(&lock) {
        return Ok(false);
    }
    record(action, "running", "")?;
    let mut command = Command::new(SELF);
    commands::prepare(&mut command);
    // Ребёнок наследует взятый замок через stdin: замок живёт ровно столько,
    // сколько само действие, даже если rpcd уже закончил этот процесс.
    let child = command
        .args(["job", action.name()])
        .stdin(Stdio::from(lock))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn();
    if child.is_err() {
        record(
            action,
            "failed",
            "The action was not started.\nНе запущено действие.",
        )?;
        return Err("The action was not started.\nНе запущено действие.".into());
    }
    Ok(true)
}

/// Внутренняя команда: принимает только замок от `start`.
pub fn run(name: &OsStr) -> Result<()> {
    let action = Action::parse(name).ok_or("Unknown action.\nНеизвестное действие.")?;
    let input = std::io::stdin();
    let own = File::from(input.as_fd().try_clone_to_owned()?).metadata()?;
    let expected = Path::new(LOCK).symlink_metadata()?;
    if own.dev() != expected.dev() || own.ino() != expected.ino() || !locked(&input) {
        return Err("This command is called only by the management page.\nЭта команда вызывается только страницей управления.".into());
    }
    match action.execute() {
        Ok(()) => record(action, "done", ""),
        Err(error) => {
            record(action, "failed", &error.to_string())?;
            Err(error)
        }
    }
}

/// Последнее действие. Запись «running» без замка означает обрыв.
pub fn latest() -> Result<Value> {
    if Path::new(STATE).symlink_metadata().is_err() {
        return Ok(Value::Null);
    }
    let mut text = String::new();
    private(STATE)?.take(LIMIT).read_to_string(&mut text)?;
    let free = locked(&private(LOCK)?);
    Ok(settle(
        serde_json::from_str(&text)
            .map_err(|_| "The action state could not be read.\nНе прочитано состояние действия.")?,
        free,
    ))
}

fn settle(mut value: Value, free: bool) -> Value {
    if free && value["state"] == "running" {
        value["state"] = "interrupted".into();
    }
    value
}

#[cfg(test)]
#[path = "../tests/unit/jobs.rs"]
mod tests;
