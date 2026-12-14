use crate::{need, Error, Result};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

pub trait System {
    fn resolvers(&mut self) -> Result<serde_json::Value> {
        Err(Error(
            "No confirmed dnsmasq snapshot\nНет подтверждённого снимка dnsmasq",
        ))
    }
    fn read(&mut self, path: &str) -> Result<String>;
    fn private_read(&mut self, path: &str) -> Result<String>;
    fn exists(&self, path: &str) -> bool;
    fn run(&mut self, program: &str, args: &[&str], input: Option<&str>) -> Result<String>;
    fn write_atomic(&mut self, path: &str, data: &str) -> Result<()>;
    fn remove_file(&mut self, path: &str) -> Result<()>;
    fn ready(&mut self, plan: &crate::config::Plan) -> Result<()>;
}

pub struct Real;
impl System for Real {
    fn resolvers(&mut self) -> Result<serde_json::Value> {
        crate::resolver_runtime::snapshot()
    }
    fn read(&mut self, path: &str) -> Result<String> {
        read(path, false)
    }
    fn private_read(&mut self, path: &str) -> Result<String> {
        read(path, true)
    }
    fn exists(&self, path: &str) -> bool {
        Path::new(path).exists()
    }
    fn run(&mut self, program: &str, args: &[&str], input: Option<&str>) -> Result<String> {
        let started = Instant::now();
        let result = run(program, args, input);
        crate::timing::record(
            &crate::timing::label(program, args),
            started,
            result.is_ok(),
        );
        result
    }
    fn write_atomic(&mut self, path: &str, data: &str) -> Result<()> {
        write_atomic(path, data)
    }
    fn remove_file(&mut self, path: &str) -> Result<()> {
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(Error(
                "Could not remove the gateway's own file\nНе удалось удалить собственный файл",
            )),
        }
    }
    fn ready(&mut self, plan: &crate::config::Plan) -> Result<()> {
        let started = Instant::now();
        let result = crate::readiness::ready(plan);
        crate::timing::record("ready", started, result.is_ok());
        result
    }
}

/// Постоянная метка недоступного файла: журнал сторожа показывает, что именно не прочиталось,
/// без внешних строк (имена устройств и PID в сообщение не попадают).
pub fn unreadable(path: &str) -> &'static str {
    match path {
        p if p == crate::policy::INCLUDE => "Could not read system file: fw4 include\nНе удалось прочитать системный файл: включение fw4",
        "/var/run/aegis/gateway-plan.json" => "Could not read system file: gateway plan\nНе удалось прочитать системный файл: план шлюза",
        "/var/run/aegis/client/ready.json" => {
            "Could not read system file: readiness marker\nНе удалось прочитать системный файл: маркер готовности"
        }
        "/etc/passwd" => "Could not read system file: /etc/passwd\nНе удалось прочитать системный файл: /etc/passwd",
        "/etc/os-release" => "Could not read system file: /etc/os-release\nНе удалось прочитать системный файл: /etc/os-release",
        "/etc/aegis/gateway-egress.json" => "Could not read system file: egress addresses\nНе удалось прочитать системный файл: адреса выхода",
        "/etc/aegis/client.toml" => "Could not read system file: client configuration\nНе удалось прочитать системный файл: конфигурация клиента",
        "/proc/net/tcp" | "/proc/net/udp" => {
            "Could not read system file: /proc/net sockets\nНе удалось прочитать системный файл: сокеты /proc/net"
        }
        "/proc/meminfo" | "/proc/sys/kernel/osrelease" | "/proc/sys/kernel/random/boot_id" => {
            "Could not read system file: kernel information\nНе удалось прочитать системный файл: сведения ядра"
        }
        p if p.starts_with("/proc/sys/net/") => {
            "Could not read system file: device sysctl\nНе удалось прочитать системный файл: sysctl устройства"
        }
        p if p.starts_with("/proc/") => "Could not read system file: client process\nНе удалось прочитать системный файл: процесс клиента",
        _ => "Could not read system file\nНе удалось прочитать системный файл",
    }
}

fn read(path: &str, private: bool) -> Result<String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(
            libc::O_CLOEXEC | libc::O_NONBLOCK | if private { libc::O_NOFOLLOW } else { 0 },
        )
        .open(path)
        .map_err(|_| Error(unreadable(path)))?;
    let metadata = file
        .metadata()
        .map_err(|_| Error("File attributes were not read\nНе прочитаны атрибуты файла"))?;
    need(
        metadata.is_file(),
        "A regular file was expected\nОжидался обычный файл",
    )?;
    need(
        metadata.len() <= 1_048_576,
        "File exceeds the limit\nФайл превышает ограничение",
    )?;
    if private {
        need(
            metadata.is_file()
                && metadata.uid() == 0
                && metadata.mode() & 0o077 == 0
                && metadata.nlink() == 1,
            "A private file must be owned by root and have mode 0600\nЗакрытый файл должен принадлежать root и иметь режим 0600",
        )?;
    }
    let mut raw = String::new();
    file.take(1_048_577)
        .read_to_string(&mut raw)
        .map_err(|_| Error("File read error\nОшибка чтения файла"))?;
    need(
        raw.len() <= 1_048_576,
        "System file exceeds the limit\nСистемный файл превышает ограничение",
    )?;
    Ok(raw)
}

/// Дескриптор остаётся жив до конца команды; SIGKILL освобождает flock ядром.
pub struct Lock(File);
impl Lock {
    pub fn acquire() -> Result<Self> {
        let path = Path::new("/var/run/aegis");
        private_dir(path)?;
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(path.join("gateway.lock"))
            .map_err(|_| Error("Gateway lock was not opened\nНе открыт замок шлюза"))?;
        let meta = file
            .metadata()
            .map_err(|_| Error("No lock attributes\nНет атрибутов замка"))?;
        need(
            meta.is_file() && meta.uid() == 0 && meta.nlink() == 1 && meta.mode() & 0o077 == 0,
            "Unsafe lock file\nНебезопасный файл замка",
        )?;
        lock_until(&file, Duration::from_secs(15))?;
        Ok(Self(file))
    }
}
impl Drop for Lock {
    fn drop(&mut self) {
        // SAFETY: этот объект владеет дескриптором и его блокировкой.
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn private_dir(path: &Path) -> Result<()> {
    match fs::create_dir(path) {
        Ok(()) => fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|_| Error("Directory mode was not set\nНе установлен режим каталога"))?,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => {
            return Err(Error(
                "State directory was not created\nНе создан каталог состояния",
            ))
        }
    }
    let meta = fs::symlink_metadata(path)
        .map_err(|_| Error("State directory was not read\nНе прочитан каталог состояния"))?;
    need(
        meta.is_dir() && meta.uid() == 0 && meta.mode() & 0o022 == 0,
        "Unsafe state directory\nНебезопасный каталог состояния",
    )
}

fn write_atomic(path: &str, data: &str) -> Result<()> {
    let path = Path::new(path);
    let parent = path
        .parent()
        .ok_or(Error("No file directory\nНет каталога файла"))?;
    if path == Path::new(crate::policy::INCLUDE) {
        fs::create_dir_all(parent).map_err(|_| {
            Error("fw4 include directory was not created\nНе создан каталог включения fw4")
        })?;
    }
    let meta =
        fs::symlink_metadata(parent).map_err(|_| Error("No file directory\nНет каталога файла"))?;
    need(
        meta.is_dir() && meta.uid() == 0 && meta.mode() & 0o022 == 0,
        "Unsafe file directory\nНебезопасный каталог файла",
    )?;
    let temp = parent.join(format!(".aegis-gateway-{}.tmp", std::process::id()));
    let result = (|| {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&temp)
            .map_err(|_| Error("Temporary file was not created\nНе создан временный файл"))?;
        file.write_all(data.as_bytes())
            .and_then(|_| file.sync_all())
            .map_err(|_| Error("Gateway file was not saved\nНе сохранён файл шлюза"))?;
        fs::rename(&temp, path)
            .map_err(|_| Error("Gateway file was not replaced\nНе заменён файл шлюза"))?;
        File::open(parent)
            .and_then(|f| f.sync_all())
            .map_err(|_| Error("Gateway directory was not saved\nНе сохранён каталог шлюза"))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

/// stdout ограничен, stderr не попадает ни в ответ, ни в журнал.
fn run(program: &str, args: &[&str], input: Option<&str>) -> Result<String> {
    need(
        ["nft", "fw4", "ip", "ubus"].contains(&program),
        "Unknown system command\nНеизвестная системная команда",
    )?;
    let mut command = Command::new(program);
    command
        .args(args)
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C");
    crate::process::run(
        command,
        input.unwrap_or("").as_bytes(),
        Duration::from_secs(15),
    )
}

fn lock_until(file: &File, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        // SAFETY: file владеет дескриптором в течение всего ожидания.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(());
        }
        let error = std::io::Error::last_os_error();
        need(
            matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
            ),
            "Gateway lock was not acquired\nНе получен замок шлюза",
        )?;
        need(
            Instant::now() < deadline,
            "Timed out waiting for the gateway lock; the block is not lifted\nИстёк срок ожидания замка шлюза; запрет не снимается",
        )?;
        thread::sleep(Duration::from_millis(10));
    }
}

pub(crate) fn read_marker(path: &str, uid: u32) -> Result<String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| Error("Readiness marker was not opened\nНе открыт маркер готовности"))?;
    let meta = file
        .metadata()
        .map_err(|_| Error("No marker attributes\nНет атрибутов маркера"))?;
    need(
        meta.is_file() && meta.uid() == uid && meta.nlink() == 1 && meta.mode() & 0o077 == 0,
        "The marker must be a regular private file owned by the client UID, without links\nМаркер должен быть обычным закрытым файлом UID клиента без ссылок",
    )?;
    need(
        meta.len() <= 4096,
        "Marker exceeds 4096 bytes\nМаркер превышает 4096 байт",
    )?;
    let mut raw = String::new();
    file.take(4097)
        .read_to_string(&mut raw)
        .map_err(|_| Error("Marker was not read\nНе прочитан маркер"))?;
    need(
        raw.len() <= 4096,
        "Marker grew beyond the limit\nМаркер вырос сверх ограничения",
    )?;
    Ok(raw)
}

#[cfg(test)]
#[path = "../tests/unit/system_deadline.rs"]
mod tests;
