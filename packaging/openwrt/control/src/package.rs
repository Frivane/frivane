use crate::{manager::Manager, quiet, secure::Directory, Result, GATEWAY, ROOT, SELF};
use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

fn output(program: &str, args: &[&OsStr], limit: u64) -> Result<Vec<u8>> {
    let mut command = Command::new(program);
    command.args(args);
    Ok(crate::commands::execute(command, Duration::from_secs(60), limit as usize)?.into_bytes())
}

pub(crate) fn protection_open() -> Result<bool> {
    let enabled = output(
        "/sbin/uci",
        &[
            OsStr::new("-q"),
            OsStr::new("get"),
            OsStr::new("aegis.main.enabled"),
        ],
        16,
    )?;
    if enabled != b"0\n" {
        return Ok(false);
    }
    let status = output(GATEWAY, &[OsStr::new("status"), OsStr::new("--json")], 8192)?;
    Ok(is_open(&enabled, &status))
}

pub(crate) fn is_open(enabled: &[u8], status: &[u8]) -> bool {
    enabled == b"0\n"
        && serde_json::from_slice::<serde_json::Value>(status)
            .is_ok_and(|value| value["status"] == "open")
}

fn parent(pid: u32) -> Result<u32> {
    let status = fs::read_to_string(format!("/proc/{pid}/status"))?;
    status
        .lines()
        .find_map(|line| line.strip_prefix("PPid:\t"))
        .ok_or_else(|| {
            "The parent of the process is unknown.\nНеизвестен родитель процесса.".into()
        })
        .and_then(|text| Ok(text.trim().parse()?))
}

fn same_executable(pid: u32, installed: &str) -> Result<bool> {
    let running = fs::metadata(format!("/proc/{pid}/exe"))?;
    let expected = fs::metadata(installed)?;
    Ok(running.uid() == 0 && running.dev() == expected.dev() && running.ino() == expected.ino())
}

// Менеджер не сообщает, кто его вызвал. Пропускаем только собственную команду
// обновления, связанную с родителями этой проверки через /proc.
fn controlled_upgrade(manager: Manager) -> Result<bool> {
    let mut shells = manager.shells();
    let mut process = parent(std::process::id())?;
    while !same_executable(process, manager.program())? {
        if shells == 0 || !same_executable(process, manager.shell())? {
            return Ok(false);
        }
        shells -= 1;
        process = parent(process)?;
    }
    let wrapper = parent(process)?;
    if !same_executable(wrapper, SELF)? {
        return Ok(false);
    }
    let argv = fs::read(format!("/proc/{wrapper}/cmdline"))?;
    Ok(upgrade_argv(&argv))
}

pub(crate) fn upgrade_argv(argv: &[u8]) -> bool {
    let fields: Vec<_> = argv.split(|b| *b == 0).collect();
    match fields.as_slice() {
        [_, command, path, end] => {
            *command == b"upgrade" && path.starts_with(b"/") && end.is_empty()
        }
        [_, command, flag, path, end] => {
            *command == b"upgrade"
                && *flag == b"--allow-untrusted"
                && path.starts_with(b"/")
                && end.is_empty()
        }
        _ => false,
    }
}

pub fn guard(phase: &OsStr) -> Result<()> {
    // apk сообщает фазу транзакции, prerm в opkg вызывается один раз.
    let manager = if phase == "pre-commit" {
        Manager::Apk
    } else if phase == "prerm" {
        Manager::Opkg
    } else if phase == "post-commit" {
        return Ok(());
    } else {
        return Err("Unknown package manager phase.\nНеизвестная фаза менеджера пакетов.".into());
    };
    if controlled_upgrade(manager).unwrap_or(false) || protection_open().unwrap_or(false) {
        return Ok(());
    }
    Err(concat!(
        "Package operation cancelled: protection is on or its state is unknown. ",
        "To upgrade: aegis-openwrt-control upgrade /path/to/package. ",
        "To remove, first run aegis-openwrt-control disable --allow-direct.\n",
        "Операция с пакетами отменена: защита включена или её состояние неизвестно. ",
        "Для обновления: aegis-openwrt-control upgrade /путь/к/пакету. ",
        "Для удаления сначала выполните aegis-openwrt-control disable --allow-direct."
    )
    .into())
}

/// Файлы роутера: (тип, свободные байты) раздела, куда пишет менеджер.
fn storage() -> Result<(String, u64)> {
    let mounts = fs::read_to_string("/proc/mounts")?;
    // На squashfs-прошивке «/» — overlay, а его настоящий раздел — /overlay.
    let (path, kind) = writable(&mounts).ok_or(
        "The partition for package files is unknown.\nНеизвестен раздел для файлов пакета.",
    )?;
    let path = std::ffi::CString::new(path)?;
    // SAFETY: путь завершён нулём, структура принадлежит этому вызову.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(path.as_ptr(), &mut stat) } != 0 {
        return Err("The free space on the router could not be read.\nНе прочитано свободное место роутера.".into());
    }
    // На 32-битных роутерах поля statvfs уже u64.
    #[allow(clippy::unnecessary_cast)]
    let free = stat.f_bavail as u64 * stat.f_frsize as u64;
    Ok((kind, free))
}

pub(crate) fn writable(mounts: &str) -> Option<(String, String)> {
    let last = |wanted: &str| {
        mounts.lines().rev().find_map(|line| {
            let mut fields = line.split_whitespace().skip(1);
            let (path, kind) = (fields.next()?, fields.next()?);
            (path == wanted).then(|| (path.to_owned(), kind.to_owned()))
        })
    };
    last("/overlay").or_else(|| last("/"))
}

/// apk распаковывает новую версию рядом с прежней и только потом заменяет её.
/// opkg сам отказывает, если не помещается полный размер, на любом разделе.
pub(crate) fn needed(
    manager: Manager,
    kind: &str,
    installed: Option<u64>,
    package: u64,
) -> Option<u64> {
    if manager == Manager::Apk && matches!(kind, "ubifs" | "jffs2") {
        // Сжимающая ФС: меньше самого APK новая версия заведомо не займёт.
        return Some(package);
    }
    installed.filter(|size| *size > 0)
}

fn room(manager: Manager, installed: Option<u64>, package: u64) -> Result<()> {
    let (kind, free) = storage()?;
    let needed = needed(manager, &kind, installed, package)
        .ok_or("The package does not state its size.\nВ пакете не указан его размер.")?;
    if free < needed {
        let mib = |bytes: u64| bytes.div_ceil(1024 * 1024);
        return Err(format!(
            "Upgrade needs {0} MiB of free space, {1} MiB available. The service was not stopped.\nДля обновления нужно {0} МиБ свободного места, есть {1} МиБ. Служба не остановлена.",
            mib(needed),
            free / (1024 * 1024)
        )
        .into());
    }
    Ok(())
}

pub fn upgrade(path: &OsStr, allow_untrusted: bool) -> Result<()> {
    let root = Directory::open(Path::new(ROOT), 0, false)?;
    let _lock = root.lock()?;
    let path = Path::new(path);
    let metadata = path.symlink_metadata()?;
    if !path.is_absolute()
        || !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o022 != 0
        || metadata.len() > 256 * 1024 * 1024
    {
        return Err("A regular package file owned by root and not writable by other users is required.\nНужен обычный файл пакета root без права записи другим пользователям.".into());
    }
    let manager = Manager::detect()?;
    if !allow_untrusted && !manager.verifies_files() {
        return Err(concat!(
            "opkg does not verify the signature of a single file. Compare the package SHA256 with the published one ",
            "and repeat with --allow-untrusted. Nothing was changed.\n",
            "opkg не проверяет подпись отдельного файла. Сверьте SHA256 пакета с опубликованной ",
            "и повторите с --allow-untrusted. Ничего не изменено."
        )
        .into());
    }
    let description = manager.describe(path)?;
    let luci = manager == Manager::Apk && description.name == "luci-app-frivane";
    if description.name != "frivane" && !luci {
        return Err("This is not a Frivane package.\nЭто не пакет Frivane.".into());
    }
    room(manager, description.installed, metadata.len())?;
    // Проверка подписи остаётся обязанностью apk; unsigned допускается явно.
    // Закрываем сеть перед остановкой, в том числе при неудачном обновлении.
    if !protection_open()? {
        quiet(GATEWAY, &["close"])?;
    }
    quiet("/etc/init.d/aegis", &["stop"])?;
    let command = manager.install(path, allow_untrusted, luci);
    crate::commands::explained(command, 8 * 1024 * 1024).map_err(|_| {
        concat!(
            "The upgrade was not installed; the reason is above if the package manager managed to state it. ",
            "The direct-exit block is kept and the service is stopped. ",
            "Start the installed version with /etc/init.d/aegis start.\n",
            "Обновление не установлено; причина выше, если менеджер пакетов успел её назвать. ",
            "Запрет прямого выхода сохранён, служба остановлена. ",
            "Установленную версию запускает /etc/init.d/aegis start."
        )
    })?;
    eprintln!("Package upgraded. To start: /etc/init.d/aegis start.\nПакет обновлён. Для запуска: /etc/init.d/aegis start.");
    Ok(())
}
