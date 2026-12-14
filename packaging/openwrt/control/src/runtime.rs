//! Закрытый снимок для непривилегированного клиента; оригинал остаётся root:0700.
use crate::{secure::Directory, Result, ROOT};
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use zeroize::Zeroizing;

const PARENT: &str = "/var/run/aegis";
const RUNTIME: &str = "/var/run/aegis/client";

fn account() -> Result<(u32, u32)> {
    let name = CString::new("aegis-gateway")?;
    // SAFETY: одиночный процесс настройки, строка завершается NUL.
    let user = unsafe { libc::getpwnam(name.as_ptr()) };
    if user.is_null() {
        return Err("The system user aegis-gateway does not exist.\nНет системного пользователя aegis-gateway.".into());
    }
    let (uid, gid) = unsafe { ((*user).pw_uid, (*user).pw_gid) };
    if uid == 0 || gid == 0 {
        return Err("The client needs its own unprivileged user.\nДля клиента нужен отдельный непривилегированный пользователь.".into());
    }
    Ok((uid, gid))
}

fn owned(path: &Path) -> Result<()> {
    let info = path.symlink_metadata()?;
    if info.uid() != 0 || info.mode() & 0o022 != 0 || info.file_type().is_symlink() {
        return Err("Invalid owner or permissions of the source data.\nНедопустимый владелец или права исходных данных.".into());
    }
    Ok(())
}

fn snapshot(source: &Path, dest: &Path, depth: usize, remaining: &mut usize) -> Result<()> {
    owned(source)?;
    if depth > 3 || *remaining == 0 {
        return Err("Too many state files.\nСлишком много файлов состояния.".into());
    }
    *remaining -= 1;
    let info = source.symlink_metadata()?;
    if info.is_dir() {
        fs::create_dir(dest)?;
        fs::set_permissions(dest, fs::Permissions::from_mode(0o700))?;
        for entry in fs::read_dir(source)? {
            let entry = entry?;
            snapshot(
                &entry.path(),
                &dest.join(entry.file_name()),
                depth + 1,
                remaining,
            )?;
        }
    } else if info.is_file() && info.nlink() == 1 && info.len() <= 1024 * 1024 {
        let input = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(source)?;
        let mut bytes = Zeroizing::new(Vec::new());
        input.take(1024 * 1024 + 1).read_to_end(&mut bytes)?;
        if bytes.len() > 1024 * 1024 {
            return Err("The state file is too large.\nФайл состояния слишком велик.".into());
        }
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dest)?;
        output.write_all(&bytes)?;
        output.sync_all()?;
    } else {
        return Err("Invalid state file type.\nНедопустимый тип файла состояния.".into());
    }
    Ok(())
}

fn change_owner(path: &Path, uid: u32, gid: u32) -> Result<()> {
    if path.is_dir() {
        for entry in fs::read_dir(path)? {
            change_owner(&entry?.path(), uid, gid)?;
        }
    }
    let name = CString::new(path.as_os_str().as_encoded_bytes())?;
    // SAFETY: дерево создано нами под root:0700 и ещё не опубликовано клиенту.
    if unsafe { libc::lchown(name.as_ptr(), uid, gid) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

pub(crate) fn relocate(value: &mut toml::Value) {
    match value {
        toml::Value::String(text) if text.starts_with("/etc/aegis/") => {
            *text = format!("{RUNTIME}/{}", &text["/etc/aegis/".len()..]);
        }
        toml::Value::Array(items) => items.iter_mut().for_each(relocate),
        toml::Value::Table(items) => items.iter_mut().for_each(|(_, value)| relocate(value)),
        _ => (),
    }
}

pub fn prepare() -> Result<()> {
    let root = Directory::open(Path::new(ROOT), 0, false)?;
    let _lock = root.lock()?;
    let (uid, gid) = account()?;
    // /var/run — штатная ссылка на /tmp/run в OpenWrt, дальнейший путь фиксирован.
    fs::create_dir_all(PARENT)?;
    owned(Path::new(PARENT))?;
    fs::set_permissions(PARENT, fs::Permissions::from_mode(0o711))?;
    let stage = Path::new(PARENT).join(format!(".client-{}", std::process::id()));
    fs::create_dir(&stage)?;
    fs::set_permissions(&stage, fs::Permissions::from_mode(0o700))?;
    let result = publish(&root, &stage, uid, gid);
    if stage.exists() {
        fs::remove_dir_all(&stage)?;
    }
    result
}

fn publish(root: &Directory, stage: &Path, uid: u32, gid: u32) -> Result<()> {
    let mut remaining = 128;
    for name in ["identity", "config", "bundle"] {
        snapshot(
            &Path::new(ROOT).join(name),
            &stage.join(name),
            0,
            &mut remaining,
        )?;
    }
    let raw = Zeroizing::new(root.read("client.toml", 1024 * 1024)?);
    let text = std::str::from_utf8(&raw)
        .map_err(|_| "Invalid configuration.\nНекорректная конфигурация.")?;
    let mut value: toml::Value =
        toml::from_str(text).map_err(|_| "Invalid configuration.\nНекорректная конфигурация.")?;
    relocate(&mut value);
    let rendered =
        Zeroizing::new(toml::to_string(&value).map_err(|_| {
            "Could not write the configuration.\nНе удалось записать конфигурацию."
        })?);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(stage.join("client.toml"))?;
    file.write_all(rendered.as_bytes())?;
    file.sync_all()?;
    // До смены владельца родитель staging остаётся закрытым для клиента.
    for entry in fs::read_dir(stage)? {
        change_owner(&entry?.path(), uid, gid)?;
    }
    if Path::new(RUNTIME).symlink_metadata().is_ok() {
        let info = Path::new(RUNTIME).symlink_metadata()?;
        if !info.is_dir() || info.uid() != uid {
            return Err("Invalid directory of the running client.\nНедопустимый каталог работающего клиента.".into());
        }
        // start при работающем клиенте (хотплаг «running || start», reload) не пересоздаёт его
        // каталог: procd клиента не перезапускает, и удалённый ready.json не вернулся бы
        // (12.12.2026: шлюз остался закрытым «Не открыт маркер готовности»). Новый снимок
        // клиент получает после stop, когда его процесса уже нет.
        if client_running(Path::new("/proc"), Path::new(crate::CLIENT)) {
            return Ok(());
        }
        fs::remove_dir_all(RUNTIME)?;
    }
    fs::rename(stage, RUNTIME)?;
    // Не обходим уже доступное пользователю дерево второй раз.
    let path = CString::new(RUNTIME)?;
    if unsafe { libc::chown(path.as_ptr(), uid, gid) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    File::open(PARENT)?.sync_all()?;
    Ok(())
}

/// Есть ли процесс установленного клиента: /proc/<pid>/exe указывает на `client`.
pub(crate) fn client_running(proc: &Path, client: &Path) -> bool {
    let Ok(entries) = fs::read_dir(proc) else {
        return false;
    };
    entries.flatten().any(|entry| {
        entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.bytes().all(|b| b.is_ascii_digit()))
            && fs::read_link(entry.path().join("exe")).ok().as_deref() == Some(client)
    })
}
