//! Менеджер пакетов прошивки: apk в OpenWrt 25.12, opkg в 24.10.
use crate::{commands, Result};
use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

const APK: &str = "/usr/bin/apk";
const OPKG: &str = "/bin/opkg";
const TAR: &str = "/bin/tar";
const SHELL: &str = "/bin/sh";
/// prerm запускается через `sh -c`, сам он тоже сценарий sh.
const OPKG_SHELLS: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Manager {
    Apk,
    Opkg,
}

/// Сведения из самого файла пакета, до любых изменений на роутере.
#[derive(Debug, PartialEq, Eq)]
pub struct Description {
    pub name: String,
    pub installed: Option<u64>,
}

impl Manager {
    pub fn detect() -> Result<Self> {
        Self::choose(Path::new(APK).exists(), Path::new(OPKG).exists())
    }

    pub(crate) fn choose(apk: bool, opkg: bool) -> Result<Self> {
        match (apk, opkg) {
            (true, false) => Ok(Self::Apk),
            (false, true) => Ok(Self::Opkg),
            _ => Err(
                "The firmware package manager is not identified: exactly one, apk or opkg, is required.\nНе определён менеджер пакетов прошивки: нужен ровно один, apk или opkg.".into(),
            ),
        }
    }

    pub fn program(self) -> &'static str {
        match self {
            Self::Apk => APK,
            Self::Opkg => OPKG,
        }
    }

    /// Сколько оболочек может стоять между менеджером и проверкой.
    pub fn shells(self) -> usize {
        match self {
            Self::Apk => 0,
            Self::Opkg => OPKG_SHELLS,
        }
    }

    pub fn shell(self) -> &'static str {
        SHELL
    }

    /// opkg не подписывает отдельные файлы, только список источника.
    pub fn verifies_files(self) -> bool {
        self == Self::Apk
    }

    pub fn describe(self, package: &Path) -> Result<Description> {
        match self {
            Self::Apk => {
                let mut command = Command::new(APK);
                command.args(["adbdump", "--format", "json"]).arg(package);
                from_dump(&commands::execute(command, commands::APK_BUDGET, 8 << 20)?)
            }
            Self::Opkg => {
                let scratch = Scratch::new()?;
                extract(package, &scratch.0)?;
                let mut command = Command::new(TAR);
                command
                    .arg("-xzOf")
                    .arg(scratch.0.join("control.tar.gz"))
                    .arg("./control");
                from_control(&commands::execute(
                    command,
                    Duration::from_secs(60),
                    65_536,
                )?)
            }
        }
    }

    pub fn install(self, package: &Path, allow_untrusted: bool, luci: bool) -> Command {
        let mut command = Command::new(self.program());
        match self {
            Self::Apk => {
                if allow_untrusted {
                    command.arg("--allow-untrusted");
                }
                command.args([
                    OsStr::new("add"),
                    OsStr::new("--upgrade"),
                    package.as_os_str(),
                    OsStr::new(if luci { "luci-app-frivane" } else { "frivane" }),
                ]);
                if luci {
                    // Local APK installs pin the predecessor by digest in world.
                    // Resolve its name through the new package's versioned provide.
                    command.arg("luci-app-aegis");
                }
            }
            Self::Opkg => {
                command.arg("install").arg(package);
            }
        }
        command
    }
}

pub(crate) fn from_dump(dump: &str) -> Result<Description> {
    let value: serde_json::Value = serde_json::from_str(dump)
        .map_err(|_| "The package description could not be read.\nНе прочитано описание пакета.")?;
    Ok(Description {
        name: value["info"]["name"].as_str().unwrap_or("").to_owned(),
        installed: value["info"]["installed-size"].as_u64(),
    })
}

pub(crate) fn from_control(control: &str) -> Result<Description> {
    let field = |name: &str| {
        let mut values = control
            .lines()
            .filter_map(|line| line.split_once(": "))
            .filter(|(key, _)| *key == name)
            .map(|(_, value)| value.trim());
        // Повтор поля — неоднозначный пакет, а не право выбрать удобное.
        match (values.next(), values.next()) {
            (Some(value), None) => Some(value),
            _ => None,
        }
    };
    Ok(Description {
        name: field("Package")
            .ok_or("The package has no unambiguous name.\nВ пакете нет однозначного имени.")?
            .to_owned(),
        installed: field("Installed-Size").and_then(|text| text.parse().ok()),
    })
}

fn extract(package: &Path, scratch: &Path) -> Result<()> {
    let mut command = Command::new(TAR);
    command
        .arg("-xzf")
        .arg(package)
        .arg("-C")
        .arg(scratch)
        .arg("./control.tar.gz");
    commands::execute(command, Duration::from_secs(60), 8192)?;
    let info = scratch.join("control.tar.gz").symlink_metadata()?;
    if !info.is_file() || info.len() > 1 << 20 {
        return Err("Invalid package description.\nНедопустимое описание пакета.".into());
    }
    Ok(())
}

/// Собственный каталог root:0700 в памяти роутера; имя не угадывается заранее.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Result<Self> {
        let path = PathBuf::from(format!("/var/run/aegis-package-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        let info = path.symlink_metadata()?;
        if !info.is_dir() || info.uid() != 0 {
            return Err("The private directory for the package description was not created.\nНе создан закрытый каталог для описания пакета.".into());
        }
        Ok(Self(path))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if fs::remove_dir_all(&self.0).is_err() {
            eprintln!(
                "Could not remove temporary directory {0}.\nНе удалён временный каталог {0}.",
                self.0.display()
            );
        }
    }
}
