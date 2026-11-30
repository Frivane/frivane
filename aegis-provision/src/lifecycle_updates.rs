//! Update availability is derived only from a verified carried package.
use crate::{verify_release_package, OwnerReply};
use std::{
    fs::{self, OpenOptions},
    io::Read,
    path::{Path, PathBuf},
};

pub fn owner_update_text(reply: &OwnerReply, packages: &[PathBuf]) -> String {
    let OwnerReply::Status {
        package_version, ..
    } = reply
    else {
        return String::new();
    };
    let Some(version) = package_version else {
        return "Server version/build unknown / Версия и сборка сервера неизвестны.\n".into();
    };
    let Some(build) = version.build_number else {
        if version.pending || version.floor_build_number.is_some() {
            return "Installed build unconfirmed / Сборка не подтверждена: resume the exact reserved signed package.\n".into();
        }
        return "Server build unknown / Сборка сервера неизвестна: explicit legacy adoption required.\n".into();
    };
    let Some(arch) = version.arch.as_deref() else {
        return "Update availability unknown / Наличие обновления неизвестно (server architecture not reported).\n".into();
    };
    let offered = packages
        .iter()
        .take(2)
        .filter_map(|p| read_package(p))
        .find_map(|bytes| {
            aegis_own_server_policy::RELEASE_KEYS
                .iter()
                .find_map(|key| {
                    let package = verify_release_package(&bytes, &key.public).ok()?;
                    (package.manifest.arch == arch).then_some(package.manifest)
                })
        });
    let Some(offered) = offered else {
        return "Update availability unknown / Наличие обновления неизвестно (no verified release package).\n".into();
    };
    comparison(build, offered.build_number.unwrap_or(0), &offered.version)
}

fn comparison(installed: u64, offered: u64, version: &str) -> String {
    if offered > installed {
        format!("Update available / Доступно обновление: {version}, build {offered}.\n")
    } else if offered < installed {
        "Server is newer than this app's package / Сервер новее пакета приложения; downgrade refused.\n".into()
    } else {
        "Same package build / Та же сборка пакета; no version upgrade offered.\n".into()
    }
}

fn read_package(path: &Path) -> Option<Vec<u8>> {
    const LIMIT: u64 = 130 * 1024 * 1024;
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > LIMIT {
        return None;
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    let mut file = options.open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    file.by_ref().take(LIMIT + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() as u64 <= LIMIT).then_some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ownserver_os09_update_badge_compares_build_numbers_not_version_strings() {
        assert!(comparison(99, 100, "0.0.1").contains("Update available"));
        assert!(comparison(101, 100, "999.0").contains("downgrade refused"));
        assert!(comparison(100, 100, "changed-label").contains("Same package build"));
    }
}
