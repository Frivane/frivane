//! Настройки группового режима внутреннего TLS сервера (`[...inner_tls.group]`).
use serde::Deserialize;
use std::path::{Path, PathBuf};

/// Групповой режим: устройства по подписанному списку владельца, без центра
/// выдачи на сервере. Пути относительно файла настроек разрешаются при загрузке.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupSettings {
    /// Открытая запись центра владельца (`CenterRecord`, JSON).
    pub owner_record: PathBuf,
    /// Каталог состояния: список, нижняя граница, места; `incoming/` для
    /// новой ревизии от программы владельца.
    pub state_dir: PathBuf,
    /// Запись этого сервера с ролью `server` в списке устройств.
    pub server_id: String,
    /// Ключ сервера (PKCS#8 PEM, P-256 или Ed25519) для сверки с соседями.
    pub server_key: PathBuf,
    /// Центры соседей: `fleet-ca-<sha256>.pem` по закреплениям из подписанного
    /// списка серверов. По умолчанию `state_dir/ca`. Адреса соседей берутся
    /// только из этого списка, настройками их не задать.
    #[serde(default)]
    pub ca_dir: Option<PathBuf>,
    #[serde(default = "default_sync_interval_secs")]
    pub sync_interval_secs: u64,
    #[serde(default = "default_startup_sync_secs")]
    pub startup_sync_secs: u64,
}

/// Сосед по группе из подписанного списка серверов: адрес обычного носителя
/// и чем проверять его сервер.
#[derive(Debug, Clone)]
pub struct NeighborSettings {
    pub id: String,
    /// `host:port` внешнего TLS (h2) соседа.
    pub address: String,
    pub outer_server_name: String,
    pub outer_ca: PathBuf,
    pub inner_server_name: String,
    pub inner_ca: PathBuf,
}

fn default_sync_interval_secs() -> u64 {
    60
}

fn default_startup_sync_secs() -> u64 {
    30
}

impl GroupSettings {
    pub fn resolve_paths(&mut self, base: &Path) {
        let mut paths = vec![
            &mut self.owner_record,
            &mut self.state_dir,
            &mut self.server_key,
        ];
        if let Some(ca_dir) = &mut self.ca_dir {
            paths.push(ca_dir);
        }
        for path in paths {
            if path.is_relative() {
                *path = base.join(&*path);
            }
        }
    }

    /// Каталог центров соседей.
    pub fn ca_dir(&self) -> PathBuf {
        self.ca_dir
            .clone()
            .unwrap_or_else(|| self.state_dir.join("ca"))
    }

    pub fn validate(&self) -> super::Result<()> {
        let id_ok = |id: &str| {
            (1..=64).contains(&id.len())
                && id
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        };
        if !id_ok(&self.server_id)
            || !(5..=3_600).contains(&self.sync_interval_secs)
            || !(1..=120).contains(&self.startup_sync_secs)
        {
            return Err(super::Error::Format);
        }
        Ok(())
    }
}
