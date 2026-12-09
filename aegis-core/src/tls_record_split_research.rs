//! Только конфигурация лабораторного интерфейса; транспорт её не применяет.
pub use aegis_geneva::actions::tls_record_split::{SplitError, SplitPlan};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Отходит от вида Chrome. Допустимо лишь при блокировке основного пути
    /// и явном согласии оператора на исследование; по умолчанию выключено.
    pub enabled: bool,
    /// Смещения в handshake-содержимом первой TLS-записи, без её заголовка.
    pub boundaries: Vec<usize>,
}
