//! Явный интерфейс подготовки лабораторного первого полёта, без отправки.
//!
//! Поставляемые транспорты и автовыбор сюда не подключены. Будущий TLS-владелец
//! должен передать полную первую запись до её первой записи в TCP, сохранить
//! handshake transcript и отправить возвращённые байты ровно один раз.
use aegis_core::tls_record_split_research::{SplitError, SplitPlan};
use aegis_core::Settings;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PrepareError {
    #[error("TLS record split research requires an observed blocked primary path")]
    PrimaryPathNotBlocked,
    #[error(transparent)]
    Split(#[from] SplitError),
}

/// `None` означает выключенный интерфейс: исходные байты остаются у вызывающего.
/// `primary_path_blocked` — результат внешнего замера, не детектор по таймауту.
/// Сам флаг конфигурации не запускает ни исследование, ни запасное соединение.
pub fn prepare_first_flight(
    settings: &Settings,
    primary_path_blocked: bool,
    first_flight: &[u8],
) -> Result<Option<Vec<u8>>, PrepareError> {
    let Some(config) = settings
        .research
        .as_ref()
        .and_then(|research| research.tls_record_split.as_ref())
        .filter(|config| config.enabled)
    else {
        return Ok(None);
    };
    // Это отходит от вида Chrome: включать лишь когда основной путь заблокирован.
    if !primary_path_blocked {
        return Err(PrepareError::PrimaryPathNotBlocked);
    }
    let plan = SplitPlan::new(config.boundaries.clone())?;
    Ok(Some(plan.split(first_flight)?))
}
