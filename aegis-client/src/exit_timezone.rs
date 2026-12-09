//! Локальная подсказка о стране выхода и системном часовом поясе.
//!
//! Вызывающая сторона передаёт страну из проверенных подписанных метаданных,
//! каноническое имя системной IANA-зоны и локальную таблицу zone.tab либо
//! zone1970.tab. Здесь нет чтения системы, геобазы IP, сети и журналирования.
//! Совпадение страны не доказывает совпадение UTC-смещения или местоположения.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnknownReason {
    MissingExitCountry,
    InvalidExitCountry,
    MissingSystemTimezone,
    UnmappedSystemTimezone,
    InvalidTimezoneEntry,
    AmbiguousTimezoneEntry,
    UnmappedExitCountry,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimezoneAssessment {
    Compatible,
    CountryMismatch,
    Unknown(UnknownReason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WarningLanguage {
    Ru,
    En,
}

impl TimezoneAssessment {
    /// Текст показывается только при известном несовпадении стран.
    pub fn warning(self, language: WarningLanguage) -> Option<&'static str> {
        if self != Self::CountryMismatch {
            return None;
        }
        Some(match language {
            WarningLanguage::Ru => {
                "Часовой пояс устройства относится к другой стране, чем страна выхода, указанная оператором. Это обычно в поездках или при ручной настройке. Сайты могут заметить различие. Проверьте настройки, если это неожиданно."
            }
            WarningLanguage::En => {
                "Your device time zone belongs to a different country from the exit country supplied by the operator. This is common when travelling or using manual settings. Websites may notice the difference. Review your settings if this is unexpected."
            }
        })
    }
}

/// Сравнивает страны, связанные с IANA-зоной, со страной выбранного выхода.
///
/// Любая зона страны допустима; строка zone1970.tab может содержать несколько
/// стран через запятую. UTC, смещения, сокращения и неразрешённые псевдонимы
/// без строки в таблице дают Unknown. Язык устройства не определяет страну.
/// Отсутствие строки страны выхода также даёт Unknown, а не предупреждение.
pub fn compare_exit_timezone(
    exit_country: Option<&str>,
    system_timezone: Option<&str>,
    zone_table: &str,
) -> TimezoneAssessment {
    use TimezoneAssessment::{Compatible, CountryMismatch, Unknown};
    let Some(country) = exit_country else {
        return Unknown(UnknownReason::MissingExitCountry);
    };
    if !valid_country(country) {
        return Unknown(UnknownReason::InvalidExitCountry);
    }
    let Some(timezone) = system_timezone.filter(|zone| !zone.is_empty()) else {
        return Unknown(UnknownReason::MissingSystemTimezone);
    };
    let mut timezone_countries = None;
    let mut exit_country_known = false;
    for line in zone_table.lines().filter(|line| !line.starts_with('#')) {
        let mut columns = line.split('\t');
        let countries = columns.next().unwrap_or_default();
        let coordinates = columns.next().unwrap_or_default();
        let Some(zone) = columns.next() else {
            continue;
        };
        let valid = !coordinates.is_empty() && countries.split(',').all(valid_country);
        if zone == timezone {
            if !valid {
                return Unknown(UnknownReason::InvalidTimezoneEntry);
            }
            if timezone_countries.replace(countries).is_some() {
                return Unknown(UnknownReason::AmbiguousTimezoneEntry);
            }
        }
        if valid && contains_country(countries, country) {
            exit_country_known = true;
        }
    }
    let Some(countries) = timezone_countries else {
        return Unknown(UnknownReason::UnmappedSystemTimezone);
    };
    if !exit_country_known {
        return Unknown(UnknownReason::UnmappedExitCountry);
    }
    if contains_country(countries, country) {
        Compatible
    } else {
        CountryMismatch
    }
}

/// Uses only admitted, current owner-signed metadata of the final exit.
/// The caller supplies the actual selected id, system IANA zone and local tzdb.
/// This helper performs no system I/O and does not enable unsupported routes.
pub fn assess_fleet_exit_timezone(
    fleet: &aegis_core::own_fleet::Fleet,
    selected_id: &str,
    now: u64,
    system_timezone: Option<&str>,
    zone_table: &str,
) -> Result<TimezoneAssessment, aegis_core::own_fleet::Error> {
    Ok(compare_exit_timezone(
        fleet.exit_country(selected_id, now)?,
        system_timezone,
        zone_table,
    ))
}

fn valid_country(country: &str) -> bool {
    country.len() == 2 && country.bytes().all(|byte| byte.is_ascii_alphabetic())
}

fn contains_country(countries: &str, country: &str) -> bool {
    countries
        .split(',')
        .any(|candidate| candidate.eq_ignore_ascii_case(country))
}

#[cfg(test)]
#[path = "exit_timezone_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "exit_timezone_fleet_tests.rs"]
mod fleet_tests;
