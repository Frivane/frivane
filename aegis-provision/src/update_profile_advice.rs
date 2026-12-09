//! Finite private-reply detail tags. Never render or retain arbitrary remote text.
use super::Lang;

pub(crate) const INCOMPATIBLE: &str = "profile_incompatible";
pub(crate) const INCOMPLETE: &str = "profile_plan_incomplete";
pub(crate) const PREPARED: &str = "profile_prepare_started";

pub(crate) fn marker(detail: Option<&str>) -> Option<&'static str> {
    match detail? {
        INCOMPATIBLE => Some(INCOMPATIBLE),
        INCOMPLETE => Some(INCOMPLETE),
        PREPARED => Some(PREPARED),
        _ => None,
    }
}

pub(super) fn sentence(lang: Lang, detail: &str) -> &'static str {
    match (marker(Some(detail)), lang) {
        (_, Lang::Es) => super::es::profile_advice(marker(Some(detail))),
        (Some(INCOMPATIBLE | INCOMPLETE), Lang::Ru) => "Этот пакет не подтвердил совместимость с конфигурацией сервера или вернул неполный план. Простой повтор того же пакета не устраняет причину. Штатного автоматического перехода конфигурации нет; нужен проверенный совместимый пакет либо отдельно согласованный ручной переход с сохранением состояния безопасности. owner-update-recover восстанавливает сохранённый P0, а не выполняет переход. Не сбрасывайте этажи защиты и не переустанавливайте сервер вслепую.",
        (Some(INCOMPATIBLE | INCOMPLETE), Lang::En) => "This package could not prove compatibility with the server configuration or returned an incomplete plan. Simply retrying the same package does not fix the cause. There is no automatic configuration migration; use a verified compatible package or separately approved manual migration preserving security state. owner-update-recover restores saved P0; it is not a migration. Do not reset security floors or reinstall blindly.",
        (Some(PREPARED), Lang::Ru) => "Повторная проверка профиля после начала подготовки не пройдена. Уже могли быть записаны резервация пакета, эпоха реестра и журнал сохранения P0. Сначала проверьте aegis-server own-server owner-update-status; сохраните точный подписанный пакет и выясните причину отказа. Продолжение тем же пакетом или явное восстановление сохранённого P0 требует проверки состояния. Не удаляйте журналы и не сбрасывайте этажи защиты.",
        (Some(PREPARED), Lang::En) => "The profile recheck failed after preparation started. A package reservation, registry epoch and P0 preservation journal may already have been written. First inspect aegis-server own-server owner-update-status; keep the exact signed package and investigate the refusal. Resuming with that package or explicitly restoring saved P0 requires checking the state. Do not delete journals or reset security floors.",
        (_, Lang::Ru) => "Проверка профиля перед обновлением не пройдена; этап отказа не установлен. Отсутствие изменений на сервере не подтверждено. Сначала проверьте состояние обновления через aegis-server own-server owner-update-status, затем повторите проверку совместимости. При несовместимости простой повтор не поможет; автоматического перехода конфигурации нет. Не сбрасывайте этажи защиты.",
        (_, Lang::En) => "The update profile check failed; the refusal stage is unknown. An unchanged server is not confirmed. First inspect update state with aegis-server own-server owner-update-status, then repeat compatibility checks. If incompatible, a simple retry will not help; there is no automatic configuration migration. Do not reset security floors.",
    }
}

#[cfg(test)]
#[path = "update_profile_advice_tests.rs"]
mod tests;
