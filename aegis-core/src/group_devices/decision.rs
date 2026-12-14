//! Решение сервера по ключу, предъявленному во внутреннем TLS.
use super::list::Role;
use super::signed::VerifiedList;
use super::slots::SlotBook;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Устройство из списка или с живым закреплённым местом.
    Admit { device_id: String },
    /// Сервер группы из того же списка: только сверка ревизий.
    PeerServer { device_id: String },
    /// Ключ есть в подписанном списке с отметкой отзыва: явный отказ.
    Revoked,
    /// Неизвестный ключ, нет сертификата, нет списка или список истёк:
    /// один и тот же путь, без признаков группы.
    Conceal,
}

/// Истёкший список закрывает вход устройствам (fail closed), но не сверку
/// между серверами: иначе группа не получила бы новую ревизию. Отзыв из
/// истёкшего списка остаётся отзывом.
pub(super) fn decide(
    list: Option<&VerifiedList>,
    slots: &SlotBook,
    spki: Option<&[u8; 32]>,
    now: u64,
) -> Decision {
    let (Some(verified), Some(spki)) = (list, spki) else {
        return Decision::Conceal;
    };
    let list = verified.list();
    let live = now < list.expires_at;
    match list.entry_by_spki(spki) {
        Some(entry) if entry.revoked => Decision::Revoked,
        Some(entry) if entry.role == Role::Server => Decision::PeerServer {
            device_id: entry.device_id.clone(),
        },
        Some(entry) if live => Decision::Admit {
            device_id: entry.device_id.clone(),
        },
        Some(_) => Decision::Conceal,
        None => match slots.admitted(list, spki, now) {
            Some(device_id) if live => Decision::Admit {
                device_id: device_id.to_owned(),
            },
            _ => Decision::Conceal,
        },
    }
}
