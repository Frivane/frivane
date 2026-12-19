//! Смена сети на шлюзе OpenWrt: соединения общего пула открыты со старого адреса WAN
//! и мертвы, даже если ошибки ещё нет. Процесс клиента при этом продолжает работу.
use super::*;

/// Снимает все соединения общего пула. Подписчики живости получают `Freeze`
/// (сессия уходит в обычный переход на носитель), задача HTTP/2 прерывается без
/// записи в сокет. Следующий поток откроет новое соединение с нового адреса.
/// Возвращает число снятых соединений.
pub(crate) async fn abandon_outer_pool() -> usize {
    let sets: Vec<OuterSet> = outer_pool()
        .lock()
        .await
        .drain()
        .map(|(_, set)| set)
        .collect();
    let mut abandoned = quic_pool::reset();
    for shared in sets.into_iter().flat_map(|set| set.live) {
        abandon(&shared);
        abandoned += 1;
    }
    abandoned
}

fn abandon(shared: &SharedOuter) {
    // Старый адрес уже снят: закрытие не должно ничего писать (ни GOAWAY, ни close_notify).
    shared.silence();
    let hub = shared
        .liveness
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .clone();
    let connection = shared.driver.0.abort_handle();
    match hub {
        Some(hub) => pool_liveness::publish_freeze(&hub.notes, &shared.state, &connection),
        None => pool_liveness::freeze(&shared.state, &connection),
    }
}

#[cfg(test)]
#[path = "pool_reset_tests.rs"]
mod tests;
