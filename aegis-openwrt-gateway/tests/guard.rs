//! Сторож защиты (wan_new_address, 12.12.2026: перезагрузка fw4 после ifup wan вернула
//! закрытое включение, одиночный apply в хуке не повторялся, сеть осталась закрытой).
#![cfg(unix)]
use aegis_openwrt_gateway::guard::{
    Check, Guard, FAST_CAP, FAST_PHASE, FIRST, IDLE, SLOW_CAP, WATCH, WATCH_PHASE,
};
use std::time::Duration;

const CLOSED: Check =
    Check::Closed("Block installed; capture not enabled\nЗапрет установлен; захват не включён");

/// Прогоняет сторожа по поддельным часам: проверка каждый раз, когда он готов.
fn run_until(
    guard: &mut Guard,
    mut now: Duration,
    end: Duration,
    mut check: impl FnMut(Duration) -> Check,
) -> Vec<Duration> {
    let mut checks = Vec::new();
    while now <= end {
        if guard.due(now) {
            checks.push(now);
            guard.record(now, check(now));
        }
        now += Duration::from_millis(100);
    }
    checks
}

fn ms(value: u64) -> Duration {
    Duration::from_millis(value)
}

#[test]
fn start_checks_at_once_and_reports_time_to_protected() {
    let mut guard = Guard::new(Duration::ZERO);
    assert!(guard.due(Duration::ZERO));
    assert_eq!(
        guard.record(ms(0), CLOSED).as_deref(),
        Some("closed: Block installed; capture not enabled; apply attempt 1, 0 ms after the event, next in 100 ms\nclosed: Запрет установлен; захват не включён; попытка apply 1, 0 мс после события, следующая через 100 мс")
    );
    assert_eq!(
        guard.record(ms(100), CLOSED).as_deref(),
        Some("closed: Block installed; capture not enabled; apply attempt 2, 100 ms after the event, next in 200 ms\nclosed: Запрет установлен; захват не включён; попытка apply 2, 100 мс после события, следующая через 200 мс"),
        "каждая неудачная попытка пишется с причиной"
    );
    let line = guard.record(ms(300), Check::Protected).unwrap();
    assert_eq!(line, "protected: apply attempts 2, 300 ms after the event\nprotected: попыток apply 2, 300 мс после события");
}

#[test]
fn pauses_grow_to_one_second_then_to_thirty() {
    let mut guard = Guard::new(Duration::ZERO);
    let checks = run_until(&mut guard, Duration::ZERO, Duration::from_secs(400), |_| {
        CLOSED
    });
    let gaps: Vec<_> = checks.windows(2).map(|w| w[1] - w[0]).collect();
    assert_eq!(gaps[..4], [ms(100), ms(200), ms(400), ms(800)]);
    let fast: Vec<_> = checks
        .windows(2)
        .filter(|w| w[0] < FAST_PHASE)
        .map(|w| w[1] - w[0])
        .collect();
    assert!(fast.iter().all(|gap| *gap <= FAST_CAP));
    assert!(gaps.iter().all(|gap| *gap <= SLOW_CAP));
    assert_eq!(
        *gaps.last().unwrap(),
        SLOW_CAP,
        "после фазы частых попыток пауза доходит до 30 с"
    );
    assert!(
        checks.last().unwrap() > &Duration::from_secs(360),
        "сторож не сдаётся после срока"
    );
}

#[test]
fn newest_event_resets_pauses() {
    let mut guard = Guard::new(Duration::ZERO);
    run_until(&mut guard, Duration::ZERO, Duration::from_secs(200), |_| {
        CLOSED
    });
    assert_eq!(guard.pause(), SLOW_CAP);
    guard.event(Duration::from_secs(201));
    assert!(guard.due(Duration::from_secs(201)));
    guard.record(Duration::from_secs(201), CLOSED);
    assert!(guard.due(Duration::from_secs(201) + FIRST));
}

#[test]
fn protected_is_rechecked_often_after_event_then_rarely() {
    let mut guard = Guard::new(Duration::ZERO);
    let checks = run_until(&mut guard, Duration::ZERO, Duration::from_secs(40), |_| {
        Check::Protected
    });
    let early: Vec<_> = checks
        .windows(2)
        .filter(|w| w[1] <= WATCH_PHASE)
        .map(|w| w[1] - w[0])
        .collect();
    assert!(!early.is_empty() && early.iter().all(|gap| *gap == WATCH));
    assert_eq!(checks.windows(2).last().map(|w| w[1] - w[0]), Some(IDLE));
}

#[test]
fn firewall_reload_after_protected_is_caught_within_watch() {
    // Захват снят перезагрузкой fw4 через 2 с после события; сторож видит это за ≤ 1 с и повторяет apply.
    let mut guard = Guard::new(Duration::ZERO);
    let mut lost = false;
    let checks = run_until(&mut guard, Duration::ZERO, Duration::from_secs(6), |now| {
        if now >= Duration::from_secs(2) && !lost {
            lost = true;
            CLOSED
        } else {
            Check::Protected
        }
    });
    let caught = checks
        .iter()
        .find(|t| **t >= Duration::from_secs(2))
        .unwrap();
    assert!(*caught <= Duration::from_secs(2) + WATCH);
    assert!(checks.iter().any(|t| *t > *caught && *t <= *caught + FIRST));
}

#[test]
fn disabled_gateway_is_left_alone() {
    let mut guard = Guard::new(Duration::ZERO);
    assert!(guard.record(ms(0), Check::Disabled).is_none());
    assert!(!guard.due(IDLE - ms(100)));
    assert!(guard.due(IDLE));
}

#[test]
fn repair_from_protected_is_logged_with_attempts() {
    let mut guard = Guard::new(Duration::ZERO);
    assert!(guard.record(ms(0), Check::Protected).is_some());
    assert!(guard.record(ms(200), Check::Protected).is_none());
    assert_eq!(
        guard.record(ms(400), Check::Repaired).as_deref(),
        Some("protected: apply attempts 1, 400 ms after the event\nprotected: попыток apply 1, 400 мс после события")
    );
    guard.record(ms(600), CLOSED);
    assert_eq!(
        guard.record(ms(700), Check::Repaired).as_deref(),
        Some("protected: apply attempts 2, 700 ms after the event\nprotected: попыток apply 2, 700 мс после события")
    );
}

#[test]
fn unreadable_file_names_only_fixed_labels() {
    use aegis_openwrt_gateway::system::unreadable;
    assert_eq!(
        unreadable("/proc/4242/stat"),
        "Could not read system file: client process\nНе удалось прочитать системный файл: процесс клиента"
    );
    assert_eq!(
        unreadable("/proc/sys/net/ipv4/conf/br-lan/rp_filter"),
        "Could not read system file: device sysctl\nНе удалось прочитать системный файл: sysctl устройства"
    );
    assert_eq!(
        unreadable(aegis_openwrt_gateway::policy::INCLUDE),
        "Could not read system file: fw4 include\nНе удалось прочитать системный файл: включение fw4"
    );
    assert_eq!(
        unreadable("/tmp/other"),
        "Could not read system file\nНе удалось прочитать системный файл"
    );
    assert!(!unreadable("/proc/sys/net/ipv4/conf/br-lan/rp_filter").contains("br-lan"));
}
