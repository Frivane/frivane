//! Сторож защиты. Включение fw4 всегда закрыто, поэтому любая перезагрузка fw4
//! (в том числе «Reloading firewall due to ifup of wan») снимает захват; события netifd
//! могут сорвать apply. Сторож проверяет status и повторяет apply, пока шлюз не придёт
//! в protected. Неудачный apply оставляет закрытые правила: прямого выхода из LAN нет.
use std::time::Duration;

/// Шаг цикла: так часто сторож смотрит на метку события.
pub const TICK: Duration = Duration::from_millis(100);
/// Первая пауза после отказа; дальше вдвое длиннее.
pub const FIRST: Duration = Duration::from_millis(100);
/// Предел паузы в первые [`FAST_PHASE`] после первого отказа, затем [`SLOW_CAP`].
pub const FAST_CAP: Duration = Duration::from_secs(1);
pub const FAST_PHASE: Duration = Duration::from_secs(120);
pub const SLOW_CAP: Duration = Duration::from_secs(30);
/// После события сторож ещё [`WATCH_PHASE`] проверяет раз в [`WATCH`]: следом может прийти перезагрузка fw4.
pub const WATCH: Duration = Duration::from_millis(200);
pub const WATCH_PHASE: Duration = Duration::from_secs(15);
/// Проверка в покое.
pub const IDLE: Duration = Duration::from_secs(5);

/// Итог одной проверки под замком шлюза.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    Protected,
    /// Захват был снят (перезагрузка fw4, событие сети), apply вернул protected.
    Repaired,
    /// Владелец выключил шлюз: сторож ничего не меняет.
    Disabled,
    /// apply не довёл до protected; причина без внешних строк.
    Closed(&'static str),
}

/// Состояние сторожа; время — от его запуска, часы подставляются извне.
#[derive(Debug)]
pub struct Guard {
    pause: Duration,
    failing_since: Option<Duration>,
    watch_until: Duration,
    next: Duration,
    event_at: Duration,
    attempts: u32,
    protected: Option<bool>,
}

impl Guard {
    /// Запуск считается событием: сразу проверка и частое наблюдение.
    pub fn new(now: Duration) -> Self {
        let mut guard = Self {
            pause: FIRST,
            failing_since: None,
            watch_until: now,
            next: now,
            event_at: now,
            attempts: 0,
            protected: None,
        };
        guard.event(now);
        guard
    }

    /// Новое событие сети побеждает прежнее: пауза сбрасывается, проверка сразу.
    pub fn event(&mut self, now: Duration) {
        self.pause = FIRST;
        self.failing_since = None;
        self.watch_until = now + WATCH_PHASE;
        self.next = now;
        self.event_at = now;
        self.attempts = 0;
    }

    pub fn due(&self, now: Duration) -> bool {
        now >= self.next
    }

    /// Учитывает итог проверки. Строка для журнала: каждая неудачная попытка, приход в protected и каждая починка.
    pub fn record(&mut self, now: Duration, check: Check) -> Option<String> {
        let was = self.protected;
        match check {
            Check::Protected | Check::Repaired => {
                // Починка из protected тоже попадает в журнал: каждый apply сторожа виден.
                let line = (was != Some(true) || check == Check::Repaired).then(|| {
                    format!(
                        "protected: apply attempts {0}, {1} ms after the event\nprotected: попыток apply {0}, {1} мс после события",
                        self.attempts + u32::from(check == Check::Repaired),
                        (now - self.event_at).as_millis()
                    )
                });
                self.protected = Some(true);
                self.pause = FIRST;
                self.failing_since = None;
                self.attempts = 0;
                self.next = now + if now < self.watch_until { WATCH } else { IDLE };
                line
            }
            Check::Disabled => {
                self.protected = None;
                self.pause = FIRST;
                self.failing_since = None;
                self.attempts = 0;
                self.next = now + IDLE;
                None
            }
            Check::Closed(reason) => {
                self.protected = Some(false);
                self.attempts += 1;
                let since = *self.failing_since.get_or_insert(now);
                self.next = now + self.pause;
                let cap = if now - since < FAST_PHASE {
                    FAST_CAP
                } else {
                    SLOW_CAP
                };
                self.pause = (self.pause * 2).min(cap);
                // Каждая неудачная попытка с причиной: по журналу видно, почему apply отказывал.
                // Причина приходит строкой «English\nРусский»: каждая строка журнала берёт свою.
                let text: &str = reason;
                let (english, russian) = text.split_once('\n').unwrap_or((text, text));
                Some(format!(
                    "closed: {english}; apply attempt {0}, {1} ms after the event, next in {2} ms\nclosed: {russian}; попытка apply {0}, {1} мс после события, следующая через {2} мс",
                    self.attempts,
                    (now - self.event_at).as_millis(),
                    (self.next - now).as_millis()
                ))
            }
        }
    }

    /// Пауза перед следующей попыткой после отказа (для тестов и журнала).
    pub fn pause(&self) -> Duration {
        self.pause
    }
}
