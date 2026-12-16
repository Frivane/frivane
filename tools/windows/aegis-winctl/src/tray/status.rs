//! What the icon says, from the same Service Control Manager fields that
//! `aegis-winctl service status` and `client doctor` report
//! (`service::query`): `exists`, `state_code`, `win32_exit_code`,
//! `service_exit_code`, and from the link state the service itself publishes
//! (`aegis_core::link_state`). SCM RUNNING means that the capture engine is
//! up and nothing about the server, so only the service's own word makes the
//! icon say "connected".

#[cfg(test)]
use serde_json::Value;

use super::l10n::tr;
use aegis_core::link_state::{Link, Record};

/// `dwCurrentState` values (winsvc.h).
pub(crate) const STOPPED: u32 = 1;
pub(crate) const START_PENDING: u32 = 2;
pub(crate) const STOP_PENDING: u32 = 3;
pub(crate) const RUNNING: u32 = 4;
pub(crate) const CONTINUE_PENDING: u32 = 5;
pub(crate) const PAUSE_PENDING: u32 = 6;
pub(crate) const PAUSED: u32 = 7;
/// `dwWin32ExitCode` meaning "see the service-specific code".
const ERROR_SERVICE_SPECIFIC_ERROR: u32 = 1066;
/// `dwWin32ExitCode` of a service that has not run since boot.
const ERROR_SERVICE_NEVER_STARTED: u32 = 1077;

/// The service name every installation uses unless told otherwise.
pub(crate) const SERVICE_NAME: &str = "AegisClient";

/// One SCM reading of the service.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ServiceSnapshot {
    pub(crate) exists: bool,
    pub(crate) state_code: u32,
    pub(crate) win32_exit_code: u32,
    pub(crate) service_exit_code: u32,
    /// Zero while no service process runs.
    pub(crate) pid: u32,
}

impl ServiceSnapshot {
    /// The `service` object of `aegis-winctl service status` / `doctor`: the
    /// test that the app reads the CLI's fields.
    #[cfg(test)]
    pub(crate) fn from_query(value: &Value) -> Option<Self> {
        let exists = value.get("exists")?.as_bool()?;
        if !exists {
            return Some(Self::default());
        }
        let number = |key: &str| {
            value
                .get(key)
                .and_then(Value::as_u64)
                .and_then(|n| u32::try_from(n).ok())
        };
        Some(Self {
            exists,
            state_code: number("state_code")?,
            win32_exit_code: number("win32_exit_code").unwrap_or(0),
            service_exit_code: number("service_exit_code").unwrap_or(0),
            pid: number("process_id").unwrap_or(0),
        })
    }
}

/// A reading, or the reason there is none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Probe {
    Service(ServiceSnapshot),
    /// SCM refused the query (rights, RPC); not "not installed".
    Failed,
}

/// The four states of the icon, plus the brief wait while disconnecting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Status {
    Protected,
    Connecting,
    Disconnecting,
    Off,
    Error,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reason {
    None,
    NotInstalled,
    /// Stopped after an explicit disconnect or never started.
    Stopped,
    /// Stopped with an exit code: crashed or refused to start.
    Crashed {
        win32: u32,
        service: u32,
    },
    /// The service is down and the persistent kill switch still blocks the
    /// network: only Connect or Disconnect restores it.
    NetworkBlocked,
    /// The service is down, nobody disconnected, and this user may not read
    /// the firewall: the leak protection may still hold the network.
    Held,
    Paused,
    QueryFailed,
    /// The menu's own update is running.
    Updating,
    /// The service runs and has not said anything about the server.
    Unchecked,
    /// The service knows why there is no link. `running`: it is up and tries
    /// again by itself.
    Link {
        link: Link,
        running: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct View {
    pub(crate) status: Status,
    pub(crate) reason: Reason,
}

/// How SCM starts the service. `client disconnect` disables it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Start {
    Itself,
    Disabled,
    /// By hand, or SCM did not say.
    Other,
}

/// SCM reading plus, when the service is down, how many persistent AEGIS
/// block filters remain (`firewall::inspect`). `None` is the ordinary case:
/// Windows shows the filters to administrators only. Then the start type
/// decides: `client disconnect` lifts the block and disables the service, so
/// a stopped service that still starts by itself was not disconnected.
pub(crate) fn classify(
    probe: &Probe,
    persistent_blocks: Option<usize>,
    start: Start,
    record: Option<(Record, u64)>,
) -> View {
    let view = |status, reason| View { status, reason };
    let snapshot = match probe {
        Probe::Failed => return view(Status::Error, Reason::QueryFailed),
        Probe::Service(snapshot) => snapshot,
    };
    if !snapshot.exists {
        return view(Status::Off, Reason::NotInstalled);
    }
    let link = record.and_then(|(record, now_ms)| record.current(snapshot.pid, now_ms));
    let no_link = |link, running| view(Status::Error, Reason::Link { link, running });
    match snapshot.state_code {
        RUNNING => match link {
            Some(Link::Confirmed) => view(Status::Protected, Reason::None),
            Some(link) if link.is_reason() => no_link(link, true),
            Some(_) => view(Status::Connecting, Reason::None),
            None => view(Status::Connecting, Reason::Unchecked),
        },
        // Windows restarts the service while the reason lasts. Its last word
        // stands until the new process writes its own.
        START_PENDING => match link.or(record.map(|(record, _)| record.link)) {
            Some(link) if link.is_reason() => no_link(link, true),
            _ => view(Status::Connecting, Reason::None),
        },
        CONTINUE_PENDING => view(Status::Connecting, Reason::None),
        STOP_PENDING => view(Status::Disconnecting, Reason::None),
        PAUSED | PAUSE_PENDING => view(Status::Error, Reason::Paused),
        STOPPED => {
            let reason = Link::from_exit_stage(snapshot.service_exit_code)
                .filter(|_| snapshot.win32_exit_code == ERROR_SERVICE_SPECIFIC_ERROR);
            if let Some(link) = reason.filter(|_| start == Start::Itself) {
                return no_link(link, false);
            }
            if persistent_blocks.unwrap_or(0) > 0 {
                return view(Status::Error, Reason::NetworkBlocked);
            }
            if persistent_blocks.is_none() && start == Start::Itself {
                return view(Status::Error, Reason::Held);
            }
            // Disconnected while Windows kept restarting it: the exit code
            // of the last attempt is not news, and nothing runs any more.
            let clean = match snapshot.win32_exit_code {
                _ if start == Start::Disabled => true,
                0 | ERROR_SERVICE_NEVER_STARTED => true,
                ERROR_SERVICE_SPECIFIC_ERROR => snapshot.service_exit_code == 0,
                _ => false,
            };
            if clean {
                view(Status::Off, Reason::Stopped)
            } else {
                view(
                    Status::Error,
                    Reason::Crashed {
                        win32: snapshot.win32_exit_code,
                        service: snapshot.service_exit_code,
                    },
                )
            }
        }
        _ => view(Status::Error, Reason::QueryFailed),
    }
}

/// What to show for a new reading, and whether it is still only suspected.
/// The service restarts by itself after it renewed its certificate and then is
/// "stopped" for a second: a stop counts when two readings in a row see it.
pub(crate) fn settle(shown: View, read: View, suspected: bool) -> (View, bool) {
    let stopped = matches!(read.reason, Reason::Held | Reason::Crashed { .. });
    if stopped && shown.status != Status::Error && shown.installed() && !suspected {
        let status = Status::Connecting;
        return (
            View {
                status,
                reason: Reason::None,
            },
            true,
        );
    }
    (read, false)
}

impl View {
    /// Stable code for the shared report.
    pub(crate) fn code(&self) -> &'static str {
        match self.status {
            Status::Protected => "protected",
            Status::Connecting => match self.reason {
                Reason::Unchecked => "link_not_checked",
                Reason::Updating => "updating",
                _ => "connecting",
            },
            Status::Disconnecting => "disconnecting",
            Status::Off => match self.reason {
                Reason::NotInstalled => "not_installed",
                _ => "off",
            },
            Status::Error => match self.reason {
                Reason::NetworkBlocked => "network_blocked",
                Reason::Held => "service_stopped_not_disconnected",
                Reason::Crashed { .. } => "service_failed",
                Reason::Paused => "service_paused",
                Reason::Link { link, .. } => link.code(),
                _ => "status_unknown",
            },
        }
    }

    /// The first, disabled line of the menu.
    pub(crate) fn title(&self) -> &'static str {
        match (self.status, self.reason) {
            (Status::Protected, _) => tr("Frivane: Connected", "Frivane: подключено"),
            (Status::Connecting, Reason::Unchecked) => {
                tr("Frivane: Service running", "Frivane: служба работает")
            }
            (Status::Connecting, Reason::Updating) => {
                tr("Frivane: Updating…", "Frivane: обновляется…")
            }
            (Status::Connecting, _) => tr("Frivane: Connecting…", "Frivane: подключается…"),
            (Status::Disconnecting, _) => tr("Frivane: Disconnecting…", "Frivane: отключается…"),
            (Status::Off, Reason::NotInstalled) => {
                tr("Frivane: Not installed", "Frivane: не установлен")
            }
            (Status::Off, _) => tr("Frivane: Off", "Frivane: отключено"),
            (Status::Error, Reason::NetworkBlocked) => tr(
                "Frivane: Error — network blocked",
                "Frivane: ошибка — сеть заблокирована",
            ),
            (Status::Error, Reason::Link { link, .. }) => link_title(link),
            (Status::Error, Reason::Crashed { .. } | Reason::Held) => tr(
                "Frivane: Error — service stopped",
                "Frivane: ошибка — служба остановилась",
            ),
            (Status::Error, _) => tr("Frivane: Error", "Frivane: ошибка"),
        }
    }

    /// One more sentence for the tooltip and the error balloon.
    pub(crate) fn hint(&self) -> &'static str {
        match (self.status, self.reason) {
            (Status::Protected, _) => tr(
                "The server confirmed this PC.",
                "Сервер подтвердил этот компьютер.",
            ),
            (Status::Error, Reason::Link { link, .. }) => link_hint(link),
            (Status::Connecting, Reason::Unchecked) => tr(
                "The Frivane service is running. This does not test the server.",
                "Служба Frivane работает. Связь с сервером это не проверяет.",
            ),
            (Status::Off, Reason::NotInstalled) => tr(
                "Join with an invitation or set up your own server.",
                "Присоединитесь по приглашению или поставьте свой сервер.",
            ),
            (Status::Error, Reason::NetworkBlocked) => tr(
                "The leak protection holds the network. Connect, or Disconnect to go online directly.",
                "Защита от утечек держит сеть. Нажмите «Подключить» или «Отключить», чтобы выйти напрямую.",
            ),
            (Status::Error, Reason::Held) => tr(
                "The leak protection may hold the network. Connect, or Disconnect to go online directly.",
                "Защита может держать сеть закрытой. Нажмите «Подключить» или «Отключить».",
            ),
            (Status::Error, Reason::Crashed { .. }) => tr(
                "The service stopped with an error. Connect again or copy the support details.",
                "Служба остановилась с ошибкой. Подключите снова или скопируйте сведения для поддержки.",
            ),
            (Status::Error, Reason::QueryFailed) => tr(
                "Windows did not report the service state.",
                "Windows не сообщила состояние службы.",
            ),
            _ => "",
        }
    }

    /// Tooltip text, cut to the 127 UTF-16 units `szTip` holds.
    pub(crate) fn tooltip(&self) -> String {
        let hint = self.hint();
        let text = if hint.is_empty() {
            self.title().to_owned()
        } else {
            format!("{}\n{}", self.title(), hint)
        };
        cut_utf16(&text, 127)
    }

    /// How the icon is tinted.
    pub(crate) fn tint(&self) -> super::icon::Tint {
        use super::icon::Tint;
        match self.status {
            Status::Protected => Tint::Normal,
            Status::Connecting | Status::Disconnecting => Tint::Busy,
            Status::Off => Tint::Grey,
            Status::Error => Tint::Alert,
        }
    }

    /// The command ended with an error only because there is no link yet: the
    /// service is in place and knows why. Its word replaces the exit code.
    pub(crate) fn keeps_trying(&self, outcome: super::command::Outcome) -> bool {
        matches!(outcome, super::command::Outcome::Failed(_))
            && (self.status == Status::Protected || matches!(self.reason, Reason::Link { .. }))
    }

    /// The service exists, so Connect and Disconnect have a target.
    pub(crate) fn installed(&self) -> bool {
        !matches!(self.reason, Reason::NotInstalled | Reason::QueryFailed)
    }
}

fn link_title(link: Link) -> &'static str {
    match link {
        Link::ServerSilent => tr(
            "Frivane: No connection to the server",
            "Frivane: нет связи с сервером",
        ),
        Link::DeviceRejected => tr("Frivane: Device revoked", "Frivane: устройство отозвано"),
        Link::CertificateExpired => tr("Frivane: Certificate expired", "Frivane: сертификат истёк"),
        Link::NoNetwork => tr("Frivane: No network", "Frivane: нет сети"),
        Link::Connecting | Link::Confirmed => tr("Frivane: Connecting…", "Frivane: подключается…"),
    }
}

fn link_hint(link: Link) -> &'static str {
    match link {
        Link::ServerSilent => tr(
            "The network is closed, reconnecting. If it lasts, ask whether this PC was revoked.",
            "Сеть закрыта, переподключаюсь. Если надолго, узнайте, не отозвано ли устройство.",
        ),
        Link::DeviceRejected => tr(
            "The server refuses this PC; the network is closed. Ask for a new invitation.",
            "Сервер не принимает этот компьютер, сеть закрыта. Попросите новое приглашение.",
        ),
        Link::CertificateExpired => tr(
            "The network is closed. Check the date on this PC, then ask for a new invitation.",
            "Сеть закрыта. Проверьте дату на компьютере или попросите новое приглашение.",
        ),
        Link::NoNetwork => tr(
            "Check Wi-Fi or the cable. Frivane connects by itself.",
            "Проверьте Wi-Fi или кабель. Frivane подключится сам.",
        ),
        Link::Connecting | Link::Confirmed => "",
    }
}

/// At most `limit` UTF-16 units, cut on a character boundary.
pub(crate) fn cut_utf16(text: &str, limit: usize) -> String {
    let mut used = 0;
    let mut out = String::new();
    for ch in text.chars() {
        used += ch.len_utf16();
        if used > limit {
            break;
        }
        out.push(ch);
    }
    out
}
