//! What the icon says, from the same Service Control Manager fields that
//! `aegis-winctl service status` and `client doctor` report
//! (`service::query`): `exists`, `state_code`, `win32_exit_code`,
//! `service_exit_code`. SCM RUNNING means the capture engine is up; it is not
//! a relay health check (`relay_health: not_probed`), and the words below do
//! not claim one.

#[cfg(test)]
use serde_json::Value;

use super::l10n::tr;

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
    Paused,
    QueryFailed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct View {
    pub(crate) status: Status,
    pub(crate) reason: Reason,
}

/// SCM reading plus, when the service is down, how many persistent AEGIS
/// block filters remain (`firewall::inspect`; `None` when unknown).
pub(crate) fn classify(probe: &Probe, persistent_blocks: Option<usize>) -> View {
    let view = |status, reason| View { status, reason };
    let snapshot = match probe {
        Probe::Failed => return view(Status::Error, Reason::QueryFailed),
        Probe::Service(snapshot) => snapshot,
    };
    if !snapshot.exists {
        return view(Status::Off, Reason::NotInstalled);
    }
    match snapshot.state_code {
        RUNNING => view(Status::Protected, Reason::None),
        START_PENDING | CONTINUE_PENDING => view(Status::Connecting, Reason::None),
        STOP_PENDING => view(Status::Disconnecting, Reason::None),
        PAUSED | PAUSE_PENDING => view(Status::Error, Reason::Paused),
        STOPPED => {
            if persistent_blocks.unwrap_or(0) > 0 {
                return view(Status::Error, Reason::NetworkBlocked);
            }
            let clean = match snapshot.win32_exit_code {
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

impl View {
    /// Stable code for the shared report.
    pub(crate) fn code(&self) -> &'static str {
        match self.status {
            Status::Protected => "protected",
            Status::Connecting => "connecting",
            Status::Disconnecting => "disconnecting",
            Status::Off => match self.reason {
                Reason::NotInstalled => "not_installed",
                _ => "off",
            },
            Status::Error => match self.reason {
                Reason::NetworkBlocked => "network_blocked",
                Reason::Crashed { .. } => "service_failed",
                Reason::Paused => "service_paused",
                _ => "status_unknown",
            },
        }
    }

    /// The first, disabled line of the menu.
    pub(crate) fn title(&self) -> &'static str {
        match (self.status, self.reason) {
            (Status::Protected, _) => tr("AEGIS: Protected", "AEGIS: защищено"),
            (Status::Connecting, _) => tr("AEGIS: Connecting…", "AEGIS: подключается…"),
            (Status::Disconnecting, _) => tr("AEGIS: Disconnecting…", "AEGIS: отключается…"),
            (Status::Off, Reason::NotInstalled) => {
                tr("AEGIS: Not installed", "AEGIS: не установлен")
            }
            (Status::Off, _) => tr("AEGIS: Off", "AEGIS: отключено"),
            (Status::Error, Reason::NetworkBlocked) => tr(
                "AEGIS: Error — network blocked",
                "AEGIS: ошибка — сеть заблокирована",
            ),
            (Status::Error, Reason::Crashed { .. }) => tr(
                "AEGIS: Error — service stopped",
                "AEGIS: ошибка — служба остановилась",
            ),
            (Status::Error, _) => tr("AEGIS: Error", "AEGIS: ошибка"),
        }
    }

    /// One more sentence for the tooltip and the error balloon.
    pub(crate) fn hint(&self) -> &'static str {
        match (self.status, self.reason) {
            (Status::Protected, _) => tr(
                "The AEGIS service is running. This does not test the server.",
                "Служба AEGIS работает. Связь с сервером это не проверяет.",
            ),
            (Status::Off, Reason::NotInstalled) => tr(
                "Join with an invitation or set up your own server.",
                "Присоединитесь по приглашению или поставьте свой сервер.",
            ),
            (Status::Error, Reason::NetworkBlocked) => tr(
                "The leak protection holds the network. Connect, or Disconnect to go online directly.",
                "Защита от утечек держит сеть. Подключите AEGIS или отключите его, чтобы выйти в сеть напрямую.",
            ),
            (Status::Error, Reason::Crashed { .. }) => tr(
                "The service stopped with an error. Connect again or share the log.",
                "Служба остановилась с ошибкой. Подключите снова или поделитесь журналом.",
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

    /// The service exists, so Connect and Disconnect have a target.
    pub(crate) fn installed(&self) -> bool {
        !matches!(self.reason, Reason::NotInstalled | Reason::QueryFailed)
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
