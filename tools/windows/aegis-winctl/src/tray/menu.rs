//! The tray menu as a state machine: which items exist and are on for the
//! service state and the action in flight, and what a click does. A click
//! on an item that a newer state has turned off does nothing.

use super::l10n::tr;
use super::status::{Reason, Status, View};

/// The one elevated action that may run at a time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Job {
    Connect,
    Disconnect,
    Join,
    Update,
    Remove,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Item {
    Status,
    Connect,
    Disconnect,
    Join,
    OwnServer,
    ShareLog,
    Autostart,
    Quit,
    Update,
    ChangeProfile,
    Remove,
}

const ITEMS: [Item; 11] = [
    Item::Status,
    Item::Connect,
    Item::Disconnect,
    Item::Join,
    Item::OwnServer,
    Item::ShareLog,
    Item::Autostart,
    Item::Quit,
    Item::Update,
    Item::ChangeProfile,
    Item::Remove,
];

impl Item {
    /// Menu command id (TrackPopupMenu returns it; 0 means nothing chosen).
    pub(crate) fn id(self) -> u16 {
        100 + self as u16
    }

    pub(crate) fn from_id(id: u16) -> Option<Self> {
        ITEMS.into_iter().find(|item| item.id() == id)
    }
}

/// Everything the menu depends on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct State {
    pub(crate) view: View,
    pub(crate) job: Option<Job>,
    /// The installation root was found from the service's command line.
    pub(crate) root_known: bool,
    pub(crate) autostart: bool,
    /// The own-server install is running in its window.
    pub(crate) own_server_busy: bool,
}

/// One row of the menu; `item: None` is a separator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Entry {
    pub(crate) item: Option<Item>,
    pub(crate) label: String,
    pub(crate) enabled: bool,
    pub(crate) checked: bool,
}

/// What the app does after a click.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Action {
    Nothing,
    Connect,
    Disconnect,
    PickInvitation,
    OpenOwnServer,
    ShareLog,
    ToggleAutostart,
    PickUpdate,
    ChangeProfile,
    Remove,
    Quit(Farewell),
}

/// What Quit asks first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Farewell {
    Nothing,
    /// An own-server install would be cut off.
    InstallRunning,
    /// Quit closes the icon only: the service keeps the network.
    StaysOn,
}

impl Farewell {
    pub(crate) fn question(self) -> Option<&'static str> {
        match self {
            Self::Nothing => None,
            Self::InstallRunning => Some(tr(
                "Your server is still being installed. Quit anyway? The install stops where it is.",
                "Сервер ещё устанавливается. Всё равно выйти? Установка остановится на текущем шаге.",
            )),
            Self::StaysOn => Some(tr(
                "Close the icon? The VPN stays on, and only this icon can turn it off. To turn the VPN off, answer No and choose Disconnect. To see the icon again, open Frivane.",
                "Закрыть значок? VPN останется включён, а выключить его можно только отсюда. Чтобы выключить VPN, ответьте «Нет» и выберите «Отключить». Чтобы вернуть значок, снова откройте Frivane.",
            )),
        }
    }
}

/// The view with the action in flight laid over it: SCM has not caught up
/// with a Connect that was just started.
pub(crate) fn effective(state: &State) -> View {
    let mut view = state.view;
    match state.job {
        Some(Job::Connect) if view.status != Status::Protected => {
            view.status = Status::Connecting;
        }
        Some(Job::Disconnect | Job::Remove) if view.status != Status::Off => {
            view.status = Status::Disconnecting;
        }
        Some(Job::Update) => {
            view = View {
                status: Status::Connecting,
                reason: Reason::Updating,
            };
        }
        _ => {}
    }
    view
}

fn can_connect(state: &State) -> bool {
    let view = state.view;
    state.job.is_none()
        && state.root_known
        && view.installed()
        && matches!(view.status, Status::Off | Status::Error)
        // A running service already tries again by itself.
        && !matches!(view.reason, Reason::Link { running: true, .. })
}

fn can_disconnect(state: &State) -> bool {
    let view = state.view;
    state.job.is_none()
        && state.root_known
        && view.installed()
        && matches!(
            view.status,
            Status::Protected | Status::Connecting | Status::Error
        )
}

/// The installed program can be replaced or taken away.
fn can_maintain(state: &State) -> bool {
    state.job.is_none() && state.root_known && state.view.installed() && !state.own_server_busy
}

pub(crate) fn entries(state: &State) -> Vec<Entry> {
    let row = |item, label: &str, enabled, checked| Entry {
        item: Some(item),
        label: label.to_owned(),
        enabled,
        checked,
    };
    let separator = || Entry {
        item: None,
        label: String::new(),
        enabled: false,
        checked: false,
    };
    vec![
        row(Item::Status, effective(state).title(), false, false),
        separator(),
        row(
            Item::Connect,
            tr("Connect", "Подключить"),
            can_connect(state),
            false,
        ),
        row(
            Item::Disconnect,
            tr("Disconnect", "Отключить"),
            can_disconnect(state),
            false,
        ),
        separator(),
        row(
            Item::Join,
            tr("Join with Invitation…", "Присоединиться по приглашению…"),
            state.job.is_none() && !state.own_server_busy && !state.view.installed(),
            false,
        ),
        row(
            Item::ChangeProfile,
            tr("Change Profile…", "Сменить профиль…"),
            can_maintain(state),
            false,
        ),
        row(
            Item::OwnServer,
            tr("Own Server…", "Свой сервер…"),
            true,
            false,
        ),
        separator(),
        row(
            Item::ShareLog,
            tr("Support Information", "Сведения для поддержки"),
            true,
            false,
        ),
        row(
            Item::Update,
            tr("Update…", "Обновить…"),
            can_maintain(state),
            false,
        ),
        row(
            Item::Remove,
            tr("Uninstall…", "Удалить…"),
            can_maintain(state),
            false,
        ),
        row(
            Item::Autostart,
            tr("Start with Windows", "Запускать при входе в Windows"),
            true,
            state.autostart,
        ),
        separator(),
        row(Item::Quit, tr("Quit Frivane", "Выход"), true, false),
    ]
}

/// A click, judged against the state at the moment of the click.
pub(crate) fn on_select(state: &State, item: Item) -> Action {
    let enabled = entries(state)
        .into_iter()
        .any(|entry| entry.item == Some(item) && entry.enabled);
    if !enabled {
        return Action::Nothing;
    }
    match item {
        Item::Status => Action::Nothing,
        Item::Connect => Action::Connect,
        Item::Disconnect => Action::Disconnect,
        Item::Join => Action::PickInvitation,
        Item::OwnServer => Action::OpenOwnServer,
        Item::ShareLog => Action::ShareLog,
        Item::Autostart => Action::ToggleAutostart,
        Item::Update => Action::PickUpdate,
        Item::ChangeProfile => Action::ChangeProfile,
        Item::Remove => Action::Remove,
        Item::Quit => Action::Quit(if state.own_server_busy {
            Farewell::InstallRunning
        } else if state.view.installed() && state.view.status != Status::Off {
            Farewell::StaysOn
        } else {
            Farewell::Nothing
        }),
    }
}

/// The job an action starts, so the menu turns the others off.
pub(crate) fn job_for(action: Action) -> Option<Job> {
    match action {
        Action::Connect => Some(Job::Connect),
        Action::Disconnect => Some(Job::Disconnect),
        Action::PickInvitation => Some(Job::Join),
        Action::PickUpdate => Some(Job::Update),
        Action::Remove | Action::ChangeProfile => Some(Job::Remove),
        _ => None,
    }
}
