//! The tray menu as a state machine: which items exist and are on for the
//! service state and the action in flight, and what a click does. A click
//! on an item that a newer state has turned off does nothing.

use super::l10n::tr;
use super::status::{Status, View};

/// The one elevated action that may run at a time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Job {
    Connect,
    Disconnect,
    Join,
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
}

const ITEMS: [Item; 8] = [
    Item::Status,
    Item::Connect,
    Item::Disconnect,
    Item::Join,
    Item::OwnServer,
    Item::ShareLog,
    Item::Autostart,
    Item::Quit,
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
    /// Quit; `confirm`: an own-server install would be cut off.
    Quit {
        confirm: bool,
    },
}

/// The view with the action in flight laid over it: SCM has not caught up
/// with a Connect that was just started.
pub(crate) fn effective(state: &State) -> View {
    let mut view = state.view;
    match state.job {
        Some(Job::Connect) if view.status != Status::Protected => {
            view.status = Status::Connecting;
        }
        Some(Job::Disconnect) if view.status != Status::Off => {
            view.status = Status::Disconnecting;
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
            state.job.is_none() && !state.own_server_busy,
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
            tr("Share Log", "Поделиться журналом"),
            true,
            false,
        ),
        row(
            Item::Autostart,
            tr("Start with Windows", "Запускать при входе в Windows"),
            true,
            state.autostart,
        ),
        separator(),
        row(Item::Quit, tr("Quit AEGIS", "Выход"), true, false),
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
        Item::Quit => Action::Quit {
            confirm: state.own_server_busy,
        },
    }
}

/// The job an action starts, so the menu turns the others off.
pub(crate) fn job_for(action: Action) -> Option<Job> {
    match action {
        Action::Connect => Some(Job::Connect),
        Action::Disconnect => Some(Job::Disconnect),
        Action::PickInvitation => Some(Job::Join),
        _ => None,
    }
}
