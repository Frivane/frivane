use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    #[default]
    Welcome,
    PrepareDistro,
    PrepareCloud,
    Detect,
    PrepareClassic,
    Apply,
    AwaitReboot,
    Verify,
    Assess,
    PrepareIdentity,
    Inspect,
    Redeem,
    RedeemPending,
    Install,
    Installing,
    Installed,
    Removing,
    Removed,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub step: Step,
    pub device_id: String,
    pub boot_id: String,
    pub owner: u32,
    #[serde(default)]
    pub redeemed: bool,
    #[serde(default)]
    pub distro: String,
    #[serde(default)]
    pub plan_hash: String,
    #[serde(default)]
    pub cursor: usize,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Status {
    pub step: Step,
    pub service: Service,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_status_v1: Option<crate::connection::Status>,
    pub invitation_consumed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Service {
    Running,
    Disconnected,
    Busy,
    Unknown,
}

/// A running service alone is deliberately not labelled a verified tunnel.
pub fn service(properties: &str) -> Service {
    let value = |key| properties.lines().find_map(|row| row.strip_prefix(key));
    match (value("ActiveState="), value("SubState=")) {
        (Some("active"), Some("running")) => Service::Running,
        (Some("inactive" | "failed"), _) => Service::Disconnected,
        (Some("activating" | "deactivating" | "reloading"), _) => Service::Busy,
        _ => Service::Unknown,
    }
}

pub fn install_complete(properties: &str, log: &str) -> bool {
    let has = |line| properties.lines().any(|row| row == line);
    has("ActiveState=inactive")
        && has("Result=success")
        && has("ExecMainStatus=0")
        && log
            .lines()
            .any(|row| row.contains("Device full-wide installation completed"))
}

impl Step {
    pub fn invitation_consumed(self) -> bool {
        matches!(self, Self::Install | Self::Installing | Self::Installed)
    }

    pub fn after_boot(self, previous: &str, current: &str) -> Self {
        if self == Self::AwaitReboot
            && valid_boot(previous)
            && valid_boot(current)
            && previous != current
        {
            Self::Verify
        } else {
            self
        }
    }
}

fn valid_boot(text: &str) -> bool {
    text.len() == 36
        && text.bytes().enumerate().all(|(n, b)| {
            if [8, 13, 18, 23].contains(&n) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}
