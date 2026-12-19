use serde::{Deserialize, Serialize};

/// The complete privileged API. No paths, options, environment or commands
/// supplied by the caller are forwarded to a privileged child.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Action {
    Import,
    Advance,
    Status,
    Connect,
    Disconnect,
    Diagnostics,
    Watch,
    Uninstall,
    Reboot,
}

impl Action {
    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "import" => Self::Import,
            "advance" => Self::Advance,
            "status" => Self::Status,
            "connect" => Self::Connect,
            "disconnect" => Self::Disconnect,
            "watch" => Self::Watch,
            "diagnostics" => Self::Diagnostics,
            "uninstall" => Self::Uninstall,
            "reboot" => Self::Reboot,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Import => "import",
            Self::Advance => "advance",
            Self::Status => "status",
            Self::Connect => "connect",
            Self::Disconnect => "disconnect",
            Self::Watch => "watch",
            Self::Diagnostics => "diagnostics",
            Self::Uninstall => "uninstall",
            Self::Reboot => "reboot",
        }
    }
}
