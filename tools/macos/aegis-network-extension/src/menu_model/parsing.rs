use super::*;

/// Apple activates a system extension only for an app in /Applications, so
/// the menu app offers setup only from this executable path.
pub const INSTALLED_EXECUTABLE: &str = "/Applications/Frivane.app/Contents/MacOS/aegis-ne-host";

/// A Connecting status (macOS holds drop-all routes while it lasts) longer
/// than this is shown as blocked by the leak guard.
pub const CONNECTING_GRACE_SECS: u64 = 45;

/// A Disconnecting status longer than this offers the forced stop.
pub const DISCONNECTING_GRACE_SECS: u64 = 20;

/// The longest near-expiry window (audit 32): the menu, the host line and
/// the Linux/Windows clients all warn from
/// `aegis_client::online_renewal_schedule::near_expiry_at`, at most this
/// long before the end and at most a tenth of the lifetime.
pub const EXPIRY_WARNING_SECS: u64 = aegis_client::online_renewal_schedule::NEAR_EXPIRY_MAX_SECS;

/// The `aegis-ne-host` stderr line `--request-activation` prints when Apple
/// asks the user to approve the extension in System Settings.
pub const APPROVAL_STDERR_PREFIX: &str = "System Settings approval required";

/// Whether this launch is the menu-bar app: started by LaunchServices
/// (Finder, `open`) with no verb, never from a terminal. A terminal launch
/// without arguments keeps the CLI's usage error (exit 2), so every script
/// and the CLI contract are unchanged. Older LaunchServices pass one
/// `-psn_...` process serial number.
pub fn launched_as_app(args: &[String], stdin_is_terminal: bool) -> bool {
    if stdin_is_terminal {
        return false;
    }
    match args {
        [_] => true,
        [_, psn] => psn.starts_with("-psn_"),
        _ => false,
    }
}

/// Whether `exe` (canonical) is the installed app's host executable.
pub fn in_applications(exe: &str) -> bool {
    exe == INSTALLED_EXECUTABLE
}

/// Apple's `NEVPNStatus` of the saved AEGIS profile, as `--list` prints it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeStatus {
    Invalid,
    Disconnected,
    Connecting,
    Connected,
    Reasserting,
    Disconnecting,
    Other(isize),
}

impl NativeStatus {
    pub fn from_raw(raw: isize) -> Self {
        match raw {
            0 => Self::Invalid,
            1 => Self::Disconnected,
            2 => Self::Connecting,
            3 => Self::Connected,
            4 => Self::Reasserting,
            5 => Self::Disconnecting,
            other => Self::Other(other),
        }
    }

    /// A tunnel exists (or is being built or torn down): macOS may hold
    /// traffic for it, and an import or setup step must wait.
    pub fn tunnel_up(self) -> bool {
        matches!(
            self,
            Self::Connecting | Self::Connected | Self::Reasserting | Self::Disconnecting
        )
    }
}

/// The provider's state as `systemextensionsctl list` shows it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum ExtensionState {
    /// Not read yet, or the tool failed.
    #[default]
    Unknown,
    /// No copy of this provider (of the reviewed team) is listed.
    NotFound,
    /// `[activated enabled]`; `build` is its CFBundleVersion.
    Enabled { build: Option<String> },
    /// `[activated waiting for user]`: the switch in System Settings.
    AwaitingApproval,
    /// `[activated disabled]`: switched off in System Settings.
    Disabled,
    /// `[validating ...]`: Apple is still checking it.
    Validating,
    /// Only stopped copies (`terminated waiting to uninstall on reboot`).
    Inactive,
}

/// Parse `systemextensionsctl list` (tab-separated: enabled, active, team,
/// `bundleID (short/build)`, name, `[state]`). Only this provider of the
/// reviewed team counts; the newest enabled build wins.
pub fn parse_extension_list(text: &str) -> ExtensionState {
    let mut seen = false;
    let mut enabled: Option<Option<String>> = None;
    let (mut awaiting, mut disabled, mut validating) = (false, false, false);
    for line in text.lines() {
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() < 6 || fields[2].trim() != APPROVED_TEAM_ID {
            continue;
        }
        let Some(version) = fields[3]
            .strip_prefix(PROVIDER_ID)
            .and_then(|rest| rest.strip_prefix(" ("))
            .and_then(|rest| rest.strip_suffix(')'))
        else {
            continue;
        };
        seen = true;
        let build = version.split_once('/').map(|(_, build)| build.to_owned());
        let state = fields[5]
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']');
        match state {
            "activated enabled" => {
                let rank = |b: &Option<String>| b.as_deref().and_then(parse_bundle_version);
                if enabled
                    .as_ref()
                    .is_none_or(|current| rank(&build) > rank(current))
                {
                    enabled = Some(build);
                }
            }
            "activated waiting for user" => awaiting = true,
            "activated disabled" => disabled = true,
            other if other.starts_with("validating") => validating = true,
            _ => {}
        }
    }
    match enabled {
        Some(build) => ExtensionState::Enabled { build },
        None if awaiting => ExtensionState::AwaitingApproval,
        None if disabled => ExtensionState::Disabled,
        None if validating => ExtensionState::Validating,
        None if seen => ExtensionState::Inactive,
        None => ExtensionState::NotFound,
    }
}

/// Whether the app's own CFBundleVersion is newer than the enabled
/// extension's: the extension must be replaced (`--request-activation`
/// replaces only a numerically newer build).
pub fn update_pending(app_build: Option<&str>, extension_build: Option<&str>) -> bool {
    match (
        app_build.and_then(parse_bundle_version),
        extension_build.and_then(parse_bundle_version),
    ) {
        (Some(app), Some(extension)) => app > extension,
        _ => false,
    }
}

/// `--list` stdout: every `profile ...` line through `ProfileLine::parse`
/// (the parser the host's own tests bind to its printer), then the
/// `profiles=N` total, which must count them.
pub fn parse_list(stdout: &str) -> Result<Vec<ProfileLine>, &'static str> {
    let mut profiles = Vec::new();
    let mut total = None;
    for line in stdout.lines() {
        if line.starts_with("profile ") {
            profiles.push(ProfileLine::parse(line)?);
        } else if let Some(rest) = line.strip_prefix("profiles=") {
            let count = rest
                .split(' ')
                .next()
                .and_then(|n| n.parse::<usize>().ok())
                .ok_or("list_total_malformed")?;
            total = Some(count);
        }
    }
    match total {
        Some(count) if count == profiles.len() => Ok(profiles),
        Some(_) => Err("list_count_mismatch"),
        None => Err("list_total_missing"),
    }
}

/// The value of `key` in one `key=value key=value` result line.
pub fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    line.split(' ')
        .filter_map(|word| word.split_once('='))
        .find(|(name, _)| *name == key)
        .map(|(_, value)| value)
}

/// The first stdout line that starts with `prefix` (the host's result
/// line; `--filter-status` may print the provider's JSON after it).
pub fn result_line<'a>(stdout: &'a str, prefix: &str) -> Option<&'a str> {
    stdout.lines().find(|line| line.starts_with(prefix))
}

/// A stable code token (`[a-z][a-z0-9_:.-]*`) as the host prints them.
fn is_code(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 96
        && token.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && token
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_:.-".contains(&b))
}

/// The refusal code a host verb wrote last on stderr: the last word of the
/// last line that ends in a code (`owner_generation=G CODE`,
/// `provider_refused CODE` or `CODE` alone). Prose lines (banners, the
/// renewal line) never end in one.
pub fn stderr_code(stderr: &str) -> Option<String> {
    stderr.lines().rev().find_map(|line| {
        let last = line.split_whitespace().last()?;
        (is_code(last) && !last.contains('=')).then(|| last.to_owned())
    })
}

/// CHG-2026-11-12-24: the first word of the host's report of the AEGIS
/// rule that refused an approval (`identity_authorization::rule_report`).
pub const RULE_LINE_PREFIX: &str = "authorization_rule";
/// The most of that line the menu keeps (event log, alert).
pub const RULE_LINE_MAX: usize = 480;

/// That report, when the host wrote one on stderr: its last such line, cut
/// to `RULE_LINE_MAX` bytes on a character boundary.
pub fn authorization_rule_line(stderr: &str) -> Option<String> {
    let line = stderr
        .lines()
        .rev()
        .find(|line| line.split(' ').next() == Some(RULE_LINE_PREFIX))?
        .trim_end();
    let mut end = line.len().min(RULE_LINE_MAX);
    while !line.is_char_boundary(end) {
        end -= 1;
    }
    Some(line[..end].to_owned())
}
